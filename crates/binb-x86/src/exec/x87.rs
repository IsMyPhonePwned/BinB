//! x87 FPU, plus FXSAVE / FXRSTOR / EMMS.
//!
//! Basic arithmetic, comparisons, conversions, FPREM and rounding are
//! bit-exact (80-bit software float). Transcendentals (FSIN, FYL2X, F2XM1...)
//! are computed in double precision and then widened.
//!
//! Unmasked exceptions follow the hardware model: the status word gets ES/B
//! and #MF is raised by the next waiting x87 instruction.

use std::cmp::Ordering;

use iced_x86::{MemorySize, Mnemonic, OpKind, Register};
use rustc_apfloat::{Float, FloatConvert, Round};

use super::flags::{cc_of, cond};
use super::ops::Ctx;
use super::R;
use crate::cpu::{Mode, AF, CF, FCW_DEFAULT, MXCSR_MASK, OF, PF, SF, ZF};
use crate::exception::Exception;
use crate::fp::{self, Env, Op, DE, F32, F64, F80, IE, PE, UE, ZE};

const C0: u16 = 1 << 8;
const C1: u16 = 1 << 9;
const C2: u16 = 1 << 10;
const C3: u16 = 1 << 14;
const CC: u16 = C0 | C1 | C2 | C3;
/// Stack fault (shares the flags word with IE..PE, bit 6).
const STACK_FAULT: u32 = 1 << 6;
const ES: u16 = 1 << 7;
const BUSY: u16 = 1 << 15;
const INDEFINITE: u128 = 0xFFFF_C000_0000_0000_0000;
const ONE: u128 = 0x3FFF_8000_0000_0000_0000;
const ST0: u32 = Register::ST0 as u32;

pub(crate) fn handles(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Fld | Fild | Fbld | Fst | Fstp | Fist | Fistp | Fisttp | Fbstp | Fxch | Fld1 | Fldz | Fldpi | Fldl2e
            | Fldl2t | Fldlg2 | Fldln2 | Fcmovb | Fcmovnb | Fcmove | Fcmovne | Fcmovbe | Fcmovnbe | Fcmovu
            | Fcmovnu | Ffree | Ffreep | Fincstp | Fdecstp | Fadd | Faddp | Fiadd | Fsub | Fsubp | Fisub
            | Fsubr | Fsubrp | Fisubr | Fmul | Fmulp | Fimul | Fdiv | Fdivp | Fidiv | Fdivr | Fdivrp | Fidivr
            | Fchs | Fabs | Fsqrt | Fscale | Fprem | Fprem1 | Frndint | Fxtract | Fcom | Fcomp | Fcompp
            | Fucom | Fucomp | Fucompp | Ficom | Ficomp | Fcomi | Fcomip | Fucomi | Fucomip | Ftst | Fxam
            | Fsin | Fcos | Fsincos | Fptan | Fpatan | F2xm1 | Fyl2x | Fyl2xp1 | Fninit | Finit | Fnclex
            | Fclex | Fnstcw | Fstcw | Fldcw | Fnstsw | Fstsw | Fnstenv | Fstenv | Fldenv | Fnsave | Fsave
            | Frstor | Fnop | Fsetpm | Feni | Fdisi | Fneni | Fndisi
    )
}

// ── Stack helpers ───────────────────────────────────────────────────────────

#[inline]
fn phys(x: &Ctx, i: usize) -> usize {
    (x.c.x87.top as usize + i) & 7
}

#[inline]
fn is_empty(x: &Ctx, i: usize) -> bool {
    x.c.x87.empty & (1 << phys(x, i)) != 0
}

/// Read ST(i); an empty register is a stack underflow (masked response:
/// the indefinite NaN).
#[inline]
fn get(x: &mut Ctx, i: usize, fl: &mut u32) -> u128 {
    if is_empty(x, i) {
        *fl |= IE | STACK_FAULT;
        x.c.x87.sw &= !C1;
        INDEFINITE
    } else {
        x.c.x87.regs[phys(x, i)]
    }
}

#[inline]
fn set(x: &mut Ctx, i: usize, v: u128) {
    let p = phys(x, i);
    x.c.x87.regs[p] = v & ((1u128 << 80) - 1);
    x.c.x87.empty &= !(1 << p);
}

#[inline]
fn pop(x: &mut Ctx) {
    let p = phys(x, 0);
    x.c.x87.empty |= 1 << p;
    x.c.x87.top = (x.c.x87.top + 1) & 7;
}

/// Push; returns false if the push overflowed and the exception is unmasked
/// (nothing is changed then).
fn push(x: &mut Ctx, v: u128, fl: &mut u32) -> bool {
    let new_top = (x.c.x87.top + 7) & 7;
    let mut v = v;
    if x.c.x87.empty & (1 << new_top) == 0 {
        *fl |= IE | STACK_FAULT;
        x.c.x87.sw |= C1;
        if x.c.x87.cw & 1 == 0 {
            return false;
        }
        v = INDEFINITE;
    }
    x.c.x87.top = new_top;
    set(x, 0, v);
    true
}

/// Record exception flags; true if the result may be written (no unmasked
/// exception occurred).
fn commit(x: &mut Ctx, fl: u32) -> bool {
    let f = (fl & 0x7F) as u16;
    x.c.x87.sw |= f;
    let unmasked = f & !x.c.x87.cw & 0x3F;
    if unmasked != 0 {
        x.c.x87.sw |= ES | BUSY;
        false
    } else {
        true
    }
}

#[inline]
fn env(x: &Ctx) -> Env {
    Env::from_fcw(x.c.x87.cw)
}

#[inline]
fn st_index(r: Register) -> usize {
    (r as u32 - ST0) as usize
}

/// Unnormals, pseudo-NaNs and pseudo-infinities are invalid operands.
#[inline]
fn unsupported(raw: u128) -> bool {
    let exp = (raw >> 64) & 0x7FFF;
    exp != 0 && (raw >> 63) & 1 == 0
}

#[inline]
fn is_nan(raw: u128) -> bool {
    F80::from_bits(raw).is_nan()
}

#[inline]
fn neg(raw: u128) -> bool {
    raw & (1 << 79) != 0
}

/// x87 NaN propagation: a QNaN beats a converted SNaN; between two NaNs of
/// the same kind the larger significand wins.
fn propagate(a: u128, b: u128, fl: &mut u32) -> u128 {
    let (fa, fb) = (F80::from_bits(a), F80::from_bits(b));
    if fa.is_signaling() || fb.is_signaling() {
        *fl |= IE;
    }
    let q = |v: u128| v | (1 << 62);
    match (fa.is_nan(), fb.is_nan()) {
        (true, false) => q(a),
        (false, true) => q(b),
        _ => {
            if fa.is_signaling() != fb.is_signaling() {
                if fa.is_signaling() {
                    b
                } else {
                    a
                }
            } else if (b as u64) > (a as u64) {
                q(b)
            } else {
                q(a)
            }
        }
    }
}

fn arith(op: Op, a: u128, b: u128, e: Env, pc: u32, fl: &mut u32) -> u128 {
    if unsupported(a) || unsupported(b) {
        *fl |= IE;
        return INDEFINITE;
    }
    if is_nan(a) || is_nan(b) {
        return propagate(a, b, fl);
    }
    with_precision(pc, e, fl, |e, fl| fp::arith::<F80>(op, a, b, e, fl))
}

/// Significand bits selected by FCW.PC; the reserved encoding acts as
/// extended precision.
fn precision(cw: u16) -> u32 {
    match cw >> 8 & 3 {
        0 => 24,
        2 => 53,
        _ => 64,
    }
}

/// Run an F80 operation under FCW precision control: the significand is
/// rounded once to `bits` while the 15-bit exponent range is kept. The
/// operation is computed with round-to-odd (truncate, then OR the sticky
/// bit into the LSB), which makes the second rounding exact for any target
/// of at most 62 bits.
fn with_precision(bits: u32, e: Env, fl: &mut u32, f: impl Fn(Env, &mut u32) -> u128) -> u128 {
    if bits >= 64 {
        return f(e, fl);
    }
    let drop = 64 - bits;
    let mut f1 = 0;
    let r = f(Env { round: Round::TowardZero, ..e }, &mut f1);
    let sign = r >> 79 & 1;
    let mut exp = r >> 64 & 0x7FFF;
    let mut sig = r as u64;
    if f1 & fp::OE != 0 {
        // Overflow: the correctly rounded result is ±inf or the largest
        // finite value at this precision.
        let mut f2 = 0;
        let r = f(e, &mut f2);
        *fl |= f2;
        return if r >> 64 & 0x7FFF == 0x7FFF { r } else { r & !((1u128 << drop) - 1) };
    }
    *fl |= f1 & !PE;
    if f1 & (IE | ZE) != 0 || exp == 0x7FFF || sig == 0 {
        return r;
    }
    if f1 & PE != 0 {
        sig |= 1;
    }
    let low = sig & ((1u64 << drop) - 1);
    let half = 1u64 << (drop - 1);
    let mut keep = sig >> drop;
    let up = match e.round {
        Round::NearestTiesToEven => low > half || (low == half && keep & 1 != 0),
        Round::TowardNegative => sign != 0 && low != 0,
        Round::TowardPositive => sign == 0 && low != 0,
        _ => false,
    };
    if low != 0 {
        *fl |= PE;
    }
    keep += up as u64;
    if keep >> bits != 0 {
        keep >>= 1;
        exp += 1;
        if exp == 0x7FFF {
            *fl |= fp::OE | PE;
            return sign << 79 | 0x7FFF << 64 | 1 << 63;
        }
    }
    let sig = keep << drop;
    if exp == 0 && sig >> 63 != 0 {
        exp = 1;
    }
    sign << 79 | exp << 64 | sig as u128
}

// ── Memory operands ─────────────────────────────────────────────────────────

fn read80(x: &Ctx, addr: u64) -> R<u128> {
    let mut b = [0u8; 16];
    x.m.read(addr, &mut b[..10])?;
    Ok(u128::from_le_bytes(b))
}

fn write80(x: &mut Ctx, addr: u64, v: u128) -> R {
    x.m.write(addr, &v.to_le_bytes()[..10])?;
    Ok(())
}

/// Load the memory operand as an 80-bit value.
fn load(x: &mut Ctx, fl: &mut u32) -> R<u128> {
    let a = x.ea();
    let e = env(x);
    Ok(match x.i.memory_size() {
        MemorySize::Float32 => fp::convert::<F32, F80>(x.read_mem(a, 4)? as u128, e, true, fl),
        MemorySize::Float64 => fp::convert::<F64, F80>(x.read_mem(a, 8)? as u128, e, true, fl),
        MemorySize::Float80 => read80(x, a)?,
        MemorySize::Int16 => fp::from_int::<F80>(x.read_mem(a, 2)? as i16 as i64, e, fl),
        MemorySize::Int32 => fp::from_int::<F80>(x.read_mem(a, 4)? as i32 as i64, e, fl),
        MemorySize::Int64 => fp::from_int::<F80>(x.read_mem(a, 8)? as i64, e, fl),
        MemorySize::Bcd => {
            let mut b = [0u8; 10];
            x.m.read(a, &mut b)?;
            let mut v: i64 = 0;
            for k in (0..9).rev() {
                v = v * 100 + ((b[k] >> 4) as i64) * 10 + (b[k] & 15) as i64;
            }
            if b[9] & 0x80 != 0 {
                v = -v;
            }
            let r = fp::from_int::<F80>(v, e, fl);
            if v == 0 && b[9] & 0x80 != 0 {
                r | (1 << 79)
            } else {
                r
            }
        }
        other => unreachable!("x87 load {other:?}"),
    })
}

/// Store ST(0) to the memory operand (FST/FIST/FISTTP/FBSTP).
fn store(x: &mut Ctx, v: u128, truncate: bool, fl: &mut u32) -> R<bool> {
    let a = x.ea();
    let e = env(x);
    let round = if truncate { Round::TowardZero } else { e.round };
    let size = x.i.memory_size();
    // Probe writability first: a #PF must not leave flags or the stack changed.
    x.m.check_write(a, size.size())?;
    match size {
        MemorySize::Float32 | MemorySize::Float64 | MemorySize::Float80 => {
            let bits = match size {
                MemorySize::Float32 => fp::convert::<F80, F32>(v, e, false, fl),
                MemorySize::Float64 => fp::convert::<F80, F64>(v, e, false, fl),
                _ => v,
            };
            if !commit(x, *fl) {
                return Ok(false);
            }
            match size {
                MemorySize::Float32 => x.write_mem(a, bits as u64, 4)?,
                MemorySize::Float64 => x.write_mem(a, bits as u64, 8)?,
                _ => write80(x, a, bits)?,
            }
        }
        MemorySize::Int16 | MemorySize::Int32 | MemorySize::Int64 => {
            let n = size.size();
            let r = if unsupported(v) {
                *fl |= IE;
                1u64 << (n * 8 - 1)
            } else {
                fp::to_int::<F80>(v, n * 8, round, e, fl)
            };
            if !commit(x, *fl) {
                return Ok(false);
            }
            x.write_mem(a, r, n)?;
        }
        MemorySize::Bcd => {
            let mut b = [0u8; 10];
            let r = fp::to_int::<F80>(v, 64, round, e, fl) as i64;
            if *fl & IE != 0 || r.unsigned_abs() >= 1_000_000_000_000_000_000 {
                *fl |= IE;
                b[7] = 0xC0;
                b[8] = 0xFF;
                b[9] = 0xFF;
            } else {
                let mut m = r.unsigned_abs();
                for byte in b.iter_mut().take(9) {
                    let lo = (m % 10) as u8;
                    m /= 10;
                    let hi = (m % 10) as u8;
                    m /= 10;
                    *byte = (hi << 4) | lo;
                }
                if neg(v) {
                    b[9] = 0x80;
                }
            }
            if !commit(x, *fl) {
                return Ok(false);
            }
            x.m.write(a, &b)?;
        }
        other => unreachable!("x87 store {other:?}"),
    }
    Ok(true)
}

// ── Comparisons ─────────────────────────────────────────────────────────────

fn compare(a: u128, b: u128, signal: bool, fl: &mut u32) -> Option<Ordering> {
    if unsupported(a) || unsupported(b) {
        *fl |= IE;
        return None;
    }
    fp::compare::<F80>(a, b, Env::nearest(), signal, fl)
}

fn set_cc(x: &mut Ctx, o: Option<Ordering>) {
    let c = match o {
        Some(Ordering::Greater) => 0,
        Some(Ordering::Less) => C0,
        Some(Ordering::Equal) => C3,
        None => C0 | C2 | C3,
    };
    x.c.x87.sw = (x.c.x87.sw & !CC) | c;
}

fn set_eflags(x: &mut Ctx, o: Option<Ordering>) {
    let mut f = x.c.rflags & !(CF | PF | AF | ZF | SF | OF);
    f |= match o {
        Some(Ordering::Greater) => 0,
        Some(Ordering::Less) => CF,
        Some(Ordering::Equal) => ZF,
        None => ZF | PF | CF,
    };
    x.c.rflags = f;
}

/// Second operand of a compare/arith instruction that is not memory.
fn reg_operand(x: &Ctx) -> usize {
    match x.i.op_count() {
        0 => 1,
        1 => st_index(x.i.op_register(0)),
        _ => st_index(x.i.op_register(1)),
    }
}

// ── FPREM / FPREM1 ──────────────────────────────────────────────────────────

/// Decompose a finite nonzero F80 into (mantissa, exponent): v = m · 2^e.
fn decompose(v: u128) -> (u64, i32) {
    let exp = ((v >> 64) & 0x7FFF) as i32;
    let m = v as u64;
    (m, exp.max(1) - 16383 - 63)
}

fn prem(x: &mut Ctx, ieee: bool, fl: &mut u32) {
    let a = get(x, 0, fl);
    let b = get(x, 1, fl);
    let fa = F80::from_bits(a);
    let fb = F80::from_bits(b);
    let sw = x.c.x87.sw & !(C0 | C1 | C2 | C3);
    x.c.x87.sw = sw;
    if is_nan(a) || is_nan(b) {
        let r = propagate(a, b, fl);
        if commit(x, *fl) {
            set(x, 0, r);
        }
        return;
    }
    if unsupported(a) || unsupported(b) || fa.is_infinite() || fb.is_zero() {
        *fl |= IE;
        if commit(x, *fl) {
            set(x, 0, INDEFINITE);
        }
        return;
    }
    if fa.is_denormal() || fb.is_denormal() {
        *fl |= DE;
    }
    if fa.is_zero() || fb.is_infinite() {
        commit(x, *fl);
        return;
    }
    let (ma, ea) = decompose(a);
    let (mb, eb) = decompose(b);
    // Normalise so that both mantissas have their top bit set.
    let (ma, ea) = (ma << ma.leading_zeros(), ea - ma.leading_zeros() as i32);
    let (mb, eb) = (mb << mb.leading_zeros(), eb - mb.leading_zeros() as i32);
    let d = ea - eb;
    if d < 0 && !(ieee && d == -1) {
        commit(x, *fl);
        return;
    }
    let sign = neg(a);
    let (r, rexp, q, partial) = if d >= 64 {
        const N: i32 = 63;
        let num = (ma as u128) << N;
        let r = num % mb as u128;
        (r as i128, eb + d - N, 0u64, true)
    } else {
        let (num, scale) = if d >= 0 { ((ma as u128) << d, 0) } else { (ma as u128, 1) };
        let den = (mb as u128) << scale;
        let mut q = num / den;
        let mut r = (num % den) as i128;
        if ieee {
            let twice = 2 * r;
            if twice > den as i128 || (twice == den as i128 && q & 1 == 1) {
                q += 1;
                r -= den as i128;
            }
        }
        (r, eb - scale, q as u64, false)
    };
    let mag = r.unsigned_abs();
    let out_neg = sign ^ (r < 0);
    let mut res = if mag == 0 {
        0
    } else {
        F80::from_u128(mag).value.scalbn(rexp).to_bits()
    };
    if out_neg {
        res |= 1 << 79;
    }
    let mut sw = x.c.x87.sw;
    if partial {
        sw |= C2;
    } else {
        if q & 1 != 0 {
            sw |= C1;
        }
        if q & 2 != 0 {
            sw |= C3;
        }
        if q & 4 != 0 {
            sw |= C0;
        }
    }
    if F80::from_bits(res).is_denormal() {
        *fl |= UE;
    }
    if commit(x, *fl) {
        x.c.x87.sw = sw | (x.c.x87.sw & 0x7F);
        set(x, 0, res);
    }
}

// ── Transcendentals (Quad softfloat → F80; see `fp::transcend`) ─────────────

/// |x| ≥ 2^63: x87 leaves the operand unchanged and sets C2.
fn trig_out_of_range(raw: u128) -> bool {
    let exp = (raw >> 64) & 0x7FFF;
    // unbiased exponent ≥ 63 ⇔ stored exp ≥ 16383+63
    exp >= 16383 + 63 && exp != 0x7FFF
}

fn trig(x: &mut Ctx, m: Mnemonic, fl: &mut u32) {
    use Mnemonic::*;
    let a = get(x, 0, fl);
    x.c.x87.sw &= !(C1 | C2);
    let fa = F80::from_bits(a);
    if is_nan(a) || fa.is_infinite() || unsupported(a) {
        let r = if is_nan(a) {
            propagate(a, a, fl)
        } else {
            *fl |= IE;
            INDEFINITE
        };
        if commit(x, *fl) {
            set(x, 0, r);
            if matches!(m, Fsincos | Fptan) {
                let _ = push(x, r, fl);
            }
        }
        return;
    }
    if trig_out_of_range(a) {
        x.c.x87.sw |= C2;
        return;
    }
    if fa.is_denormal() {
        *fl |= DE;
    }
    if !fa.is_zero() {
        *fl |= PE;
    }
    let pc = precision(x.c.x87.cw);
    if !commit(x, *fl) {
        return;
    }
    // Evaluate in Quad, round to F80, then honour FCW.PC.
    let round = |v: u128| with_precision(pc, Env::nearest(), &mut 0, |_, _| v);
    match m {
        Fsin => set(x, 0, if fa.is_zero() { a } else { round(fp::transcend::sin_f80(a)) }),
        Fcos => set(x, 0, round(fp::transcend::cos_f80(a))),
        Fsincos => {
            set(x, 0, if fa.is_zero() { a } else { round(fp::transcend::sin_f80(a)) });
            let _ = push(x, round(fp::transcend::cos_f80(a)), fl);
        }
        _ => {
            set(x, 0, if fa.is_zero() { a } else { round(fp::transcend::tan_f80(a)) });
            let _ = push(x, ONE, fl);
        }
    }
}

fn binary_transcendental(x: &mut Ctx, m: Mnemonic, fl: &mut u32) {
    use Mnemonic::*;
    let a = get(x, 0, fl); // st0
    let b = get(x, 1, fl); // st1
    let fa = F80::from_bits(a);
    let fb = F80::from_bits(b);
    let r = if is_nan(a) || is_nan(b) {
        propagate(a, b, fl)
    } else if unsupported(a) || unsupported(b) {
        *fl |= IE;
        INDEFINITE
    } else {
        let out = match m {
            Fpatan => Some(fp::transcend::atan2_f80(b, a)), // atan2(st1, st0)
            Fyl2x => {
                let is_one = a & !(1u128 << 79) == ONE; // +1.0, ignore sign bit cleared
                if (fa.is_negative() && !fa.is_zero())
                    || (fa.is_zero() && fb.is_zero())
                    || (is_one && !fa.is_negative() && fb.is_infinite())
                {
                    *fl |= IE;
                    None
                } else {
                    if fa.is_zero() {
                        *fl |= ZE;
                    }
                    Some(fp::transcend::yl2x_f80(b, a))
                }
            }
            _ => {
                // FYL2XP1 requires st0 > -1.
                let mut loses = false;
                let q: rustc_apfloat::ieee::Quad = fa.convert(&mut loses).value;
                if q <= rustc_apfloat::ieee::Quad::from_i128(-1).value {
                    *fl |= IE;
                    None
                } else {
                    Some(fp::transcend::yl2xp1_f80(b, a))
                }
            }
        };
        match out {
            None => INDEFINITE,
            Some(v) => {
                if !F80::from_bits(v).is_zero() && F80::from_bits(v).is_finite() {
                    *fl |= PE;
                }
                let pc = precision(x.c.x87.cw);
                with_precision(pc, Env::nearest(), &mut 0, |_, _| v)
            }
        }
    };
    if commit(x, *fl) {
        set(x, 1, r);
        pop(x);
    }
}

// ── Execution ───────────────────────────────────────────────────────────────

fn is_no_wait(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(m, Fninit | Fnclex | Fnstcw | Fnstsw | Fnstenv | Fnsave | Fnop | Fneni | Fndisi | Fsetpm)
}

fn constant(m: Mnemonic, round: Round) -> u128 {
    use Mnemonic::*;
    // (exponent, mantissa rounded to nearest, whether nearest rounded up)
    let (exp, mant, up): (u128, u64, bool) = match m {
        Fld1 => return ONE,
        Fldz => return 0,
        Fldpi => (0x4000, 0xC90F_DAA2_2168_C235, true),
        Fldl2e => (0x3FFF, 0xB8AA_3B29_5C17_F0BC, true),
        Fldl2t => (0x4000, 0xD49A_784B_CD1B_8AFE, false),
        Fldlg2 => (0x3FFD, 0x9A20_9A84_FBCF_F799, true),
        _ => (0x3FFE, 0xB172_17F7_D1CF_79AC, true),
    };
    // `mant` is the round-to-nearest value; directed modes may differ by 1 ulp.
    let mant = match round {
        Round::TowardZero | Round::TowardNegative if !up => mant,
        Round::TowardZero | Round::TowardNegative => mant - 1,
        Round::TowardPositive if up => mant,
        Round::TowardPositive => mant + 1,
        _ => mant,
    };
    (exp << 64) | mant as u128
}

pub(crate) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    use Mnemonic::*;
    if !is_no_wait(m) && x.c.x87.sw & ES != 0 {
        return Err(Exception::X87Fp);
    }
    let mut fl = 0u32;
    let e = env(x);
    let has_mem = x.i.op_count() > 0 && x.i.op_kind(0) == OpKind::Memory;
    if has_mem && !matches!(m, Fnstcw | Fstcw | Fldcw | Fnstsw | Fstsw | Fnstenv | Fstenv | Fldenv | Fnsave | Fsave | Frstor) {
        x.c.x87.last_dp = x.ea();
    }
    if !matches!(m, Fninit | Finit | Fnclex | Fclex | Fnstcw | Fstcw | Fldcw | Fnstsw | Fstsw | Fnstenv | Fstenv | Fldenv | Fnsave | Fsave | Frstor) {
        x.c.x87.last_ip = x.i.ip();
    }

    match m {
        // ── Loads ──────────────────────────────────────────────────────────
        Fld | Fild | Fbld => {
            let v = if has_mem { load(x, &mut fl)? } else { get(x, st_index(x.i.op_register(0)), &mut fl) };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                let mut f2 = 0;
                push(x, v, &mut f2);
                commit(x, f2);
            }
        }
        Fld1 | Fldz | Fldpi | Fldl2e | Fldl2t | Fldlg2 | Fldln2 => {
            x.c.x87.sw &= !C1;
            push(x, constant(m, e.round), &mut fl);
            commit(x, fl);
        }

        // ── Stores ─────────────────────────────────────────────────────────
        Fst | Fstp | Fist | Fistp | Fisttp | Fbstp => {
            let v = get(x, 0, &mut fl);
            x.c.x87.sw &= !C1;
            let ok = if has_mem {
                store(x, v, m == Fisttp, &mut fl)?
            } else {
                let ok = commit(x, fl);
                if ok {
                    set(x, st_index(x.i.op_register(0)), v);
                }
                ok
            };
            if ok && matches!(m, Fstp | Fistp | Fisttp | Fbstp) {
                pop(x);
            }
        }

        Fxch => {
            let i = (0..x.i.op_count()).map(|n| st_index(x.i.op_register(n))).max().unwrap_or(1);
            let a = get(x, 0, &mut fl);
            let b = get(x, i, &mut fl);
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, b);
                set(x, i, a);
            }
        }
        Fcmovb | Fcmovnb | Fcmove | Fcmovne | Fcmovbe | Fcmovnbe | Fcmovu | Fcmovnu => {
            let i = st_index(x.i.op_register(1));
            let v = get(x, i, &mut fl);
            if is_empty(x, 0) {
                fl |= IE | STACK_FAULT;
            }
            if commit(x, fl) && cond(x.c, cc_of(m)) {
                set(x, 0, v);
            }
        }
        Ffree | Ffreep => {
            let p = phys(x, st_index(x.i.op_register(0)));
            x.c.x87.empty |= 1 << p;
            if m == Ffreep {
                pop(x);
            }
        }
        Fincstp => {
            x.c.x87.top = (x.c.x87.top + 1) & 7;
            x.c.x87.sw &= !C1;
        }
        Fdecstp => {
            x.c.x87.top = (x.c.x87.top + 7) & 7;
            x.c.x87.sw &= !C1;
        }

        // ── Arithmetic ─────────────────────────────────────────────────────
        Fadd | Faddp | Fiadd | Fsub | Fsubp | Fisub | Fsubr | Fsubrp | Fisubr | Fmul | Fmulp | Fimul | Fdiv
        | Fdivp | Fidiv | Fdivr | Fdivrp | Fidivr => {
            let op = match m {
                Fadd | Faddp | Fiadd => Op::Add,
                Fsub | Fsubp | Fisub | Fsubr | Fsubrp | Fisubr => Op::Sub,
                Fmul | Fmulp | Fimul => Op::Mul,
                _ => Op::Div,
            };
            let reverse = matches!(m, Fsubr | Fsubrp | Fisubr | Fdivr | Fdivrp | Fidivr);
            let (dst, src) = if has_mem {
                let s = load(x, &mut fl)?;
                (0, s)
            } else {
                let (d, s) = match x.i.op_count() {
                    0 => (1, 0),
                    _ => (st_index(x.i.op_register(0)), st_index(x.i.op_register(1))),
                };
                (d, get(x, s, &mut fl))
            };
            let d = get(x, dst, &mut fl);
            let pc = precision(x.c.x87.cw);
            let r = if reverse { arith(op, src, d, e, pc, &mut fl) } else { arith(op, d, src, e, pc, &mut fl) };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, dst, r);
                if matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp) {
                    pop(x);
                }
            }
        }
        Fchs | Fabs => {
            let v = get(x, 0, &mut fl);
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, if m == Fchs { v ^ (1 << 79) } else { v & !(1 << 79) });
            }
        }
        Fsqrt => {
            let v = get(x, 0, &mut fl);
            let r = if unsupported(v) {
                fl |= IE;
                INDEFINITE
            } else {
                with_precision(precision(x.c.x87.cw), e, &mut fl, |e, fl| fp::sqrt::<F80>(v, e, fl))
            };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, r);
            }
        }
        Frndint => {
            let v = get(x, 0, &mut fl);
            let r = if unsupported(v) {
                fl |= IE;
                INDEFINITE
            } else {
                if F80::from_bits(v).is_denormal() {
                    fl |= DE;
                }
                fp::round_integral::<F80>(v, e.round, false, e, &mut fl)
            };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, r);
            }
        }
        Fscale => {
            let a = get(x, 0, &mut fl);
            let b = get(x, 1, &mut fl);
            let (fa, fb) = (F80::from_bits(a), F80::from_bits(b));
            let r = if is_nan(a) || is_nan(b) {
                propagate(a, b, &mut fl)
            } else if unsupported(a)
                || unsupported(b)
                || (fa.is_zero() && fb.is_infinite() && !fb.is_negative())
                || (fa.is_infinite() && fb.is_infinite() && fb.is_negative())
            {
                fl |= IE;
                INDEFINITE
            } else if fb.is_infinite() {
                if fb.is_negative() {
                    a & (1 << 79)
                } else {
                    (a & (1 << 79)) | (0x7FFF << 64) | (1 << 63)
                }
            } else {
                let mut exact = false;
                let n = fb.to_i128_r(32, Round::TowardZero, &mut exact).value as i32;
                let n = n.clamp(-70000, 70000);
                if fa.is_denormal() || fb.is_denormal() {
                    fl |= DE;
                }
                let r = fa.scalbn(n);
                if r.is_infinite() && !fa.is_infinite() {
                    fl |= fp::OE | PE;
                } else if r.is_denormal() || (r.is_zero() && !fa.is_zero()) {
                    fl |= UE | PE;
                }
                r.to_bits()
            };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, r);
            }
        }
        Fxtract => {
            let a = get(x, 0, &mut fl);
            let fa = F80::from_bits(a);
            let (exp, sig) = if is_nan(a) {
                let q = propagate(a, a, &mut fl);
                (q, q)
            } else if unsupported(a) {
                fl |= IE;
                (INDEFINITE, INDEFINITE)
            } else if fa.is_zero() {
                fl |= ZE;
                ((1 << 79) | (0x7FFF << 64) | (1 << 63), a)
            } else if fa.is_infinite() {
                ((0x7FFF << 64) | (1 << 63), a)
            } else {
                if fa.is_denormal() {
                    fl |= DE;
                }
                let lg = fa.ilogb();
                let sig = fa.scalbn(-lg).to_bits();
                let mut f2 = 0;
                (fp::from_int::<F80>(lg as i64, e, &mut f2), sig)
            };
            if commit(x, fl) {
                set(x, 0, exp);
                let mut f2 = 0;
                push(x, sig, &mut f2);
                commit(x, f2);
            }
        }
        Fprem | Fprem1 => prem(x, m == Fprem1, &mut fl),

        // ── Comparisons ────────────────────────────────────────────────────
        Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Ficom | Ficomp | Ftst => {
            let a = get(x, 0, &mut fl);
            let b = if m == Ftst {
                0
            } else if has_mem {
                load(x, &mut fl)?
            } else {
                let i = reg_operand(x);
                get(x, i, &mut fl)
            };
            let signal = !matches!(m, Fucom | Fucomp | Fucompp);
            let o = compare(a, b, signal, &mut fl);
            if commit(x, fl) {
                set_cc(x, o);
                match m {
                    Fcomp | Fucomp | Ficomp => pop(x),
                    Fcompp | Fucompp => {
                        pop(x);
                        pop(x);
                    }
                    _ => {}
                }
            } else {
                x.c.x87.sw |= C0 | C2 | C3;
            }
        }
        Fcomi | Fcomip | Fucomi | Fucomip => {
            let a = get(x, 0, &mut fl);
            let i = reg_operand(x);
            let b = get(x, i, &mut fl);
            let o = compare(a, b, matches!(m, Fcomi | Fcomip), &mut fl);
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set_eflags(x, o);
                if matches!(m, Fcomip | Fucomip) {
                    pop(x);
                }
            }
        }
        Fxam => {
            let p = phys(x, 0);
            let v = x.c.x87.regs[p];
            let fv = F80::from_bits(v);
            let class = if x.c.x87.empty & (1 << p) != 0 {
                C3 | C0
            } else if unsupported(v) {
                0
            } else if fv.is_nan() {
                C0
            } else if fv.is_infinite() {
                C2 | C0
            } else if fv.is_zero() {
                C3
            } else if fv.is_denormal() {
                C3 | C2
            } else {
                C2
            };
            let sign = if neg(v) { C1 } else { 0 };
            x.c.x87.sw = (x.c.x87.sw & !CC) | class | sign;
        }

        // ── Transcendentals ────────────────────────────────────────────────
        Fsin | Fcos | Fsincos | Fptan => trig(x, m, &mut fl),
        Fpatan | Fyl2x | Fyl2xp1 => binary_transcendental(x, m, &mut fl),
        F2xm1 => {
            let a = get(x, 0, &mut fl);
            let fa = F80::from_bits(a);
            let r = if is_nan(a) {
                propagate(a, a, &mut fl)
            } else if unsupported(a) {
                fl |= IE;
                INDEFINITE
            } else if fa.is_zero() {
                a
            } else {
                // Hardware defines F2XM1 for |x| ≤ 1; outside that we still
                // evaluate (and raise IE only for unsupported/NaN inputs).
                fl |= PE;
                let v = fp::transcend::exp2m1_f80(a);
                with_precision(precision(x.c.x87.cw), Env::nearest(), &mut 0, |_, _| v)
            };
            x.c.x87.sw &= !C1;
            if commit(x, fl) {
                set(x, 0, r);
            }
        }

        // ── Control ────────────────────────────────────────────────────────
        Fninit | Finit => {
            x.c.x87 = Default::default();
            x.c.x87.cw = FCW_DEFAULT;
        }
        Fnclex | Fclex => x.c.x87.sw &= !(0x00FF | BUSY),
        Fnstcw | Fstcw => {
            let a = x.ea();
            x.write_mem(a, x.c.x87.cw as u64, 2)?;
        }
        Fldcw => {
            let v = x.read_mem(x.ea(), 2)? as u16;
            x.c.x87.cw = v | 0x40;
            update_es(x);
        }
        Fnstsw | Fstsw => {
            let sw = x.c.x87.status_word() as u64;
            if x.i.op_kind(0) == OpKind::Register {
                super::ops::set_reg(x.c, Register::AX, sw);
            } else {
                let a = x.ea();
                x.write_mem(a, sw, 2)?;
            }
        }
        Fnstenv | Fstenv => {
            let a = x.ea();
            store_env(x, a)?;
            x.c.x87.cw |= 0x3F;
        }
        Fldenv => {
            let a = x.ea();
            load_env(x, a)?;
        }
        Fnsave | Fsave => {
            let a = x.ea();
            x.m.check_write(a, 108)?;
            store_env(x, a)?;
            for i in 0..8 {
                let v = x.c.x87.regs[phys(x, i)];
                write80(x, a + 28 + 10 * i as u64, v)?;
            }
            x.c.x87 = Default::default();
        }
        Frstor => {
            let a = x.ea();
            let mut regs = [0u128; 8];
            for (i, r) in regs.iter_mut().enumerate() {
                *r = read80(x, a + 28 + 10 * i as u64)?;
            }
            load_env(x, a)?;
            for (i, r) in regs.into_iter().enumerate() {
                let p = phys(x, i);
                x.c.x87.regs[p] = r;
            }
        }
        Fnop | Fsetpm | Feni | Fdisi | Fneni | Fndisi => {}
        _ => unreachable!("{m:?}"),
    }
    Ok(())
}

/// After loading a control or status word, ES/B reflect whether any pending
/// exception is unmasked.
fn update_es(x: &mut Ctx) {
    if x.c.x87.sw & !x.c.x87.cw & 0x3F != 0 {
        x.c.x87.sw |= ES | BUSY;
    } else {
        x.c.x87.sw &= !(ES | BUSY);
    }
}

/// 32-bit protected-mode environment layout (28 bytes).
fn store_env(x: &mut Ctx, a: u64) -> R {
    let mut b = [0u8; 28];
    b[0..2].copy_from_slice(&x.c.x87.cw.to_le_bytes());
    b[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    b[4..6].copy_from_slice(&x.c.x87.status_word().to_le_bytes());
    b[6..8].copy_from_slice(&0xFFFFu16.to_le_bytes());
    b[8..10].copy_from_slice(&x.c.x87.tag_word().to_le_bytes());
    b[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
    b[12..16].copy_from_slice(&(x.c.x87.last_ip as u32).to_le_bytes());
    let cs = x.c.seg[crate::cpu::sreg::CS].selector as u32;
    b[16..20].copy_from_slice(&(cs | ((x.c.x87.last_opcode as u32 & 0x7FF) << 16)).to_le_bytes());
    b[20..24].copy_from_slice(&(x.c.x87.last_dp as u32).to_le_bytes());
    let ds = x.c.seg[crate::cpu::sreg::DS].selector as u32;
    b[24..28].copy_from_slice(&(ds | 0xFFFF_0000).to_le_bytes());
    x.m.write(a, &b)?;
    Ok(())
}

fn load_env(x: &mut Ctx, a: u64) -> R {
    let mut b = [0u8; 28];
    x.m.read(a, &mut b)?;
    let w = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let d = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    x.c.x87.cw = w(0) | 0x40;
    x.c.x87.set_status_word(w(4));
    x.c.x87.set_tag_word(w(8));
    x.c.x87.last_ip = d(12) as u64;
    x.c.x87.last_opcode = (d(16) >> 16) as u16 & 0x7FF;
    x.c.x87.last_dp = d(20) as u64;
    update_es(x);
    Ok(())
}

/// WAIT/FWAIT: deliver a pending unmasked x87 exception.
pub(crate) fn wait(x: &mut Ctx) -> R {
    if x.c.x87.sw & ES != 0 {
        return Err(Exception::X87Fp);
    }
    Ok(())
}

pub(crate) fn emms(x: &mut Ctx) {
    x.c.x87.empty = 0xFF;
}

/// FXSAVE: 512-byte legacy region.
pub(crate) fn fxsave(x: &mut Ctx) -> R {
    let a = x.ea();
    if a & 15 != 0 {
        return Err(Exception::GeneralProtection(0));
    }
    x.m.check_write(a, 512)?;
    let wide = x.i.mnemonic() == Mnemonic::Fxsave64;
    let mut b = [0u8; 512];
    let f = &x.c.x87;
    b[0..2].copy_from_slice(&f.cw.to_le_bytes());
    b[2..4].copy_from_slice(&f.status_word().to_le_bytes());
    b[4] = f.abridged_tag();
    b[6..8].copy_from_slice(&f.last_opcode.to_le_bytes());
    if wide {
        b[8..16].copy_from_slice(&f.last_ip.to_le_bytes());
        b[16..24].copy_from_slice(&f.last_dp.to_le_bytes());
    } else {
        b[8..12].copy_from_slice(&(f.last_ip as u32).to_le_bytes());
        b[12..14].copy_from_slice(&x.c.seg[crate::cpu::sreg::CS].selector.to_le_bytes());
        b[16..20].copy_from_slice(&(f.last_dp as u32).to_le_bytes());
        b[20..22].copy_from_slice(&x.c.seg[crate::cpu::sreg::DS].selector.to_le_bytes());
    }
    b[24..28].copy_from_slice(&x.c.mxcsr.to_le_bytes());
    b[28..32].copy_from_slice(&MXCSR_MASK.to_le_bytes());
    for i in 0..8 {
        let v = f.regs[(f.top as usize + i) & 7];
        b[32 + 16 * i..32 + 16 * i + 10].copy_from_slice(&v.to_le_bytes()[..10]);
    }
    let nxmm = if x.c.mode == Mode::Bits64 { 16 } else { 8 };
    for i in 0..nxmm {
        b[160 + 16 * i..176 + 16 * i].copy_from_slice(&x.c.xmm[i].to_le_bytes());
    }
    x.m.write(a, &b)?;
    Ok(())
}

pub(crate) fn fxrstor(x: &mut Ctx) -> R {
    let a = x.ea();
    if a & 15 != 0 {
        return Err(Exception::GeneralProtection(0));
    }
    let mut b = [0u8; 512];
    x.m.read(a, &mut b)?;
    let mxcsr = u32::from_le_bytes(b[24..28].try_into().unwrap());
    if mxcsr & !MXCSR_MASK != 0 {
        return Err(Exception::GeneralProtection(0));
    }
    let wide = x.i.mnemonic() == Mnemonic::Fxrstor64;
    let f = &mut x.c.x87;
    f.cw = u16::from_le_bytes([b[0], b[1]]);
    f.set_status_word(u16::from_le_bytes([b[2], b[3]]));
    f.empty = !b[4];
    f.last_opcode = u16::from_le_bytes([b[6], b[7]]) & 0x7FF;
    if wide {
        f.last_ip = u64::from_le_bytes(b[8..16].try_into().unwrap());
        f.last_dp = u64::from_le_bytes(b[16..24].try_into().unwrap());
    } else {
        f.last_ip = u32::from_le_bytes(b[8..12].try_into().unwrap()) as u64;
        f.last_dp = u32::from_le_bytes(b[16..20].try_into().unwrap()) as u64;
    }
    for i in 0..8 {
        let mut r = [0u8; 16];
        r[..10].copy_from_slice(&b[32 + 16 * i..32 + 16 * i + 10]);
        f.regs[(f.top as usize + i) & 7] = u128::from_le_bytes(r);
    }
    x.c.mxcsr = mxcsr;
    let nxmm = if x.c.mode == Mode::Bits64 { 16 } else { 8 };
    for i in 0..nxmm {
        x.c.xmm[i] = u128::from_le_bytes(b[160 + 16 * i..176 + 16 * i].try_into().unwrap());
    }
    update_es(x);
    Ok(())
}
