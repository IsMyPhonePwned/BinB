//! SSE floating point against the host's IEEE 754 arithmetic.
//!
//! Rust's `f32`/`f64` operations are correctly rounded (round to nearest
//! even, subnormals honoured), so they are an independent oracle for the
//! softfloat-based implementation. x86 specifics the host does not model —
//! NaN propagation, the default NaN, integer indefinite, MXCSR flags — are
//! spelled out explicitly below.

mod common;

use binb_x86::iced_x86::{Instruction, Register};
use binb_x86::Mode;
use common::*;

const CASES: usize = 4_000;

const IE: u32 = 1 << 0;
const DE: u32 = 1 << 1;
const ZE: u32 = 1 << 2;
const FLAGS: u32 = 0x3F;

const Q32: u32 = 0x0040_0000;
const Q64: u64 = 0x0008_0000_0000_0000;
const DEFAULT_NAN32: u32 = 0xFFC0_0000;
const DEFAULT_NAN64: u64 = 0xFFF8_0000_0000_0000;

fn snan32(b: u32) -> bool {
    f32::from_bits(b).is_nan() && b & Q32 == 0
}
fn snan64(b: u64) -> bool {
    f64::from_bits(b).is_nan() && b & Q64 == 0
}
fn denorm32(b: u32) -> bool {
    b & 0x7F80_0000 == 0 && b & 0x007F_FFFF != 0
}
fn denorm64(b: u64) -> bool {
    b & 0x7FF0_0000_0000_0000 == 0 && b & 0x000F_FFFF_FFFF_FFFF != 0
}

/// Values biased towards IEEE edge cases.
fn f64_bits(rng: &mut Rng) -> u64 {
    match rng.below(16) {
        0 => [0.0f64, -0.0, 1.0, -1.0, 0.5, 2.0][rng.below(6) as usize].to_bits(),
        1 => [f64::INFINITY, f64::NEG_INFINITY, f64::MAX, f64::MIN_POSITIVE][rng.below(4) as usize].to_bits(),
        2 => 0x7FF8_0000_0000_0000 | rng.next() & 0x8007_FFFF_FFFF_FFFF, // QNaN
        3 => 0x7FF0_0000_0000_0001 | rng.next() & 0x8007_FFFF_FFFF_FFFF, // SNaN
        4 => rng.next() & 0x800F_FFFF_FFFF_FFFF,                         // subnormal
        5 => ((rng.next() as i64 >> 20) as f64 + [0.0, 0.5, 0.25, 0.75][rng.below(4) as usize]).to_bits(),
        6..=11 => {
            // Moderate exponents so results are mostly finite and inexact.
            let e = 1023 - 40 + rng.below(80);
            rng.next() & 0x800F_FFFF_FFFF_FFFF | e << 52
        }
        _ => rng.next(),
    }
}

fn f32_bits(rng: &mut Rng) -> u32 {
    match rng.below(16) {
        0 => [0.0f32, -0.0, 1.0, -1.0, 0.5, 3.0][rng.below(6) as usize].to_bits(),
        1 => [f32::INFINITY, f32::NEG_INFINITY, f32::MAX, f32::MIN_POSITIVE][rng.below(4) as usize].to_bits(),
        2 => 0x7FC0_0000 | rng.next() as u32 & 0x803F_FFFF,
        3 => 0x7F80_0001 | rng.next() as u32 & 0x803F_FFFF,
        4 => rng.next() as u32 & 0x807F_FFFF,
        5 => ((rng.next() as i32 >> 12) as f32 + [0.0, 0.5, 0.25, 0.75][rng.below(4) as usize]).to_bits(),
        6..=11 => {
            let e = 127 - 20 + rng.below(40) as u32;
            rng.next() as u32 & 0x807F_FFFF | e << 23
        }
        _ => rng.next() as u32,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    Sqrt,
}

/// One lane: result bits, raised flags, and which flags are compared.
struct Lane<T> {
    r: T,
    flags: u32,
    care: u32,
}

macro_rules! arith {
    ($name:ident, $t:ty, $f:ty, $q:expr, $dnan:expr, $snan:ident, $denorm:ident) => {
        fn $name(op: Op, a: $t, b: $t) -> Lane<$t> {
            let (x, y) = (<$f>::from_bits(a), <$f>::from_bits(b));
            let inputs: &[$t] = if op == Op::Sqrt { &[b] } else { &[a, b] };
            let any_nan = inputs.iter().any(|&v| <$f>::from_bits(v).is_nan());
            let any_snan = inputs.iter().any(|&v| $snan(v));
            let any_denorm = inputs.iter().any(|&v| $denorm(v));
            let care = IE | ZE;
            if matches!(op, Op::Min | Op::Max) {
                // Both comparisons are false with a NaN or equal values, so
                // the second (source) operand is returned.
                let take_a = if op == Op::Min { x < y } else { x > y };
                let de = if any_nan { 0 } else { DE };
                let flags = if any_nan { IE } else if any_denorm { DE } else { 0 };
                return Lane { r: if take_a { a } else { b }, flags, care: care | de };
            }
            if any_nan {
                let r = if op != Op::Sqrt && x.is_nan() { a | $q } else if y.is_nan() { b | $q } else { a | $q };
                return Lane { r, flags: if any_snan { IE } else { 0 }, care };
            }
            let r = match op {
                Op::Add => x + y,
                Op::Sub => x - y,
                Op::Mul => x * y,
                Op::Div => x / y,
                Op::Sqrt => y.sqrt(),
                _ => unreachable!(),
            };
            if r.is_nan() {
                return Lane { r: $dnan, flags: IE, care };
            }
            let ze = op == Op::Div && y == 0.0 && x.is_finite() && x != 0.0;
            if ze {
                return Lane { r: r.to_bits(), flags: ZE, care };
            }
            Lane { r: r.to_bits(), flags: if any_denorm { DE } else { 0 }, care: care | DE }
        }
    };
}

arith!(arith32, u32, f32, Q32, DEFAULT_NAN32, snan32, denorm32);
arith!(arith64, u64, f64, Q64, DEFAULT_NAN64, snan64, denorm64);

const OPS: [(Op, &str); 7] = [
    (Op::Add, "Add"),
    (Op::Sub, "Sub"),
    (Op::Mul, "Mul"),
    (Op::Div, "Div"),
    (Op::Min, "Min"),
    (Op::Max, "Max"),
    (Op::Sqrt, "Sqrt"),
];

fn instr2(name: &str, a: Register, b: Register) -> Instruction {
    Instruction::with2(code(name), a, b).unwrap()
}

/// Run `instr` on random xmm0/xmm1 and compare xmm0 and MXCSR flags.
fn run_xmm(
    m: &mut Machine,
    rng: &mut Rng,
    instr: Instruction,
    gen: &dyn Fn(&mut Rng) -> u128,
    reference: &dyn Fn(u128, u128) -> (u128, u32, u32),
) {
    m.load(&[instr]);
    for case in 0..CASES {
        let (a, b) = (gen(rng), gen(rng));
        m.cpu.xmm[0] = a;
        m.cpu.xmm[1] = b;
        m.cpu.mxcsr = 0x1F80;
        assert_eq!(m.run(), Ok(None), "{instr}");
        let (want, flags, care) = reference(a, b);
        let ctx = format!("{instr} case {case}\n  a = {a:#034x}\n  b = {b:#034x}");
        assert_eq!(m.cpu.xmm[0], want, "result of {ctx}\n  got {:#034x}\n  ref {want:#034x}", m.cpu.xmm[0]);
        assert_eq!(m.cpu.mxcsr & care, flags & care, "MXCSR flags of {ctx} (care {care:#x})");
        assert_eq!(m.cpu.mxcsr & !FLAGS, 0x1F80, "MXCSR control bits changed by {ctx}");
    }
}

fn lanes32(rng: &mut Rng) -> u128 {
    (0..4).fold(0, |acc, i| acc | (f32_bits(rng) as u128) << (32 * i))
}

fn lanes64(rng: &mut Rng) -> u128 {
    f64_bits(rng) as u128 | (f64_bits(rng) as u128) << 64
}

#[test]
fn scalar_and_packed_arithmetic() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF0);
    let (x0, x1) = (Register::XMM0, Register::XMM1);
    for (op, name) in OPS {
        // ss: lane 0 only, upper 96 bits of the destination preserved.
        run_xmm(&mut m, &mut rng, instr2(&format!("{name}ss_xmm_xmmm32"), x0, x1), &lanes32, &|a, b| {
            let l = arith32(op, a as u32, b as u32);
            (a & !0xFFFF_FFFF | l.r as u128, l.flags, l.care)
        });
        run_xmm(&mut m, &mut rng, instr2(&format!("{name}sd_xmm_xmmm64"), x0, x1), &lanes64, &|a, b| {
            let l = arith64(op, a as u64, b as u64);
            (a & !(u64::MAX as u128) | l.r as u128, l.flags, l.care)
        });
        // Packed: flags are the OR over lanes; a flag is only compared when
        // every lane agrees on whether it is well defined.
        run_xmm(&mut m, &mut rng, instr2(&format!("{name}ps_xmm_xmmm128"), x0, x1), &lanes32, &|a, b| {
            let (mut r, mut f, mut care) = (0u128, 0, FLAGS);
            for i in 0..4 {
                let l = arith32(op, (a >> (32 * i)) as u32, (b >> (32 * i)) as u32);
                r |= (l.r as u128) << (32 * i);
                f |= l.flags;
                care &= l.care;
            }
            (r, f, care)
        });
        run_xmm(&mut m, &mut rng, instr2(&format!("{name}pd_xmm_xmmm128"), x0, x1), &lanes64, &|a, b| {
            let (mut r, mut f, mut care) = (0u128, 0, FLAGS);
            for i in 0..2 {
                let l = arith64(op, (a >> (64 * i)) as u64, (b >> (64 * i)) as u64);
                r |= (l.r as u128) << (64 * i);
                f |= l.flags;
                care &= l.care;
            }
            (r, f, care)
        });
    }
}

#[test]
fn comisd_and_ucomisd_flags() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF1);
    for signaling in [true, false] {
        let name = if signaling { "Comisd_xmm_xmmm64" } else { "Ucomisd_xmm_xmmm64" };
        m.load(&[instr2(name, Register::XMM0, Register::XMM1)]);
        for _ in 0..CASES {
            let (a, b) = (f64_bits(&mut rng), f64_bits(&mut rng));
            let f0 = rng.next() & STATUS;
            m.cpu.xmm[0] = a as u128;
            m.cpu.xmm[1] = b as u128;
            m.cpu.mxcsr = 0x1F80;
            m.cpu.rflags = 0x202 | f0;
            assert_eq!(m.run(), Ok(None));
            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
            let unordered = x.is_nan() || y.is_nan();
            let want = if unordered {
                ZF | PF | CF
            } else if x < y {
                CF
            } else if x == y {
                ZF
            } else {
                0
            };
            let ie = if snan64(a) || snan64(b) || (signaling && unordered) { IE } else { 0 };
            let ctx = format!("{name} {x:e} vs {y:e} ({a:#x}, {b:#x})");
            assert_eq!(m.cpu.rflags & STATUS, want, "{ctx}");
            assert_eq!(m.cpu.mxcsr & IE, ie, "IE for {ctx}");
        }
    }
}

/// Round `x` per an MXCSR / ROUNDSD rounding-control value.
fn round(x: f64, rc: u32) -> f64 {
    match rc {
        0 => x.round_ties_even(),
        1 => x.floor(),
        2 => x.ceil(),
        _ => x.trunc(),
    }
}

#[test]
fn float_to_int_conversions_all_rounding_modes() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF2);
    for (name, bits, truncate) in [
        ("Cvtsd2si_r32_xmmm64", 32, false),
        ("Cvtsd2si_r64_xmmm64", 64, false),
        ("Cvttsd2si_r32_xmmm64", 32, true),
        ("Cvttsd2si_r64_xmmm64", 64, true),
    ] {
        let dst = if bits == 32 { Register::EAX } else { Register::RAX };
        m.load(&[instr2(name, dst, Register::XMM1)]);
        for _ in 0..CASES {
            let v = if rng.bool() {
                f64_bits(&mut rng)
            } else {
                // Around the representable range edges and .5 ties.
                let edge = [2f64.powi(31), 2f64.powi(63), 1.0, 0.0][rng.below(4) as usize];
                let d = [0.0, 0.5, 1.0, -0.5, -1.0, 1.5][rng.below(6) as usize];
                let s = if rng.bool() { -1.0 } else { 1.0 };
                (s * edge + d).to_bits()
            };
            let rc = rng.below(4) as u32;
            m.cpu.xmm[1] = v as u128;
            m.cpu.gpr[0] = rng.next();
            m.cpu.mxcsr = 0x1F80 | rc << 13;
            assert_eq!(m.run(), Ok(None));
            let x = f64::from_bits(v);
            let r = round(x, if truncate { 3 } else { rc });
            let lim = 2f64.powi(bits - 1);
            let (want, ie) = if x.is_nan() || r < -lim || r >= lim {
                (1u64 << (bits - 1), IE)
            } else {
                ((r as i64 as u64) & mask(bits as u32), 0)
            };
            let ctx = format!("{name} {x:e} ({v:#x}) rc={rc}");
            assert_eq!(m.cpu.gpr[0], want, "{ctx}");
            assert_eq!(m.cpu.mxcsr & IE, ie, "IE for {ctx}");
        }
    }
}

#[test]
fn int_to_float_and_precision_conversions() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF3);
    let (x0, x1) = (Register::XMM0, Register::XMM1);
    for (name, src, bits) in [
        ("Cvtsi2sd_xmm_rm32", Register::EAX, 32),
        ("Cvtsi2sd_xmm_rm64", Register::RAX, 64),
        ("Cvtsi2ss_xmm_rm32", Register::EAX, 32),
        ("Cvtsi2ss_xmm_rm64", Register::RAX, 64),
    ] {
        let single = name.contains("ss");
        m.load(&[instr2(name, x0, src)]);
        for _ in 0..CASES {
            let v = rng.operand(bits);
            let upper = rng.next() as u128 | (rng.next() as u128) << 64;
            m.cpu.gpr[0] = v | if bits == 32 { rng.next() << 32 } else { 0 };
            m.cpu.xmm[0] = upper;
            m.cpu.mxcsr = 0x1F80;
            assert_eq!(m.run(), Ok(None));
            let i = if bits == 32 { v as u32 as i32 as i64 } else { v as i64 };
            let want = if single {
                upper & !0xFFFF_FFFF | (i as f32).to_bits() as u128
            } else {
                upper & !(u64::MAX as u128) | (i as f64).to_bits() as u128
            };
            assert_eq!(m.cpu.xmm[0], want, "{name} {i}");
        }
    }

    // cvtsd2ss rounds (and quiets/truncates NaN payloads); cvtss2sd is exact.
    run_xmm(&mut m, &mut rng, instr2("Cvtsd2ss_xmm_xmmm64", x0, x1), &lanes64, &|a, b| {
        let v = b as u64;
        let x = f64::from_bits(v);
        let r = if x.is_nan() {
            (v >> 32) as u32 & 0x8000_0000 | 0x7FC0_0000 | (v >> 29) as u32 & 0x003F_FFFF
        } else {
            (x as f32).to_bits()
        };
        (a & !0xFFFF_FFFF | r as u128, if snan64(v) { IE } else { 0 }, IE)
    });
    run_xmm(&mut m, &mut rng, instr2("Cvtss2sd_xmm_xmmm32", x0, x1), &lanes32, &|a, b| {
        let v = b as u32;
        let x = f32::from_bits(v);
        let r = if x.is_nan() {
            (v as u64 & 0x8000_0000) << 32 | 0x7FF8_0000_0000_0000 | (v as u64 & 0x003F_FFFF) << 29
        } else {
            (x as f64).to_bits()
        };
        let f = if snan32(v) {
            IE
        } else if denorm32(v) {
            DE
        } else {
            0
        };
        (a & !(u64::MAX as u128) | r as u128, f, IE | DE)
    });
}

/// Finite normal values well inside the double range, plus a few specials
/// for invalid / divide-by-zero cases.
fn x87_operand(rng: &mut Rng) -> f64 {
    match rng.below(10) {
        0 => [0.0, -0.0, f64::INFINITY, f64::NEG_INFINITY, -1.0][rng.below(5) as usize],
        1 => (rng.next() as i64 >> 30) as f64 + 0.5,
        _ => f64::from_bits(rng.next() & 0x800F_FFFF_FFFF_FFFF | (1023 - 60 + rng.below(120)) << 52),
    }
}

#[test]
fn rcp_and_rsqrt_are_correctly_rounded() {
    use binb_x86::fp::{self, Env, Op, F32};
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xC0_FF_EE);
    let (x0, x1) = (Register::XMM0, Register::XMM1);
    for (name, rsqrt) in [("Rcpss_xmm_xmmm32", false), ("Rsqrtss_xmm_xmmm32", true)] {
        run_xmm(&mut m, &mut rng, instr2(name, x0, x1), &lanes32, &move |a, b| {
            let v = b as u32;
            let mut fl = 0u32;
            let env = Env::nearest();
            let r = if rsqrt {
                let s = fp::sqrt::<F32>(v as u128, env, &mut fl);
                fp::arith::<F32>(Op::Div, 1.0f32.to_bits() as u128, s, env, &mut fl) as u32
            } else {
                fp::arith::<F32>(Op::Div, 1.0f32.to_bits() as u128, v as u128, env, &mut fl) as u32
            };
            // Also agree with the host for ordinary finite values.
            let host = {
                let f = f32::from_bits(v);
                if f.is_finite() && f != 0.0 && !(rsqrt && f < 0.0) {
                    let h = if rsqrt { 1.0 / f.sqrt() } else { 1.0 / f };
                    Some(h.to_bits())
                } else {
                    None
                }
            };
            if let Some(h) = host {
                assert_eq!(r, h, "{name} softfloat vs host for {v:#x}");
            }
            (a & !0xFFFF_FFFF | r as u128, fl, IE | ZE | DE | 0x38)
        });
    }
}

#[test]
fn x87_precision_control_matches_host() {
    use binb_x86::iced_x86::MemoryOperand;
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF5);
    let at = |d| MemoryOperand::with_base_displ(Register::RBX, d);
    let fld = |d| Instruction::with1(code("Fld_m64fp"), at(d)).unwrap();
    let fstp = Instruction::with1(code("Fstp_m64fp"), at(16)).unwrap();
    for (name, op) in [("Faddp", Op::Add), ("Fsubp", Op::Sub), ("Fmulp", Op::Mul), ("Fdivp", Op::Div), ("Fsqrt", Op::Sqrt)] {
        let arith = if op == Op::Sqrt {
            Instruction::with(code("Fsqrt"))
        } else {
            Instruction::with2(code(&format!("{name}_sti_st0")), Register::ST1, Register::ST0).unwrap()
        };
        let prog: Vec<Instruction> =
            if op == Op::Sqrt { vec![fld(8), arith, fstp] } else { vec![fld(0), fld(8), arith, fstp] };
        m.load(&prog);
        for _ in 0..CASES {
            let (x, y) = (x87_operand(&mut rng), x87_operand(&mut rng));
            m.mem.write(DATA, &x.to_le_bytes()).unwrap();
            m.mem.write(DATA + 8, &y.to_le_bytes()).unwrap();
            m.cpu.gpr[3] = DATA;
            m.cpu.x87 = Default::default();
            m.cpu.x87.cw = 0x027F; // double precision, nearest, all masked
            assert_eq!(m.run(), Ok(None), "{name}");
            let got = m.mem.read_u64(DATA + 16).unwrap();
            let l = arith64(op, x.to_bits(), y.to_bits());
            let ctx = format!("{name} {x:e} {y:e}");
            assert_eq!(got, l.r, "{ctx}: got {:e}, host {:e}", f64::from_bits(got), f64::from_bits(l.r));
            assert_eq!(m.cpu.x87.sw as u32 & (IE | ZE), l.flags & (IE | ZE), "FSW of {ctx}");
            assert_eq!(m.cpu.x87.top, 0, "stack not balanced after {ctx}");
        }
    }

    // Single precision control against host f32.
    let fld32 = |d| Instruction::with1(code("Fld_m32fp"), at(d)).unwrap();
    let fstp32 = Instruction::with1(code("Fstp_m32fp"), at(16)).unwrap();
    for (name, op) in [("Faddp", Op::Add), ("Fsubp", Op::Sub), ("Fmulp", Op::Mul), ("Fdivp", Op::Div), ("Fsqrt", Op::Sqrt)] {
        let arith = if op == Op::Sqrt {
            Instruction::with(code("Fsqrt"))
        } else {
            Instruction::with2(code(&format!("{name}_sti_st0")), Register::ST1, Register::ST0).unwrap()
        };
        let prog: Vec<Instruction> =
            if op == Op::Sqrt { vec![fld32(8), arith, fstp32] } else { vec![fld32(0), fld32(8), arith, fstp32] };
        m.load(&prog);
        for _ in 0..CASES {
            let mut operand = || match rng.below(10) {
                0 => [0.0f32, -0.0, f32::INFINITY, -1.0][rng.below(4) as usize].to_bits(),
                _ => rng.next() as u32 & 0x807F_FFFF | (127 - 30 + rng.below(60) as u32) << 23,
            };
            let (x, y) = (operand(), operand());
            m.mem.write(DATA, &x.to_le_bytes()).unwrap();
            m.mem.write(DATA + 8, &y.to_le_bytes()).unwrap();
            m.cpu.gpr[3] = DATA;
            m.cpu.x87 = Default::default();
            m.cpu.x87.cw = 0x007F;
            assert_eq!(m.run(), Ok(None), "{name}");
            let got = m.mem.read_u32(DATA + 16).unwrap();
            let l = arith32(op, x, y);
            let (fx, fy) = (f32::from_bits(x), f32::from_bits(y));
            assert_eq!(got, l.r, "{name} {fx:e} {fy:e} (single): got {:e}", f32::from_bits(got));
        }
    }

    // fistp honours FCW.RC; out-of-range and NaN store the integer indefinite.
    m.load(&[fld(8), Instruction::with1(code("Fistp_m64int"), at(16)).unwrap()]);
    for _ in 0..CASES {
        let y = if rng.bool() { x87_operand(&mut rng) } else { (rng.next() as i64 >> rng.below(64)) as f64 + 0.5 };
        let rc = rng.below(4) as u32;
        m.mem.write(DATA + 8, &y.to_le_bytes()).unwrap();
        m.cpu.gpr[3] = DATA;
        m.cpu.x87 = Default::default();
        m.cpu.x87.cw = 0x037F | (rc as u16) << 10;
        assert_eq!(m.run(), Ok(None));
        let r = round(y, rc);
        let (want, ie) = if r.is_nan() || !(-(2f64.powi(63))..2f64.powi(63)).contains(&r) {
            (i64::MIN, IE)
        } else {
            (r as i64, 0)
        };
        let got = m.mem.read_u64(DATA + 16).unwrap() as i64;
        assert_eq!(got, want, "fistp {y:e} rc={rc}");
        assert_eq!(m.cpu.x87.sw as u32 & IE, ie, "IE of fistp {y:e}");
    }
}

#[test]
fn roundsd_and_roundps() {
    let mut m = Machine::new(Mode::Bits64);
    let mut rng = Rng(0xF4);
    for imm in 0..16u32 {
        let rc = imm & 3;
        let i = Instruction::with3(code("Roundsd_xmm_xmmm64_imm8"), Register::XMM0, Register::XMM1, imm).unwrap();
        // imm bit 2 selects MXCSR.RC, which stays at nearest here.
        let mode = if imm & 4 != 0 { 0 } else { rc };
        run_xmm(&mut m, &mut rng, i, &lanes64, &move |a, b| {
            let v = b as u64;
            let x = f64::from_bits(v);
            let r = if x.is_nan() { v | Q64 } else { round(x, mode).to_bits() };
            (a & !(u64::MAX as u128) | r as u128, if snan64(v) { IE } else { 0 }, IE)
        });
        let i = Instruction::with3(code("Roundps_xmm_xmmm128_imm8"), Register::XMM0, Register::XMM1, imm).unwrap();
        run_xmm(&mut m, &mut rng, i, &lanes32, &move |_, b| {
            let (mut r, mut f) = (0u128, 0);
            for l in 0..4 {
                let v = (b >> (32 * l)) as u32;
                let x = f32::from_bits(v);
                let o = if x.is_nan() { v | Q32 } else { (round(x as f64, mode) as f32).to_bits() };
                r |= (o as u128) << (32 * l);
                f |= if snan32(v) { IE } else { 0 };
            }
            (r, f, IE)
        });
    }
}
