//! IEEE-754 arithmetic with x86 semantics, built on `rustc_apfloat`.
//!
//! Everything is computed in software so results are bit-identical on every
//! host (including wasm32, which cannot change the rounding mode) and the
//! MXCSR / x87 status flags are exact:
//!
//! * x86 NaN propagation (first-source NaN wins, quieted; invalid operations
//!   produce the negative "real indefinite" QNaN),
//! * denormal-operand (DE) reporting, DAZ and FTZ,
//! * all four rounding modes,
//! * correctly rounded square root,
//! * extended-precision transcendentals ([`transcend`]) for the x87 FPU.

use std::cmp::Ordering;

pub mod transcend;

use rustc_apfloat::ieee::{Double, Quad, Single, X87DoubleExtended};
use rustc_apfloat::{Float, FloatConvert, Round, Status, StatusAnd};

/// Exception flag bits, in MXCSR / x87 status word order.
pub const IE: u32 = 1 << 0;
pub const DE: u32 = 1 << 1;
pub const ZE: u32 = 1 << 2;
pub const OE: u32 = 1 << 3;
pub const UE: u32 = 1 << 4;
pub const PE: u32 = 1 << 5;

pub type F32 = Single;
pub type F64 = Double;
pub type F80 = X87DoubleExtended;

/// Rounding / denormal environment for one operation.
#[derive(Clone, Copy, Debug)]
pub struct Env {
    pub round: Round,
    /// Denormals-are-zero (inputs).
    pub daz: bool,
    /// Flush-to-zero (outputs), only effective while UE is masked.
    pub ftz: bool,
}

impl Env {
    pub fn from_mxcsr(mxcsr: u32) -> Env {
        Env {
            round: rc_to_round((mxcsr >> 13) & 3),
            daz: mxcsr & (1 << 6) != 0,
            ftz: mxcsr & (1 << 15) != 0 && mxcsr & (1 << 11) != 0,
        }
    }

    pub fn from_fcw(fcw: u16) -> Env {
        Env { round: rc_to_round(((fcw >> 10) & 3) as u32), daz: false, ftz: false }
    }

    pub fn nearest() -> Env {
        Env { round: Round::NearestTiesToEven, daz: false, ftz: false }
    }
}

pub fn rc_to_round(rc: u32) -> Round {
    match rc & 3 {
        0 => Round::NearestTiesToEven,
        1 => Round::TowardNegative,
        2 => Round::TowardPositive,
        _ => Round::TowardZero,
    }
}

/// Raw-bit properties of an IEEE format as x86 sees it.
pub trait Fp: Float + FloatConvert<Quad> + Copy {
    /// Stored fraction bits (excluding any explicit integer bit).
    const FRAC: u32;
    const SIGN: u128;
    const QUIET: u128;
    /// "Real indefinite" QNaN.
    const DEFAULT_NAN: u128;

    fn build_nan(sign: bool, frac: u128) -> u128;

    #[inline]
    fn frac_of(raw: u128) -> u128 {
        raw & ((1u128 << Self::FRAC) - 1)
    }
}

impl Fp for Single {
    const FRAC: u32 = 23;
    const SIGN: u128 = 1 << 31;
    const QUIET: u128 = 1 << 22;
    const DEFAULT_NAN: u128 = 0xFFC0_0000;
    fn build_nan(sign: bool, frac: u128) -> u128 {
        ((sign as u128) << 31) | (0xFF << 23) | (frac & 0x7F_FFFF)
    }
}

impl Fp for Double {
    const FRAC: u32 = 52;
    const SIGN: u128 = 1 << 63;
    const QUIET: u128 = 1 << 51;
    const DEFAULT_NAN: u128 = 0xFFF8_0000_0000_0000;
    fn build_nan(sign: bool, frac: u128) -> u128 {
        ((sign as u128) << 63) | (0x7FF << 52) | (frac & ((1 << 52) - 1))
    }
}

impl Fp for X87DoubleExtended {
    const FRAC: u32 = 63;
    const SIGN: u128 = 1 << 79;
    const QUIET: u128 = 1 << 62;
    const DEFAULT_NAN: u128 = 0xFFFF_C000_0000_0000_0000;
    fn build_nan(sign: bool, frac: u128) -> u128 {
        ((sign as u128) << 79) | (0x7FFF << 64) | (1 << 63) | (frac & ((1 << 63) - 1))
    }
}

#[inline]
pub fn quiet<F: Fp>(raw: u128) -> u128 {
    raw | F::QUIET
}

#[inline]
fn signed_zero<F: Fp>(neg: bool) -> F {
    if neg {
        -F::ZERO
    } else {
        F::ZERO
    }
}

/// Apply DAZ to an input.
#[inline]
fn daz<F: Fp>(v: F, env: Env) -> F {
    if env.daz && v.is_denormal() {
        signed_zero::<F>(v.is_negative())
    } else {
        v
    }
}

/// Translate an apfloat status into x86 flags and apply FTZ.
#[inline]
fn finish<F: Fp>(r: StatusAnd<F>, env: Env, flags: &mut u32) -> u128 {
    let st = r.status;
    let mut v = r.value;
    if st.intersects(Status::INVALID_OP) {
        *flags |= IE;
        return F::DEFAULT_NAN;
    }
    if st.intersects(Status::DIV_BY_ZERO) {
        *flags |= ZE;
    }
    if st.intersects(Status::OVERFLOW) {
        *flags |= OE | PE;
    }
    if st.intersects(Status::UNDERFLOW) {
        *flags |= UE;
    }
    if st.intersects(Status::INEXACT) {
        *flags |= PE;
    }
    if env.ftz && (v.is_denormal() || (st.intersects(Status::UNDERFLOW) && v.is_zero())) {
        v = signed_zero::<F>(v.is_negative());
        *flags |= UE | PE;
    }
    v.to_bits()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

/// Two-operand arithmetic with SSE NaN rules.
pub fn arith<F: Fp>(op: Op, a: u128, b: u128, env: Env, flags: &mut u32) -> u128 {
    let fa = F::from_bits(a);
    let fb = F::from_bits(b);
    if fa.is_nan() || fb.is_nan() {
        if fa.is_signaling() || fb.is_signaling() {
            *flags |= IE;
        }
        return if fa.is_nan() { quiet::<F>(a) } else { quiet::<F>(b) };
    }
    if !env.daz && (fa.is_denormal() || fb.is_denormal()) {
        *flags |= DE;
    }
    let (fa, fb) = (daz(fa, env), daz(fb, env));
    let r = match op {
        Op::Add => fa.add_r(fb, env.round),
        Op::Sub => fa.sub_r(fb, env.round),
        Op::Mul => fa.mul_r(fb, env.round),
        Op::Div => fa.div_r(fb, env.round),
    };
    finish(r, env, flags)
}

/// Correctly rounded square root.
pub fn sqrt<F: Fp>(a: u128, env: Env, flags: &mut u32) -> u128
where
    Quad: FloatConvert<F>,
{
    let fa = F::from_bits(a);
    if fa.is_nan() {
        if fa.is_signaling() {
            *flags |= IE;
        }
        return quiet::<F>(a);
    }
    if !env.daz && fa.is_denormal() {
        *flags |= DE;
    }
    let fa = daz(fa, env);
    if fa.is_zero() {
        return fa.to_bits();
    }
    if fa.is_negative() {
        *flags |= IE;
        return F::DEFAULT_NAN;
    }
    if fa.is_infinite() {
        return fa.to_bits();
    }
    let mut loses = false;
    let q: Quad = fa.convert(&mut loses).value;
    let bits = q.to_bits();
    let exp = ((bits >> 112) & 0x7FFF) as i64;
    let mut m = (1u128 << 112) | (bits & ((1u128 << 112) - 1));
    let mut e = exp - 16383 - 112;
    let tz = m.trailing_zeros();
    m >>= tz;
    e += tz as i64;
    if e & 1 != 0 {
        m <<= 1;
        e -= 1;
    }
    // Pad so the integer root has >= 70 significant bits (F80 + guard bits).
    let mbits = 128 - m.leading_zeros();
    let zeros = (141u32.saturating_sub(mbits) + 1) & !1;
    let (root, exact) = isqrt_shifted(m, zeros);
    let r = (root << 1) | (!exact) as u128;
    let scale = (e - zeros as i64) / 2 - 1;
    let rq = Quad::from_u128(r).value.scalbn(scale as i32);
    let out: StatusAnd<F> = rq.convert_r(env.round, &mut loses);
    finish(out, env, flags)
}

/// floor(sqrt(m << zeros)) and whether it was exact. `zeros` must be even.
fn isqrt_shifted(m: u128, zeros: u32) -> (u128, bool) {
    let mbits = 128 - m.leading_zeros();
    let total = (mbits + zeros + 1) & !1;
    let mut r: u128 = 0;
    let mut q: u128 = 0;
    let mut p = total;
    while p > 0 {
        p -= 2;
        let pair = if p >= zeros { (m >> (p - zeros)) & 3 } else { 0 };
        r = (r << 2) | pair;
        let t = (q << 2) | 1;
        if r >= t {
            r -= t;
            q = (q << 1) | 1;
        } else {
            q <<= 1;
        }
    }
    (q, r == 0)
}

/// Ordered comparison. `signal_qnan` selects the signalling predicates
/// (COMIS*, CMP LT/LE/NLT/NLE) that raise IE on any NaN.
pub fn compare<F: Fp>(a: u128, b: u128, env: Env, signal_qnan: bool, flags: &mut u32) -> Option<Ordering> {
    let fa = F::from_bits(a);
    let fb = F::from_bits(b);
    if fa.is_nan() || fb.is_nan() {
        if signal_qnan || fa.is_signaling() || fb.is_signaling() {
            *flags |= IE;
        }
        return None;
    }
    if !env.daz && (fa.is_denormal() || fb.is_denormal()) {
        *flags |= DE;
    }
    daz(fa, env).partial_cmp(&daz(fb, env))
}

/// MIN/MAX with SSE semantics: any NaN or equal values return the second
/// operand; NaNs raise IE.
pub fn min_max<F: Fp>(a: u128, b: u128, max: bool, env: Env, flags: &mut u32) -> u128 {
    let fa = F::from_bits(a);
    let fb = F::from_bits(b);
    if fa.is_nan() || fb.is_nan() {
        *flags |= IE;
        return b;
    }
    if !env.daz && (fa.is_denormal() || fb.is_denormal()) {
        *flags |= DE;
    }
    let (da, db) = (daz(fa, env), daz(fb, env));
    let pick_a = if max { da > db } else { da < db };
    let r = if pick_a { a } else { b };
    // With DAZ, a denormal result is returned as zero.
    let fr = F::from_bits(r);
    if env.daz && fr.is_denormal() {
        signed_zero::<F>(fr.is_negative()).to_bits()
    } else {
        r
    }
}

/// Convert between formats (CVTSS2SD, CVTSD2SS, FLD/FST m32/m64...).
pub fn convert<A: Fp + FloatConvert<B>, B: Fp>(a: u128, env: Env, check_de: bool, flags: &mut u32) -> u128 {
    let fa = A::from_bits(a);
    if fa.is_nan() {
        if fa.is_signaling() {
            *flags |= IE;
        }
        let neg = a & A::SIGN != 0;
        let frac = A::frac_of(a);
        let frac = if B::FRAC >= A::FRAC { frac << (B::FRAC - A::FRAC) } else { frac >> (A::FRAC - B::FRAC) };
        return B::build_nan(neg, frac | B::QUIET);
    }
    if check_de && !env.daz && fa.is_denormal() {
        *flags |= DE;
    }
    let fa = daz(fa, env);
    let mut loses = false;
    let r: StatusAnd<B> = fa.convert_r(env.round, &mut loses);
    finish(r, env, flags)
}

/// Float to signed integer of `width` bits. Out-of-range and NaN produce the
/// "integer indefinite" (most negative value) and raise IE.
pub fn to_int<F: Fp>(a: u128, width: usize, round: Round, env: Env, flags: &mut u32) -> u64 {
    let indefinite = 1u64 << (width - 1);
    let fa = F::from_bits(a);
    if fa.is_nan() {
        *flags |= IE;
        return indefinite;
    }
    let fa = daz(fa, env);
    let mut exact = false;
    let r = fa.to_i128_r(width, round, &mut exact);
    if r.status.intersects(Status::INVALID_OP) {
        *flags |= IE;
        return indefinite;
    }
    if r.status.intersects(Status::INEXACT) {
        *flags |= PE;
    }
    let m = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
    (r.value as u64) & m
}

/// Signed integer to float.
pub fn from_int<F: Fp>(v: i64, env: Env, flags: &mut u32) -> u128 {
    let r = F::from_i128_r(v as i128, env.round);
    finish(r, Env { ftz: false, ..env }, flags)
}

/// ROUNDSS/ROUNDSD/FRNDINT: round to an integral value in the same format.
pub fn round_integral<F: Fp>(a: u128, round: Round, suppress_pe: bool, env: Env, flags: &mut u32) -> u128 {
    let fa = F::from_bits(a);
    if fa.is_nan() {
        if fa.is_signaling() {
            *flags |= IE;
        }
        return quiet::<F>(a);
    }
    let fa = daz(fa, env);
    let r = fa.round_to_integral(round);
    if r.status.intersects(Status::INEXACT) && !suppress_pe {
        *flags |= PE;
    }
    r.value.to_bits()
}

#[inline]
pub fn is_nan<F: Fp>(raw: u128) -> bool {
    F::from_bits(raw).is_nan()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(v: f64) -> u128 {
        v.to_bits() as u128
    }

    #[test]
    fn add_sets_inexact() {
        let mut f = 0;
        let r = arith::<F64>(Op::Add, d(0.1), d(0.2), Env::nearest(), &mut f);
        assert_eq!(r as u64, (0.1f64 + 0.2).to_bits());
        assert_eq!(f, PE);
    }

    #[test]
    fn invalid_gives_indefinite() {
        let mut f = 0;
        let r = arith::<F64>(Op::Sub, d(f64::INFINITY), d(f64::INFINITY), Env::nearest(), &mut f);
        assert_eq!(r as u64, 0xFFF8_0000_0000_0000);
        assert_eq!(f, IE);
    }

    #[test]
    fn first_nan_wins_and_is_quieted() {
        let mut f = 0;
        let snan = 0x7FF0_0000_0000_0001u128;
        let qnan = 0x7FF8_0000_0000_0002u128;
        assert_eq!(arith::<F64>(Op::Mul, snan, qnan, Env::nearest(), &mut f), 0x7FF8_0000_0000_0001);
        assert_eq!(f, IE);
        f = 0;
        assert_eq!(arith::<F64>(Op::Mul, d(1.0), qnan, Env::nearest(), &mut f), qnan);
        assert_eq!(f, 0);
    }

    #[test]
    fn sqrt_is_correctly_rounded() {
        for &v in &[2.0f64, 3.0, 0.5, 1e-310, 1e300, 123456789.0, 2.0f64.powi(-1074)] {
            let mut f = 0;
            let r = sqrt::<F64>(d(v), Env::nearest(), &mut f);
            assert_eq!(r as u64, v.sqrt().to_bits(), "sqrt({v})");
        }
        for &v in &[2.0f32, 3.0, 1e-40, 7.0] {
            let mut f = 0;
            let r = sqrt::<F32>(v.to_bits() as u128, Env::nearest(), &mut f);
            assert_eq!(r as u32, v.sqrt().to_bits(), "sqrt({v})");
        }
        let mut f = 0;
        assert_eq!(sqrt::<F64>(d(4.0), Env::nearest(), &mut f) as u64, 2.0f64.to_bits());
        assert_eq!(f, 0);
    }

    #[test]
    fn cvt_out_of_range_is_indefinite() {
        let mut f = 0;
        assert_eq!(to_int::<F64>(d(1e20), 32, Round::TowardZero, Env::nearest(), &mut f), 0x8000_0000);
        assert_eq!(f, IE);
        f = 0;
        assert_eq!(to_int::<F64>(d(-2.5), 32, Round::NearestTiesToEven, Env::nearest(), &mut f), (-2i32) as u32 as u64);
        assert_eq!(f, PE);
    }

    #[test]
    fn narrowing_nan_keeps_top_payload() {
        let mut f = 0;
        let r = convert::<F64, F32>(0x7FF4_0000_0000_0000, Env::nearest(), true, &mut f);
        assert_eq!(r, 0x7FE0_0000);
        assert_eq!(f, IE);
    }
}
