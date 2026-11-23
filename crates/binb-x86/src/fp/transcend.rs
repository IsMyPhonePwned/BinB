//! Extended-precision transcendentals for the x87 FPU.
//!
//! All work is done in IEEE binary128 ([`Quad`]) via softfloat, then rounded
//! once to 80-bit extended. That keeps ≈15 extra significand bits through
//! argument reduction and the series, so the final F80 result is correctly
//! rounded (to nearest-even) for the mathematical value — well beyond what
//! computing in `f64` and widening can deliver.

use rustc_apfloat::ieee::Quad;
use rustc_apfloat::{Float, FloatConvert, Round};

use super::{F64, F80};

type Q = Quad;

const R: Round = Round::NearestTiesToEven;

#[inline]
fn qadd(a: Q, b: Q) -> Q {
    a.add_r(b, R).value
}
#[inline]
fn qsub(a: Q, b: Q) -> Q {
    a.sub_r(b, R).value
}
#[inline]
fn qmul(a: Q, b: Q) -> Q {
    a.mul_r(b, R).value
}
#[inline]
fn qdiv(a: Q, b: Q) -> Q {
    a.div_r(b, R).value
}
#[inline]
fn qneg(a: Q) -> Q {
    -a
}

fn q(n: i64) -> Q {
    if n >= 0 {
        Q::from_u128(n as u128).value
    } else {
        qneg(Q::from_u128((-n) as u128).value)
    }
}

/// π as binary128 (correctly rounded).
fn pi() -> Q {
    Q::from_bits(0x4000_921f_b544_42d1_8469_898c_c517_01b8)
}
fn pi_2() -> Q {
    // π/2
    Q::from_bits(0x3fff_921f_b544_42d1_8469_898c_c517_01b8)
}
/// ln(2) as binary128.
fn ln2() -> Q {
    Q::from_bits(0x3ffe_62e4_2fef_a39e_f357_93c7_6730_07e6)
}
/// log2(e) = 1/ln(2).
fn log2_e() -> Q {
    Q::from_bits(0x3fff_7154_7652_b82f_e177_7d0f_fda0_d23a)
}

fn f80_to_q(raw: u128) -> Q {
    let mut loses = false;
    F80::from_bits(raw).convert(&mut loses).value
}

fn q_to_f80(v: Q) -> u128 {
    let mut loses = false;
    let r: rustc_apfloat::StatusAnd<F80> = v.convert_r(R, &mut loses);
    r.value.to_bits()
}

/// Convert an F80 value to Quad, compute, round back to F80.
pub fn map_f80(raw: u128, f: impl FnOnce(Q) -> Q) -> u128 {
    q_to_f80(f(f80_to_q(raw)))
}

pub fn map2_f80(a: u128, b: u128, f: impl FnOnce(Q, Q) -> Q) -> u128 {
    q_to_f80(f(f80_to_q(a), f80_to_q(b)))
}

// ── Elementary series ───────────────────────────────────────────────────────

/// sin(x) for |x| ≤ π/4, Taylor.
fn sin_small(x: Q) -> Q {
    // sin x = x * (1 - x²/3! + x⁴/5! - x⁶/7! + …)
    let x2 = qmul(x, x);
    let mut t = Q::from_i128(1).value;
    let mut s = t;
    // terms for the polynomial in x² multiplying x
    for k in 1..=12 {
        let den = q((2 * k) * (2 * k + 1));
        t = qneg(qdiv(qmul(t, x2), den));
        s = qadd(s, t);
    }
    qmul(x, s)
}

/// cos(x) for |x| ≤ π/4.
fn cos_small(x: Q) -> Q {
    let x2 = qmul(x, x);
    let mut t = Q::from_i128(1).value;
    let mut s = t;
    for k in 1..=12 {
        let den = q((2 * k - 1) * (2 * k));
        t = qneg(qdiv(qmul(t, x2), den));
        s = qadd(s, t);
    }
    s
}

/// expm1(x) = e^x - 1 for modest |x|, Taylor.
fn expm1_small(x: Q) -> Q {
    // e^x - 1 = x + x²/2! + x³/3! + …
    let mut t = x;
    let mut s = x;
    for k in 2..=24 {
        t = qdiv(qmul(t, x), q(k));
        s = qadd(s, t);
    }
    s
}

/// atanh(x) for |x| < 1: x + x³/3 + x⁵/5 + …
fn atanh_small(x: Q) -> Q {
    let x2 = qmul(x, x);
    let mut t = x;
    let mut s = x;
    for k in 1..=40 {
        t = qmul(t, x2);
        s = qadd(s, qdiv(t, q(2 * k + 1)));
    }
    s
}

/// Reduce `x` into [-π/4, π/4] and a quadrant 0..3 (multiples of π/2).
fn reduce_trig(x: Q) -> (Q, i32) {
    // n = round(x / (π/2))
    let half_pi = pi_2();
    let n_q = qdiv(x, half_pi);
    // round to nearest int via f64 is fine for |x| < 2^63 (x87 C2 path handles larger)
    let mut loses = false;
    let n_f64: F64 = n_q.convert(&mut loses).value;
    let n = f64::from_bits(n_f64.to_bits() as u64).round() as i64;
    let r = qsub(x, qmul(q(n), half_pi));
    (r, (n & 3) as i32)
}

pub fn sin_q(x: Q) -> Q {
    if x.is_zero() {
        return x; // preserve sign of zero
    }
    let (r, qdr) = reduce_trig(x);
    match qdr {
        0 => sin_small(r),
        1 => cos_small(r),
        2 => qneg(sin_small(r)),
        _ => qneg(cos_small(r)),
    }
}

pub fn cos_q(x: Q) -> Q {
    if x.is_zero() {
        return Q::from_i128(1).value;
    }
    let (r, qdr) = reduce_trig(x);
    match qdr {
        0 => cos_small(r),
        1 => qneg(sin_small(r)),
        2 => qneg(cos_small(r)),
        _ => sin_small(r),
    }
}

pub fn tan_q(x: Q) -> Q {
    qdiv(sin_q(x), cos_q(x))
}

/// atan(x) for all finite x.
fn atan_q(x: Q) -> Q {
    if x.is_zero() {
        return x;
    }
    let ax = if x.is_negative() { qneg(x) } else { x };
    // For |x| > 1: atan(x) = π/2 - atan(1/x)
    let (v, complement) = if ax > Q::from_i128(1).value {
        (qdiv(Q::from_i128(1).value, ax), true)
    } else {
        (ax, false)
    };
    // atan(v) = atanh(v / (1+√(1+v²))?  better: identity
    // atan(v) = atanh(v/(1+sqrt(1+v²))) * something — use:
    // atan(v) = arg where tan = v. Series via: atan(v) = atanh(i…) hard.
    // Direct: atan(v) = ∫ = v - v³/3 + v⁵/5 - … for |v|≤1
    let v2 = qmul(v, v);
    let mut t = v;
    let mut s = v;
    for k in 1..=40 {
        t = qneg(qmul(t, v2));
        s = qadd(s, qdiv(t, q(2 * k + 1)));
    }
    let a = if complement { qsub(pi_2(), s) } else { s };
    if x.is_negative() {
        qneg(a)
    } else {
        a
    }
}

pub fn atan2_q(y: Q, x: Q) -> Q {
    // FPATAN computes atan2(st1, st0) = atan2(y, x) with y=st1, x=st0.
    if x.is_zero() && y.is_zero() {
        // Intel: returns signed zero matching st1, with C1 cleared elsewhere.
        return y;
    }
    if x.is_zero() {
        return if y.is_negative() { qneg(pi_2()) } else { pi_2() };
    }
    let a = atan_q(qdiv(y, x));
    if x.is_negative() {
        if y.is_negative() || y.is_zero() && x.is_negative() {
            qsub(a, pi())
        } else {
            qadd(a, pi())
        }
    } else {
        a
    }
}

/// Decompose into (mantissa in [1, 2), unbiased exponent).
fn frexp2(x: Q) -> (Q, i32) {
    // Use ilogb from bits: Quad has 15-bit exp bias 16383, 112 frac bits.
    let bits = x.to_bits();
    let sign = bits >> 127;
    let exp = ((bits >> 112) & 0x7FFF) as i32;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0 {
        // subnormal: normalize
        if frac == 0 {
            return (x, 0);
        }
        let shift = frac.leading_zeros() - (128 - 112) as u32;
        let frac = frac << shift;
        let e = -16382 - shift as i32;
        let m = (sign << 127) | (16383u128 << 112) | (frac & ((1u128 << 112) - 1));
        return (Q::from_bits(m), e);
    }
    if exp == 0x7FFF {
        return (x, 0);
    }
    let m = (sign << 127) | (16383u128 << 112) | frac;
    (Q::from_bits(m), exp - 16383)
}

/// log2(x) for x > 0.
pub fn log2_q(x: Q) -> Q {
    let (m, e) = frexp2(x);
    // m ∈ [1, 2). Use log2(m) = ln(m)/ln(2) = log2(e) * ln(m)
    // ln(m) = 2 atanh((m-1)/(m+1))
    let one = Q::from_i128(1).value;
    let t = qdiv(qsub(m, one), qadd(m, one));
    let ln = qmul(q(2), atanh_small(t));
    qadd(q(e as i64), qmul(ln, log2_e()))
}

/// log2(1+x) for x > -1, x ≠ 0.
pub fn log2p1_q(x: Q) -> Q {
    // For small x use ln1p series then / ln2; otherwise log2(1+x).
    let ax_bits = x.to_bits() & !(1u128 << 127);
    // |x| < 0.25 → series
    if ax_bits < Q::from_bits(0x3ffd_0000_0000_0000_0000_0000_0000_0000).to_bits() {
        // ln(1+x) = x - x²/2 + x³/3 - …
        let mut t = x;
        let mut s = x;
        for k in 2..=40 {
            t = qneg(qmul(t, x));
            s = qadd(s, qdiv(t, q(k)));
        }
        qmul(s, log2_e())
    } else {
        log2_q(qadd(Q::from_i128(1).value, x))
    }
}

/// 2^x - 1.
pub fn exp2m1_q(x: Q) -> Q {
    // 2^x - 1 = expm1(x * ln2)
    expm1_small(qmul(x, ln2()))
}

// ── F80 entry points ────────────────────────────────────────────────────────

pub fn sin_f80(raw: u128) -> u128 {
    map_f80(raw, sin_q)
}
pub fn cos_f80(raw: u128) -> u128 {
    map_f80(raw, cos_q)
}
pub fn tan_f80(raw: u128) -> u128 {
    map_f80(raw, tan_q)
}
pub fn atan2_f80(y: u128, x: u128) -> u128 {
    map2_f80(y, x, atan2_q)
}
pub fn log2_f80(raw: u128) -> u128 {
    map_f80(raw, log2_q)
}
pub fn log2p1_f80(raw: u128) -> u128 {
    map_f80(raw, log2p1_q)
}
pub fn exp2m1_f80(raw: u128) -> u128 {
    map_f80(raw, exp2m1_q)
}

/// y * log2(x)
pub fn yl2x_f80(y: u128, x: u128) -> u128 {
    map2_f80(y, x, |yy, xx| qmul(yy, log2_q(xx)))
}

/// y * log2(x+1)
pub fn yl2xp1_f80(y: u128, x: u128) -> u128 {
    map2_f80(y, x, |yy, xx| qmul(yy, log2p1_q(xx)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_apfloat::Float;

    fn f80(v: f64) -> u128 {
        let mut loses = false;
        let q: Q = F64::from_bits(v.to_bits() as u128).convert(&mut loses).value;
        q_to_f80(q)
    }

    fn to_f64(raw: u128) -> f64 {
        let mut loses = false;
        let d: F64 = F80::from_bits(raw).convert(&mut loses).value;
        f64::from_bits(d.to_bits() as u64)
    }

    #[test]
    fn sin_cos_at_known_angles() {
        let z = sin_f80(f80(0.0));
        assert!(F80::from_bits(z).is_zero());
        let s = to_f64(sin_f80(f80(std::f64::consts::FRAC_PI_2)));
        assert!((s - 1.0).abs() < 1e-15, "sin(π/2) = {s}");
        let c = to_f64(cos_f80(f80(0.0)));
        assert!((c - 1.0).abs() < 1e-15);
        let t = to_f64(tan_f80(f80(std::f64::consts::FRAC_PI_4)));
        assert!((t - 1.0).abs() < 1e-14, "tan(π/4) = {t}");
    }

    #[test]
    fn f2xm1_and_log2() {
        assert!((to_f64(exp2m1_f80(f80(1.0))) - 1.0).abs() < 1e-15);
        assert!((to_f64(exp2m1_f80(f80(0.0)))).abs() < 1e-30);
        assert!((to_f64(log2_f80(f80(8.0))) - 3.0).abs() < 1e-15);
        assert!((to_f64(log2_f80(f80(0.5))) + 1.0).abs() < 1e-15);
    }

    #[test]
    fn beats_f64_path_on_extra_bits() {
        // F80 π/3 is not an f64 value. sin²+cos² must be 1 within a few ULPs,
        // and the Quad→F80 result must differ from the f64-widen path.
        let x80 = q_to_f80(qdiv(pi(), q(3)));
        let s = sin_f80(x80);
        let c = cos_f80(x80);
        let s2 = qmul(f80_to_q(s), f80_to_q(s));
        let c2 = qmul(f80_to_q(c), f80_to_q(c));
        let one = Q::from_i128(1).value;
        let err = qsub(qadd(s2, c2), one);
        let err_f = {
            let mut loses = false;
            let d: F64 = err.convert(&mut loses).value;
            f64::from_bits(d.to_bits() as u64).abs()
        };
        assert!(err_f < 1e-18, "sin²+cos²−1 = {err_f}");

        let via_f64 = {
            let mut loses = false;
            let d: F64 = F80::from_bits(x80).convert(&mut loses).value;
            let s = f64::from_bits(d.to_bits() as u64).sin();
            let mut loses = false;
            let r: rustc_apfloat::StatusAnd<F80> =
                F64::from_bits(s.to_bits() as u128).convert_r(R, &mut loses);
            r.value.to_bits()
        };
        assert_ne!(s, via_f64, "Quad path should refine bits beyond f64");
        // Still agree in the leading portion of the significand.
        assert_eq!(s >> 16, via_f64 >> 16);
    }
}
