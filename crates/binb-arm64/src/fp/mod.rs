//! IEEE-754 scalar FP for AArch64, via `rustc_apfloat`.

use std::cmp::Ordering;
use std::ops::Neg;

use rustc_apfloat::ieee::{Double, Single};
use rustc_apfloat::{Float, FloatConvert, Round, Status, StatusAnd};

pub type F32 = Single;
pub type F64 = Double;

#[derive(Clone, Copy, Debug)]
pub struct Env {
    pub round: Round,
}

impl Env {
    pub fn from_fpcr(fpcr: u32) -> Env {
        Env {
            round: match (fpcr >> 22) & 3 {
                0 => Round::NearestTiesToEven,
                1 => Round::TowardPositive,
                2 => Round::TowardNegative,
                _ => Round::TowardZero,
            },
        }
    }

    pub fn nearest() -> Env {
        Env {
            round: Round::NearestTiesToEven,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

fn finish<F: Float>(r: StatusAnd<F>, fpsr: &mut u32) -> u128 {
    let st = r.status;
    if st.intersects(Status::INVALID_OP) {
        *fpsr |= 1 << 0;
    }
    if st.intersects(Status::DIV_BY_ZERO) {
        *fpsr |= 1 << 1;
    }
    if st.intersects(Status::OVERFLOW) {
        *fpsr |= 1 << 2;
    }
    if st.intersects(Status::UNDERFLOW) {
        *fpsr |= 1 << 3;
    }
    if st.intersects(Status::INEXACT) {
        *fpsr |= 1 << 4;
    }
    r.value.to_bits()
}

pub fn arith<F: Float>(op: Op, a: u128, b: u128, env: Env, fpsr: &mut u32) -> u128 {
    let fa = F::from_bits(a);
    let fb = F::from_bits(b);
    let r = match op {
        Op::Add => fa.add_r(fb, env.round),
        Op::Sub => fa.sub_r(fb, env.round),
        Op::Mul => fa.mul_r(fb, env.round),
        Op::Div => fa.div_r(fb, env.round),
    };
    finish(r, fpsr)
}

pub fn muladd<F: Float + Neg<Output = F>>(
    a: u128,
    b: u128,
    c: u128,
    negate_prod: bool,
    negate_c: bool,
    env: Env,
    fpsr: &mut u32,
) -> u128 {
    let mut fa = F::from_bits(a);
    let fb = F::from_bits(b);
    let mut fc = F::from_bits(c);
    if negate_prod {
        fa = -fa;
    }
    if negate_c {
        fc = -fc;
    }
    let r = fa.mul_add_r(fb, fc, env.round);
    finish(r, fpsr)
}

/// Square root via host math (RNE); good enough for musl paths that touch FSQRT.
pub fn sqrt_f32(a: u32, fpsr: &mut u32) -> u32 {
    let x = f32::from_bits(a);
    if x.is_nan() {
        *fpsr |= 1 << 0;
        return a | 0x0040_0000;
    }
    if x < 0.0 {
        *fpsr |= 1 << 0;
        return 0x7FC0_0000;
    }
    x.sqrt().to_bits()
}

pub fn sqrt_f64(a: u64, fpsr: &mut u32) -> u64 {
    let x = f64::from_bits(a);
    if x.is_nan() {
        *fpsr |= 1 << 0;
        return a | 0x0008_0000_0000_0000;
    }
    if x < 0.0 {
        *fpsr |= 1 << 0;
        return 0x7FF8_0000_0000_0000;
    }
    x.sqrt().to_bits()
}

pub fn abs_bits(raw: u128, is_double: bool) -> u128 {
    if is_double {
        raw & !(1u128 << 63)
    } else {
        raw & !(1u128 << 31)
    }
}

pub fn neg_bits(raw: u128, is_double: bool) -> u128 {
    if is_double {
        raw ^ (1u128 << 63)
    } else {
        raw ^ (1u128 << 31)
    }
}

/// FPCompare → (N, Z, C, V) per ARM.
pub fn compare<F: Float>(a: u128, b: u128, signal_nans: bool, fpsr: &mut u32) -> (bool, bool, bool, bool) {
    let fa = F::from_bits(a);
    let fb = F::from_bits(b);
    if fa.is_nan() || fb.is_nan() {
        if signal_nans || fa.is_signaling() || fb.is_signaling() {
            *fpsr |= 1 << 0;
        }
        return (false, false, true, true);
    }
    match fa.partial_cmp(&fb) {
        Some(Ordering::Less) => (true, false, false, false),
        Some(Ordering::Equal) => (false, true, true, false),
        Some(Ordering::Greater) => (false, false, true, false),
        None => (false, false, true, true),
    }
}

pub fn from_i64<F: Float>(val: i64, env: Env, fpsr: &mut u32) -> u128 {
    finish(F::from_i128_r(val as i128, env.round), fpsr)
}

pub fn from_u64<F: Float>(val: u64, env: Env, fpsr: &mut u32) -> u128 {
    finish(F::from_u128_r(val as u128, env.round), fpsr)
}

pub fn to_i64_rz<F: Float>(raw: u128, fpsr: &mut u32) -> i64 {
    let mut exact = false;
    let r = F::from_bits(raw).to_i128_r(64, Round::TowardZero, &mut exact);
    if r.status.intersects(Status::INVALID_OP) {
        *fpsr |= 1 << 0;
    }
    r.value as i64
}

pub fn to_u64_rz<F: Float>(raw: u128, fpsr: &mut u32) -> u64 {
    let mut exact = false;
    let r = F::from_bits(raw).to_u128_r(64, Round::TowardZero, &mut exact);
    if r.status.intersects(Status::INVALID_OP) {
        *fpsr |= 1 << 0;
    }
    r.value as u64
}

pub fn fcvt_s_to_d(raw: u32, fpsr: &mut u32) -> u64 {
    let mut loses = false;
    let r: StatusAnd<F64> = FloatConvert::<F64>::convert(F32::from_bits(raw as u128), &mut loses);
    if loses {
        *fpsr |= 1 << 4;
    }
    r.value.to_bits() as u64
}

pub fn fcvt_d_to_s(raw: u64, env: Env, fpsr: &mut u32) -> u32 {
    let mut loses = false;
    let r: StatusAnd<F32> =
        FloatConvert::<F32>::convert_r(F64::from_bits(raw as u128), env.round, &mut loses);
    finish(r, fpsr) as u32
}

/// Raise [`crate::Exception::FpTrap`] if any sticky FPSR bit has its FPCR enable set.
pub fn maybe_trap(cpu: &crate::cpu::Cpu) -> Result<(), crate::Exception> {
    for bit in 0..5u32 {
        if cpu.fpsr & (1 << bit) != 0 && cpu.fp_trap_enabled(bit) {
            return Err(crate::Exception::FpTrap { bit });
        }
    }
    Ok(())
}
