//! SSE / SSE2 / SSE3 / SSE4.1 floating point: arithmetic, comparisons,
//! conversions and rounding. All results go through `crate::fp` so they are
//! bit-exact and MXCSR flags are precise.

use std::cmp::Ordering;

use iced_x86::Mnemonic;
use rustc_apfloat::Round;

use super::{lane, set_lane};
use crate::cpu::{AF, CF, OF, PF, SF, ZF};
use crate::exec::ops::Ctx;
use crate::exec::R;
use crate::fp::{self, Env, Op, F32, F64};

pub(super) fn handles(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Addps | Addss | Addpd | Addsd | Subps | Subss | Subpd | Subsd | Mulps | Mulss | Mulpd | Mulsd | Divps
            | Divss | Divpd | Divsd | Minps | Minss | Minpd | Minsd | Maxps | Maxss | Maxpd | Maxsd | Sqrtps
            | Sqrtss | Sqrtpd | Sqrtsd | Rcpps | Rcpss | Rsqrtps | Rsqrtss | Cmpps | Cmpss | Cmppd | Cmpsd
            | Comiss | Comisd | Ucomiss | Ucomisd | Addsubps | Addsubpd | Haddps | Haddpd | Hsubps | Hsubpd
            | Dpps | Dppd | Roundps | Roundss | Roundpd | Roundsd | Cvtsi2ss | Cvtsi2sd | Cvtss2si | Cvtsd2si
            | Cvttss2si | Cvttsd2si | Cvtss2sd | Cvtsd2ss | Cvtps2pd | Cvtpd2ps | Cvtdq2ps | Cvtps2dq
            | Cvttps2dq | Cvtdq2pd | Cvtpd2dq | Cvttpd2dq | Cvtpi2ps | Cvtps2pi | Cvttps2pi | Cvtpi2pd
            | Cvtpd2pi | Cvttpd2pi
    )
}

/// Lane size and count of an arithmetic mnemonic, from its suffix.
fn shape(m: Mnemonic) -> (usize, usize) {
    use Mnemonic::*;
    match m {
        Addps | Subps | Mulps | Divps | Minps | Maxps | Sqrtps | Rcpps | Rsqrtps | Cmpps | Addsubps | Haddps
        | Hsubps | Dpps | Roundps => (4, 4),
        Addss | Subss | Mulss | Divss | Minss | Maxss | Sqrtss | Rcpss | Rsqrtss | Cmpss | Roundss => (4, 1),
        Addpd | Subpd | Mulpd | Divpd | Minpd | Maxpd | Sqrtpd | Cmppd | Addsubpd | Haddpd | Hsubpd | Dppd
        | Roundpd => (8, 2),
        _ => (8, 1),
    }
}

fn op_of(m: Mnemonic) -> Option<Op> {
    use Mnemonic::*;
    Some(match m {
        Addps | Addss | Addpd | Addsd => Op::Add,
        Subps | Subss | Subpd | Subsd => Op::Sub,
        Mulps | Mulss | Mulpd | Mulsd => Op::Mul,
        Divps | Divss | Divpd | Divsd => Op::Div,
        _ => return None,
    })
}

#[inline]
fn arith(size: usize, op: Op, a: u64, b: u64, env: Env, f: &mut u32) -> u64 {
    if size == 4 {
        fp::arith::<F32>(op, a as u128, b as u128, env, f) as u64
    } else {
        fp::arith::<F64>(op, a as u128, b as u128, env, f) as u64
    }
}

#[inline]
fn cmp(size: usize, a: u64, b: u64, env: Env, signal: bool, f: &mut u32) -> Option<Ordering> {
    if size == 4 {
        fp::compare::<F32>(a as u128, b as u128, env, signal, f)
    } else {
        fp::compare::<F64>(a as u128, b as u128, env, signal, f)
    }
}

/// CMPPS predicate (legacy encodings use imm8[2:0]).
fn predicate(imm: u8, o: Option<Ordering>) -> bool {
    match imm & 7 {
        0 => o == Some(Ordering::Equal),
        1 => o == Some(Ordering::Less),
        2 => matches!(o, Some(Ordering::Less | Ordering::Equal)),
        3 => o.is_none(),
        4 => o != Some(Ordering::Equal),
        5 => o != Some(Ordering::Less),
        6 => !matches!(o, Some(Ordering::Less | Ordering::Equal)),
        _ => o.is_some(),
    }
}

/// Correctly rounded reciprocal / reciprocal square root.
///
/// Hardware RCPPS/RSQRTPS are only approximate (≤ 1.5·2⁻¹² relative error).
/// We instead compute the IEEE correctly-rounded `1/x` and `1/√x` through
/// softfloat so results are deterministic and match the rest of the SSE FP
/// path (including MXCSR flags).
fn rcp_rsqrt(v: u32, rsqrt: bool, env: Env, f: &mut u32) -> u32 {
    let one = 1.0f32.to_bits() as u128;
    if rsqrt {
        let s = fp::sqrt::<F32>(v as u128, env, f);
        fp::arith::<F32>(Op::Div, one, s, env, f) as u32
    } else {
        fp::arith::<F32>(Op::Div, one, v as u128, env, f) as u32
    }
}

pub(super) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    use Mnemonic::*;
    let env = Env::from_mxcsr(x.c.mxcsr);
    let mut fl = 0u32;

    // ── Comparisons that set EFLAGS ─────────────────────────────────────
    if matches!(m, Comiss | Comisd | Ucomiss | Ucomisd) {
        let size = if matches!(m, Comiss | Ucomiss) { 4 } else { 8 };
        let a = lane(x.vread(0)?, size, 0);
        let b = lane(x.vread(1)?, size, 0);
        let o = cmp(size, a, b, env, matches!(m, Comiss | Comisd), &mut fl);
        x.mxcsr_commit(fl)?;
        let mut f = x.c.rflags & !(CF | PF | AF | ZF | SF | OF);
        f |= match o {
            None => ZF | PF | CF,
            Some(Ordering::Less) => CF,
            Some(Ordering::Equal) => ZF,
            Some(Ordering::Greater) => 0,
        };
        x.c.rflags = f;
        return Ok(());
    }

    // ── Conversions ─────────────────────────────────────────────────────
    match m {
        Cvtsi2ss | Cvtsi2sd => {
            let src_size = x.size(1);
            let v = x.read(1)?;
            let v = if src_size == 4 { v as i32 as i64 } else { v as i64 };
            let mut d = x.vread(0)?;
            if m == Cvtsi2ss {
                set_lane(&mut d, 4, 0, fp::from_int::<F32>(v, env, &mut fl) as u64);
            } else {
                set_lane(&mut d, 8, 0, fp::from_int::<F64>(v, env, &mut fl) as u64);
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, d);
        }
        Cvtss2si | Cvttss2si | Cvtsd2si | Cvttsd2si => {
            let width = x.i.op_register(0).size() * 8;
            let round = if matches!(m, Cvttss2si | Cvttsd2si) { Round::TowardZero } else { env.round };
            let r = if matches!(m, Cvtss2si | Cvttss2si) {
                let a = lane(x.vread(1)?, 4, 0);
                fp::to_int::<F32>(a as u128, width, round, env, &mut fl)
            } else {
                let a = lane(x.vread(1)?, 8, 0);
                fp::to_int::<F64>(a as u128, width, round, env, &mut fl)
            };
            x.mxcsr_commit(fl)?;
            return x.write(0, r);
        }
        Cvtss2sd => {
            let a = lane(x.vread(1)?, 4, 0);
            let mut d = x.vread(0)?;
            set_lane(&mut d, 8, 0, fp::convert::<F32, F64>(a as u128, env, true, &mut fl) as u64);
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, d);
        }
        Cvtsd2ss => {
            let a = lane(x.vread(1)?, 8, 0);
            let mut d = x.vread(0)?;
            set_lane(&mut d, 4, 0, fp::convert::<F64, F32>(a as u128, env, true, &mut fl) as u64);
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, d);
        }
        Cvtps2pd => {
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..2 {
                set_lane(&mut r, 8, k, fp::convert::<F32, F64>(lane(a, 4, k) as u128, env, true, &mut fl) as u64);
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, r);
        }
        Cvtpd2ps => {
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..2 {
                set_lane(&mut r, 4, k, fp::convert::<F64, F32>(lane(a, 8, k) as u128, env, true, &mut fl) as u64);
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, r);
        }
        Cvtdq2ps => {
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..4 {
                let v = lane(a, 4, k) as u32 as i32 as i64;
                set_lane(&mut r, 4, k, fp::from_int::<F32>(v, env, &mut fl) as u64);
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, r);
        }
        Cvtdq2pd | Cvtpi2pd => {
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..2 {
                let v = lane(a, 4, k) as u32 as i32 as i64;
                set_lane(&mut r, 8, k, fp::from_int::<F64>(v, env, &mut fl) as u64);
            }
            return x.vwrite(0, r);
        }
        Cvtpi2ps => {
            let a = x.vread(1)?;
            let mut d = x.vread(0)?;
            for k in 0..2 {
                let v = lane(a, 4, k) as u32 as i32 as i64;
                set_lane(&mut d, 4, k, fp::from_int::<F32>(v, env, &mut fl) as u64);
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, d);
        }
        Cvtps2dq | Cvttps2dq | Cvtps2pi | Cvttps2pi => {
            let round = if matches!(m, Cvttps2dq | Cvttps2pi) { Round::TowardZero } else { env.round };
            let n = if matches!(m, Cvtps2dq | Cvttps2dq) { 4 } else { 2 };
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..n {
                set_lane(&mut r, 4, k, fp::to_int::<F32>(lane(a, 4, k) as u128, 32, round, env, &mut fl));
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, r);
        }
        Cvtpd2dq | Cvttpd2dq | Cvtpd2pi | Cvttpd2pi => {
            let round = if matches!(m, Cvttpd2dq | Cvttpd2pi) { Round::TowardZero } else { env.round };
            let a = x.vread(1)?;
            let mut r = 0u128;
            for k in 0..2 {
                set_lane(&mut r, 4, k, fp::to_int::<F64>(lane(a, 8, k) as u128, 32, round, env, &mut fl));
            }
            x.mxcsr_commit(fl)?;
            return x.vwrite(0, r);
        }
        _ => {}
    }

    let (size, n) = shape(m);
    let a = x.vread(0)?;
    let b = x.vread(1)?;
    // Scalar forms keep the destination's upper lanes.
    let mut r = a;

    match m {
        _ if op_of(m).is_some() => {
            let op = op_of(m).unwrap();
            for k in 0..n {
                set_lane(&mut r, size, k, arith(size, op, lane(a, size, k), lane(b, size, k), env, &mut fl));
            }
        }
        Minps | Minss | Minpd | Minsd | Maxps | Maxss | Maxpd | Maxsd => {
            let max = matches!(m, Maxps | Maxss | Maxpd | Maxsd);
            for k in 0..n {
                let (p, q) = (lane(a, size, k) as u128, lane(b, size, k) as u128);
                let v = if size == 4 {
                    fp::min_max::<F32>(p, q, max, env, &mut fl)
                } else {
                    fp::min_max::<F64>(p, q, max, env, &mut fl)
                };
                set_lane(&mut r, size, k, v as u64);
            }
        }
        Sqrtps | Sqrtss | Sqrtpd | Sqrtsd => {
            for k in 0..n {
                let q = lane(b, size, k) as u128;
                let v = if size == 4 { fp::sqrt::<F32>(q, env, &mut fl) } else { fp::sqrt::<F64>(q, env, &mut fl) };
                set_lane(&mut r, size, k, v as u64);
            }
        }
        Rcpps | Rcpss | Rsqrtps | Rsqrtss => {
            let rs = matches!(m, Rsqrtps | Rsqrtss);
            for k in 0..n {
                set_lane(&mut r, 4, k, rcp_rsqrt(lane(b, 4, k) as u32, rs, env, &mut fl) as u64);
            }
        }
        Cmpps | Cmpss | Cmppd | Cmpsd => {
            let imm = x.i.immediate8();
            let signal = matches!(imm & 7, 1 | 2 | 5 | 6);
            for k in 0..n {
                let o = cmp(size, lane(a, size, k), lane(b, size, k), env, signal, &mut fl);
                set_lane(&mut r, size, k, if predicate(imm, o) { u64::MAX } else { 0 });
            }
        }
        Addsubps | Addsubpd => {
            for k in 0..n {
                let op = if k % 2 == 0 { Op::Sub } else { Op::Add };
                set_lane(&mut r, size, k, arith(size, op, lane(a, size, k), lane(b, size, k), env, &mut fl));
            }
        }
        Haddps | Hsubps | Haddpd | Hsubpd => {
            let op = if matches!(m, Haddps | Haddpd) { Op::Add } else { Op::Sub };
            let half = n / 2;
            for k in 0..half {
                let v = arith(size, op, lane(a, size, 2 * k), lane(a, size, 2 * k + 1), env, &mut fl);
                set_lane(&mut r, size, k, v);
            }
            for k in 0..half {
                let v = arith(size, op, lane(b, size, 2 * k), lane(b, size, 2 * k + 1), env, &mut fl);
                set_lane(&mut r, size, half + k, v);
            }
        }
        Dpps | Dppd => {
            let imm = x.i.immediate8() as usize;
            let mut t = [0u64; 4];
            for (k, tk) in t.iter_mut().enumerate().take(n) {
                *tk = if imm & (0x10 << k) != 0 {
                    arith(size, Op::Mul, lane(a, size, k), lane(b, size, k), env, &mut fl)
                } else {
                    0
                };
            }
            let sum = if size == 4 {
                let s01 = arith(4, Op::Add, t[0], t[1], env, &mut fl);
                let s23 = arith(4, Op::Add, t[2], t[3], env, &mut fl);
                arith(4, Op::Add, s01, s23, env, &mut fl)
            } else {
                arith(8, Op::Add, t[0], t[1], env, &mut fl)
            };
            r = 0;
            for k in 0..n {
                if imm & (1 << k) != 0 {
                    set_lane(&mut r, size, k, sum);
                }
            }
        }
        Roundps | Roundss | Roundpd | Roundsd => {
            let imm = x.i.immediate8() as u32;
            let round = if imm & 4 != 0 { env.round } else { fp::rc_to_round(imm & 3) };
            let suppress = imm & 8 != 0;
            for k in 0..n {
                let q = lane(b, size, k) as u128;
                let v = if size == 4 {
                    fp::round_integral::<F32>(q, round, suppress, env, &mut fl)
                } else {
                    fp::round_integral::<F64>(q, round, suppress, env, &mut fl)
                };
                set_lane(&mut r, size, k, v as u64);
            }
        }
        _ => unreachable!("{m:?}"),
    }
    x.mxcsr_commit(fl)?;
    x.vwrite(0, r)
}
