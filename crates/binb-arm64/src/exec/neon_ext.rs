//! NEON extensions: vector FP, three-different, ADDP.

use crate::cpu::Cpu;
use crate::fp::{self, Op, F32, F64};
use crate::Exception;

use super::helpers::{bit, bits, read_vreg, sign_extend, write_vreg};
use super::StepOut;

/// Advanced SIMD three-same vector FP: FADD/FSUB/FMUL/FDIV/FCMEQ/… when size selects FP.
pub(crate) fn try_vector_fp(cpu: &mut Cpu, insn: u32, pc: u64) -> Option<Result<StepOut, Exception>> {
    // U|size|opcode patterns for FP three-same (size=0b00→S with Q, size=0b01→D, size=0b10 unused for FP)
    // Encoding: 0 Q U 01110 size 1 Rm opcode 1 Rn Rd with opcode in FP group
    if bits(insn, 31, 31) != 0 || bits(insn, 28, 24) != 0b01110 || bit(insn, 21) != 1 || bit(insn, 10) != 1
    {
        return None;
    }
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let opcode = bits(insn, 15, 11);
    // Vector FP opcodes (selected):
    // FADD U=0 op=0b11010, FSUB U=0 op=0b11110, FMUL U=1 op=0b11011, FDIV U=1 op=0b11111
    // FCMEQ U=0 op=0b11100, FCMGE U=1 op=0b11100, FCMGT U=1 op=0b11101
    // FABD U=1 op=0b11010
    let is_fp = matches!(
        (u, opcode),
        (0, 0b11010)
            | (0, 0b11110)
            | (1, 0b11011)
            | (1, 0b11111)
            | (0, 0b11100)
            | (1, 0b11100)
            | (1, 0b11101)
            | (1, 0b11010)
            | (0, 0b11101) // FACGE
            | (1, 0b11110) // FACGT
    );
    if !is_fp {
        return None;
    }
    // size must be 0 (2S/4S) or 1 (2D); size=10/11 are integer or reserved for these ops
    if size > 1 {
        return None;
    }
    Some(exec_vector_fp(cpu, insn, pc))
}

fn exec_vector_fp(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let opcode = bits(insn, 15, 11);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let env = fp::Env::from_fpcr(cpu.fpcr);

    let esize = if size == 0 { 32u32 } else { 64 };
    let lanes = if q != 0 { 128 / esize } else { 64 / esize };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);
    let mut result = 0u128;

    for i in 0..lanes {
        let shift = i * esize;
        let ea = (a >> shift) & ((1u128 << esize) - 1);
        let eb = (b >> shift) & ((1u128 << esize) - 1);
        let er = if esize == 32 {
            let (xa, xb) = (ea as u32 as u128, eb as u32 as u128);
            match (u, opcode) {
                (0, 0b11010) => fp::arith::<F32>(Op::Add, xa, xb, env, &mut cpu.fpsr),
                (0, 0b11110) => fp::arith::<F32>(Op::Sub, xa, xb, env, &mut cpu.fpsr),
                (1, 0b11011) => fp::arith::<F32>(Op::Mul, xa, xb, env, &mut cpu.fpsr),
                (1, 0b11111) => fp::arith::<F32>(Op::Div, xa, xb, env, &mut cpu.fpsr),
                (1, 0b11010) => {
                    // FABD = abs(a-b)
                    let d = fp::arith::<F32>(Op::Sub, xa, xb, env, &mut cpu.fpsr);
                    fp::abs_bits(d, false)
                }
                (0, 0b11100) | (1, 0b11100) | (1, 0b11101) | (0, 0b11101) | (1, 0b11110) => {
                    let signal = false;
                    let (n, z, c, _v) = fp::compare::<F32>(xa, xb, signal, &mut cpu.fpsr);
                    let pass = match (u, opcode) {
                        (0, 0b11100) => z,           // FCMEQ
                        (1, 0b11100) => c && !n,     // FCMGE (a>=b → C=1 for ≥)
                        (1, 0b11101) => c && !n && !z, // FCMGT
                        (0, 0b11101) => c && !n,     // FACGE (abs)
                        (1, 0b11110) => c && !n && !z,
                        _ => false,
                    };
                    // Approximate FAC* by comparing abs bits
                    let pass = if matches!((u, opcode), (0, 0b11101) | (1, 0b11110)) {
                        let aa = fp::abs_bits(xa, false);
                        let bb = fp::abs_bits(xb, false);
                        let (n, z, c, _) = fp::compare::<F32>(aa, bb, false, &mut cpu.fpsr);
                        if opcode == 0b11101 {
                            c && !n
                        } else {
                            c && !n && !z
                        }
                    } else {
                        pass
                    };
                    if pass {
                        0xFFFF_FFFFu128
                    } else {
                        0
                    }
                }
                _ => {
                    return Err(Exception::Unimplemented {
                        name: format!("vector_fp S u={u} op={opcode:#07b}"),
                        addr: pc,
                    })
                }
            }
        } else {
            match (u, opcode) {
                (0, 0b11010) => fp::arith::<F64>(Op::Add, ea, eb, env, &mut cpu.fpsr),
                (0, 0b11110) => fp::arith::<F64>(Op::Sub, ea, eb, env, &mut cpu.fpsr),
                (1, 0b11011) => fp::arith::<F64>(Op::Mul, ea, eb, env, &mut cpu.fpsr),
                (1, 0b11111) => fp::arith::<F64>(Op::Div, ea, eb, env, &mut cpu.fpsr),
                (1, 0b11010) => {
                    let d = fp::arith::<F64>(Op::Sub, ea, eb, env, &mut cpu.fpsr);
                    fp::abs_bits(d, true)
                }
                (0, 0b11100) => {
                    let (_, z, _, _) = fp::compare::<F64>(ea, eb, false, &mut cpu.fpsr);
                    if z {
                        u128::MAX
                    } else {
                        0
                    }
                }
                (1, 0b11100) => {
                    let (n, _, c, _) = fp::compare::<F64>(ea, eb, false, &mut cpu.fpsr);
                    if c && !n {
                        u128::MAX
                    } else {
                        0
                    }
                }
                (1, 0b11101) => {
                    let (n, z, c, _) = fp::compare::<F64>(ea, eb, false, &mut cpu.fpsr);
                    if c && !n && !z {
                        u128::MAX
                    } else {
                        0
                    }
                }
                _ => {
                    return Err(Exception::Unimplemented {
                        name: format!("vector_fp D u={u} op={opcode:#07b}"),
                        addr: pc,
                    })
                }
            }
        };
        result |= (er & ((1u128 << esize) - 1)) << shift;
    }
    if q == 0 {
        result &= 0xFFFF_FFFF_FFFF_FFFF;
    }
    write_vreg(cpu, rd, result);
    fp::maybe_trap(cpu)?;
    Ok(StepOut::default())
}

/// ADDP — pairwise add of adjacent elements.
pub(crate) fn exec_addp(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, Exception> {
    let q = bit(insn, 30);
    let size = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let esize = 8u32 << size;
    let lanes = if q != 0 { 128 / esize } else { 64 / esize };
    let emask: u128 = if esize >= 64 {
        u64::MAX as u128
    } else {
        (1u128 << esize) - 1
    };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);
    // Concatenate: for ADDP, pairs come from Vn then Vm in 2d/4s layouts.
    // Simplified: pairwise within concat of low halves then high — standard ADDP:
    // result[i] = elem[2i] + elem[2i+1] from concat(Vn, Vm) for the relevant width.
    let concat_lanes = lanes * 2;
    let mut elems = Vec::with_capacity(concat_lanes as usize);
    for src in [a, b] {
        for i in 0..lanes {
            elems.push(((src >> (i * esize)) & emask) as u64);
        }
    }
    let out_lanes = lanes;
    let mut result = 0u128;
    for i in 0..out_lanes {
        let s = elems[(2 * i) as usize].wrapping_add(elems[(2 * i + 1) as usize]) & (emask as u64);
        result |= (s as u128) << (i * esize);
    }
    if q == 0 {
        result &= 0xFFFF_FFFF_FFFF_FFFF;
    }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

/// Three-different: SADDL/UADDL/SSUBL/USUBL/SABDL/UABDL/SMLAL/… and narrow ADDHN/…
pub(crate) fn exec_three_different(
    cpu: &mut Cpu,
    insn: u32,
    pc: u64,
) -> Result<StepOut, Exception> {
    let q = bit(insn, 30); // high-half for long/narrow
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let opcode = bits(insn, 15, 12);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if size == 0b11 {
        return Err(Exception::Unimplemented {
            name: format!("three_diff size=11 op={opcode:#06b}"),
            addr: pc,
        });
    }

    let esize = 8u32 << size;
    let lanes = 64 / esize; // long ops use 64-bit source half
    let emask: u128 = if esize >= 64 {
        u64::MAX as u128
    } else {
        (1u128 << esize) - 1
    };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);
    // Select low (Q=0) or high (Q=1) 64-bit of each source for long/widen.
    let src_shift = if q != 0 { 64u32 } else { 0 };

    let mut result = 0u128;
    let out_esize = esize * 2;
    let out_mask: u128 = if out_esize >= 64 {
        u64::MAX as u128
    } else {
        (1u128 << out_esize) - 1
    };

    for i in 0..lanes {
        let ea = ((a >> (src_shift + i * esize)) & emask) as u64;
        let eb = ((b >> (src_shift + i * esize)) & emask) as u64;
        let sa = if u == 0 {
            sign_extend(ea, esize) as i128
        } else {
            ea as i128
        };
        let sb = if u == 0 {
            sign_extend(eb, esize) as i128
        } else {
            eb as i128
        };

        let er: u128 = match opcode {
            0b0000 => (sa + sb) as u128,                         // SADDL / UADDL
            0b0010 => (sa - sb) as u128,                         // SSUBL / USUBL
            0b0111 => (sa - sb).unsigned_abs(),                  // SABDL / UABDL
            0b1000 => ((sa * sb) as u128) & out_mask,            // SMLAL / UMLAL (add to Rd)
            0b1010 => ((sa * sb) as u128) & out_mask,            // SMLSL / UMLSL
            0b1100 => ((sa * sb) as u128) & out_mask,            // SMULL / UMULL
            _ => {
                return Err(Exception::Unimplemented {
                    name: format!("three_diff op={opcode:#06b}"),
                    addr: pc,
                })
            }
        };

        let mut lane = er & out_mask;
        if opcode == 0b1000 {
            // accumulate
            let old = (read_vreg(cpu, rd) >> (i * out_esize)) & out_mask;
            lane = (old.wrapping_add(lane)) & out_mask;
        } else if opcode == 0b1010 {
            let old = (read_vreg(cpu, rd) >> (i * out_esize)) & out_mask;
            lane = (old.wrapping_sub(lane)) & out_mask;
        }
        result |= lane << (i * out_esize);
    }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}
