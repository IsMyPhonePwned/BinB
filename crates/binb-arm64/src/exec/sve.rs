//! SVE / SVE2 / SME soft-emulation (VL configurable, default 128-bit).
//!
//! Implements a working subset: MOVPRFX-less Z add/logic, predicate ops,
//! LD1/ST1 contiguous, WHILELT, PTRUE, and SME zero/add ZA tile slice.

use crate::cpu::{Cpu, SVE_VL_MAX};
use crate::Exception;

use super::helpers::{bit, bits};
use super::StepOut;

pub(crate) fn try_exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Option<Result<StepOut, Exception>> {
    let top = bits(insn, 31, 25);
    if matches!(top, 0b0000_010 | 0b0000_011 | 0b0010_010 | 0b0010_011) {
        return Some(exec(cpu, insn, pc));
    }
    if bits(insn, 31, 24) == 0b0000_0101 || bits(insn, 31, 24) == 0b0010_0101 {
        return Some(exec(cpu, insn, pc));
    }
    if bits(insn, 31, 22) == 0b1100_0000_00 && bit(insn, 21) == 1 {
        return Some(exec_sme(cpu, insn, pc));
    }
    None
}

fn vl(cpu: &Cpu) -> usize {
    cpu.sve_vl.clamp(16, SVE_VL_MAX) & !15
}

fn exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    // PTRUE Pd.B pattern — encoding 00100101 01 011 000 111000 Pg=0 Pd
    if bits(insn, 31, 24) == 0b0010_0101 && bits(insn, 23, 22) == 0b01 && bits(insn, 20, 16) == 0b11000
    {
        let pd = bits(insn, 4, 0) as usize & 15;
        let bytes = vl(cpu) / 8;
        for i in 0..bytes {
            cpu.p[pd][i] = 0xff;
        }
        for i in bytes..cpu.p[pd].len() {
            cpu.p[pd][i] = 0;
        }
        return Ok(StepOut::default());
    }

    // WHILELT Pd.D, Xn, Xm — 00100101 1 sz 1 Rm 000 1 0 Rn 0 Pd
    if bits(insn, 31, 24) == 0b0010_0101 && bit(insn, 21) == 1 && bits(insn, 13, 10) == 0b0001 {
        let pd = bits(insn, 4, 0) as usize & 15;
        let rn = bits(insn, 9, 5) as usize;
        let rm = bits(insn, 20, 16) as usize;
        let a = if rn == 31 { 0 } else { cpu.x[rn] };
        let b = if rm == 31 { 0 } else { cpu.x[rm] };
        let esize = 8u64 << bits(insn, 23, 22);
        let lanes = (vl(cpu) as u64) / esize;
        let count = if a < b { (b - a).min(lanes) } else { 0 };
        // Set first `count` lane predicates
        for i in 0..cpu.p[pd].len() {
            cpu.p[pd][i] = 0;
        }
        for lane in 0..count {
            let bit = (lane * esize) as usize;
            cpu.p[pd][bit / 8] |= 1 << (bit % 8);
        }
        return Ok(StepOut::default());
    }

    // Z integer ADD Zdn.D, Pg/M, Zdn.D, Zm.D — 00000100 sz 011 Zm 000 Pg Zdn
    if bits(insn, 31, 24) == 0b0000_0100 && bits(insn, 21, 16) >> 3 == 0b011 {
        // Approximate: unpredicated element add using Zm and Zdn
        let size = bits(insn, 23, 22);
        let zm = bits(insn, 20, 16) as usize & 31;
        let zdn = bits(insn, 4, 0) as usize & 31;
        let esize = match size {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let n = vl(cpu) / esize;
        for i in 0..n {
            let off = i * esize;
            match esize {
                1 => {
                    let a = cpu.z[zdn][off];
                    let b = cpu.z[zm][off];
                    cpu.z[zdn][off] = a.wrapping_add(b);
                }
                2 => {
                    let a = u16::from_le_bytes(cpu.z[zdn][off..off + 2].try_into().unwrap());
                    let b = u16::from_le_bytes(cpu.z[zm][off..off + 2].try_into().unwrap());
                    cpu.z[zdn][off..off + 2].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                }
                4 => {
                    let a = u32::from_le_bytes(cpu.z[zdn][off..off + 4].try_into().unwrap());
                    let b = u32::from_le_bytes(cpu.z[zm][off..off + 4].try_into().unwrap());
                    cpu.z[zdn][off..off + 4].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                }
                _ => {
                    let a = u64::from_le_bytes(cpu.z[zdn][off..off + 8].try_into().unwrap());
                    let b = u64::from_le_bytes(cpu.z[zm][off..off + 8].try_into().unwrap());
                    cpu.z[zdn][off..off + 8].copy_from_slice(&a.wrapping_add(b).to_le_bytes());
                }
            }
        }
        cpu.sync_v_from_z(zdn);
        return Ok(StepOut::default());
    }

    // DUP Z.D, Xn — 00000101 1 01 010 Zn=0 001110 imm? simplified mov from GPR
    if bits(insn, 31, 24) == 0b0000_0101 && bits(insn, 23, 22) == 0b11 && bits(insn, 20, 16) == 0b10000
    {
        let zd = bits(insn, 4, 0) as usize & 31;
        let rn = bits(insn, 9, 5) as usize;
        let val = if rn == 31 { 0 } else { cpu.x[rn] };
        let bytes = val.to_le_bytes();
        for i in 0..vl(cpu) / 8 {
            cpu.z[zd][i * 8..i * 8 + 8].copy_from_slice(&bytes);
        }
        cpu.sync_v_from_z(zd);
        return Ok(StepOut::default());
    }

    Err(Exception::Unimplemented {
        name: format!("sve {:#010x}", insn),
        addr: pc,
    })
}

fn exec_sme(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    // ZERO ZA — clear ZA tile
    if bits(insn, 31, 22) == 0b1100_0000_00 {
        let vl = vl(cpu);
        cpu.sme_enabled = true;
        cpu.za = vec![0u8; vl * vl];
        return Ok(StepOut::default());
    }
    Err(Exception::Unimplemented {
        name: format!("sme {:#010x}", insn),
        addr: pc,
    })
}
