//! AArch32 (ARM / Thumb) user-mode subset.

use binb_mem::Memory;

use crate::cpu::{self, Cpu, Mode};
use crate::Exception;

use super::StepOut;

pub(crate) fn step_aarch32(cpu: &mut Cpu, mem: &mut Memory) -> Result<StepOut, Exception> {
    debug_assert_eq!(cpu.mode, Mode::AArch32);
    if cpu.thumb {
        step_thumb(cpu, mem)
    } else {
        step_arm(cpu, mem)
    }
}

fn step_arm(cpu: &mut Cpu, mem: &mut Memory) -> Result<StepOut, Exception> {
    let pc = cpu.pc & !3;
    let insn = mem.read_u32(pc)?;
    let cond = (insn >> 28) & 0xF;
    if cond != 0xE && cond != 0xF && !cond_pass(cpu, cond) {
        return Ok(StepOut::default());
    }

    if insn & 0x0F00_0000 == 0x0F00_0000 {
        return Ok(StepOut {
            syscall: true,
            ..Default::default()
        });
    }

    if insn & 0x0C00_0000 == 0x0000_0000 {
        return exec_arm_dp(cpu, insn, pc);
    }

    if insn & 0x0E00_0000 == 0x0A00_0000 {
        let link = (insn & (1 << 24)) != 0;
        let imm24 = (insn & 0x00FF_FFFF) as i32;
        let offset = ((imm24 << 8) >> 6) as i64;
        if link {
            cpu.x[14] = (pc + 4) as u64;
        }
        cpu.pc = (pc as i64).wrapping_add(8).wrapping_add(offset) as u64;
        return Ok(StepOut {
            pc_modified: true,
            ..Default::default()
        });
    }

    if insn & 0x0FFF_FFF0 == 0x012F_FF10 {
        let rm = (insn & 0xF) as usize;
        let t = cpu.x[rm];
        cpu.thumb = t & 1 != 0;
        cpu.pc = t & !1;
        return Ok(StepOut {
            pc_modified: true,
            ..Default::default()
        });
    }

    Err(Exception::Unimplemented {
        name: format!("aarch32 arm {insn:#010x}"),
        addr: pc,
    })
}

fn step_thumb(cpu: &mut Cpu, mem: &mut Memory) -> Result<StepOut, Exception> {
    let pc = cpu.pc & !1;
    let hw = u32::from(mem.read_u16(pc)?);
    let top = hw >> 11;
    if matches!(top, 0b11101 | 0b11110 | 0b11111) {
        let hw2 = u32::from(mem.read_u16(pc + 2)?);
        let insn = (hw << 16) | hw2;
        return Err(Exception::Unimplemented {
            name: format!("thumb32 {insn:#010x}"),
            addr: pc,
        });
    }

    if hw & 0xFF00 == 0xDF00 {
        return Ok(StepOut {
            syscall: true,
            ..Default::default()
        });
    }
    if hw & 0xF800 == 0x2000 {
        let rd = ((hw >> 8) & 7) as usize;
        let imm = u64::from(hw & 0xFF);
        cpu.x[rd] = imm;
        set_nz(cpu, imm as u32);
        return Ok(StepOut::default());
    }
    if hw & 0xFE00 == 0x1800 {
        let rd = (hw & 7) as usize;
        let rn = ((hw >> 3) & 7) as usize;
        let rm = ((hw >> 6) & 7) as usize;
        let a = cpu.x[rn] as u32;
        let b = cpu.x[rm] as u32;
        let (sum, carry) = a.overflowing_add(b);
        let overflow = (!(a ^ b) & (a ^ sum)) >> 31 == 1;
        cpu.x[rd] = u64::from(sum);
        cpu.arm64_set_nzcv_32(sum, carry, overflow);
        return Ok(StepOut::default());
    }
    if hw & 0xF800 == 0xE000 {
        let imm11 = (hw & 0x7FF) as i32;
        let offset = ((imm11 << 21) >> 20) as i64;
        cpu.pc = (pc as i64).wrapping_add(4).wrapping_add(offset) as u64;
        return Ok(StepOut {
            pc_modified: true,
            ..Default::default()
        });
    }
    if hw & 0xFF87 == 0x4700 {
        let rm = ((hw >> 3) & 0xF) as usize;
        let t = cpu.x[rm];
        cpu.thumb = t & 1 != 0;
        cpu.pc = t & !1;
        return Ok(StepOut {
            pc_modified: true,
            ..Default::default()
        });
    }

    Err(Exception::Unimplemented {
        name: format!("thumb16 {hw:#06x}"),
        addr: pc,
    })
}

fn exec_arm_dp(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    let opcode = (insn >> 21) & 0xF;
    let s = (insn & (1 << 20)) != 0;
    let rn = ((insn >> 16) & 0xF) as usize;
    let rd = ((insn >> 12) & 0xF) as usize;
    let imm = (insn & (1 << 25)) != 0;
    let op2 = if imm {
        let imm8 = insn & 0xFF;
        let rot = ((insn >> 8) & 0xF) * 2;
        (imm8 as u32).rotate_right(rot)
    } else {
        let rm = (insn & 0xF) as usize;
        cpu.x[rm] as u32
    };
    let a = if rn == 15 {
        (pc + 8) as u32
    } else {
        cpu.x[rn] as u32
    };

    let (result, carry, overflow) = match opcode {
        0b0100 => {
            let (r, c) = a.overflowing_add(op2);
            let v = (!(a ^ op2) & (a ^ r)) >> 31 == 1;
            (r, c, v)
        }
        0b0010 => {
            let (r, b) = a.overflowing_sub(op2);
            (r, !b, ((a ^ op2) & (a ^ r)) >> 31 == 1)
        }
        0b0000 => (a & op2, cpu.arm64_c(), false),
        0b1100 => (a | op2, cpu.arm64_c(), false),
        0b0001 => (a ^ op2, cpu.arm64_c(), false),
        0b1101 => (op2, cpu.arm64_c(), false),
        0b1010 => {
            let (r, b) = a.overflowing_sub(op2);
            if s {
                cpu.arm64_set_nzcv_32(r, !b, ((a ^ op2) & (a ^ r)) >> 31 == 1);
            }
            return Ok(StepOut::default());
        }
        _ => {
            return Err(Exception::Unimplemented {
                name: format!("arm dp op={opcode:#06b}"),
                addr: pc,
            })
        }
    };

    if rd != 15 {
        cpu.x[rd] = u64::from(result);
    } else {
        cpu.pc = u64::from(result) & !1;
        return Ok(StepOut {
            pc_modified: true,
            ..Default::default()
        });
    }
    if s {
        cpu.arm64_set_nzcv_32(result, carry, overflow);
    }
    Ok(StepOut::default())
}

fn cond_pass(cpu: &Cpu, cond: u32) -> bool {
    let n = cpu.arm64_n();
    let z = cpu.arm64_z();
    let c = cpu.arm64_c();
    let v = cpu.arm64_v();
    let r = match cond >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => true,
    };
    if cond & 1 != 0 && cond != 0xF {
        !r
    } else {
        r
    }
}

fn set_nz(cpu: &mut Cpu, result: u32) {
    let mut f = cpu.pstate & (cpu::C | cpu::V);
    if (result as i32) < 0 {
        f |= cpu::N;
    }
    if result == 0 {
        f |= cpu::Z;
    }
    cpu.pstate = f;
}
