//! Branches, exception generation, and system instructions.

use crate::cpu::Cpu;
use binb_mem::Memory;

use super::helpers::{bit, bits, check_cond, read_xreg, sign_extend, write_xreg};
use super::StepOut;

pub(crate) fn exec_branch_sys(
    cpu: &mut Cpu,
    _mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    if bits(insn, 30, 26) == 0b00101 {
        let imm26 = bits(insn, 25, 0) as u64;
        let offset = sign_extend(imm26 << 2, 28);
        let op = bit(insn, 31);
        if op != 0 {
            // BL — branch with link (call)
            cpu.x[30] = pc + 4;
            cpu.pc = pc.wrapping_add(offset);
            return Ok(StepOut { pc_modified: true, call_target: Some(cpu.pc), ..Default::default() });
        }
        cpu.pc = pc.wrapping_add(offset);
        return Ok(StepOut { pc_modified: true, ..Default::default() });
    }

    if bits(insn, 31, 25) == 0b0101010 && bit(insn, 4) == 0 {
        let imm19 = bits(insn, 23, 5) as u64;
        let cond = bits(insn, 3, 0);
        let offset = sign_extend(imm19 << 2, 21);
        if check_cond(cpu, cond) {
            cpu.pc = pc.wrapping_add(offset);
            return Ok(StepOut { pc_modified: true, ..Default::default() });
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 30, 25) == 0b011010 {
        let sf = bit(insn, 31);
        let op = bit(insn, 24);
        let imm19 = bits(insn, 23, 5) as u64;
        let rt = bits(insn, 4, 0);
        let offset = sign_extend(imm19 << 2, 21);

        let val = if sf != 0 { read_xreg(cpu, rt) } else { read_xreg(cpu, rt) & 0xFFFF_FFFF };
        let take = if op == 0 { val == 0 } else { val != 0 };
        if take {
            cpu.pc = pc.wrapping_add(offset);
            return Ok(StepOut { pc_modified: true, ..Default::default() });
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 30, 25) == 0b011011 {
        let b5 = bit(insn, 31);
        let op = bit(insn, 24);
        let b40 = bits(insn, 23, 19);
        let imm14 = bits(insn, 18, 5) as u64;
        let rt = bits(insn, 4, 0);
        let bit_pos = (b5 << 5) | b40;
        let offset = sign_extend(imm14 << 2, 16);

        let val = read_xreg(cpu, rt);
        let bit_set = ((val >> bit_pos) & 1) != 0;
        let take = if op == 0 { !bit_set } else { bit_set };
        if take {
            cpu.pc = pc.wrapping_add(offset);
            return Ok(StepOut { pc_modified: true, ..Default::default() });
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 31, 25) == 0b1101011 {
        let opc = bits(insn, 24, 21);
        let rn = bits(insn, 9, 5);
        match opc {
            0b0000 => {
                // RET
                cpu.pc = read_xreg(cpu, rn);
                return Ok(StepOut { pc_modified: true, is_ret: true, ..Default::default() });
            }
            0b0001 => {
                // BLR — branch with link to register (call)
                cpu.x[30] = pc + 4;
                cpu.pc = read_xreg(cpu, rn);
                return Ok(StepOut { pc_modified: true, call_target: Some(cpu.pc), ..Default::default() });
            }
            0b0010 => {
                // BR — branch to register
                cpu.pc = read_xreg(cpu, rn);
                return Ok(StepOut { pc_modified: true, ..Default::default() });
            }
            _ => {}
        }
    }

    if bits(insn, 31, 22) == 0b1101010100 {
        return exec_system(cpu, insn, pc);
    }

    if insn & 0xFFE0001F == 0xD4000001 {
        return Ok(StepOut { syscall: true, ..Default::default() });
    }

    if insn & 0xFFE0001F == 0xD4400000 {
        return Ok(StepOut { halt: true, ..Default::default() });
    }

    if insn & 0xFFE0001F == 0xD4200000 {
        return Ok(StepOut { halt: true, ..Default::default() });
    }

    Err(crate::Exception::Unimplemented {
        name: format!("branch/sys {:#010x}", insn),
        addr: pc,
    })
}

fn exec_system(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let l = bit(insn, 21);
    let op0_sys = bits(insn, 20, 19);
    let op1 = bits(insn, 18, 16);
    let crn = bits(insn, 15, 12);
    let crm = bits(insn, 11, 8);
    let op2 = bits(insn, 7, 5);
    let rt = bits(insn, 4, 0);

    if insn & 0xFFFFF01F == 0xD503201F {
        return Ok(StepOut::default());
    }

    if insn == 0xD503305F {
        // CLREX — clear local exclusive monitor.
        cpu.clrex();
        return Ok(StepOut::default());
    }

    if insn & 0xFFFFF0FF == 0xD503309F || insn & 0xFFFFF0FF == 0xD50330BF || insn == 0xD5033FDF {
        return Ok(StepOut::default());
    }

    if l != 0 {
        let val = match (op0_sys, op1, crn, crm, op2) {
            (3, 3, 13, 0, 2) => cpu.tpidr_el0,                 // TPIDR_EL0
            (3, 3, 4, 2, 0) => cpu.pstate & 0xF000_0000,       // NZCV
            (3, 3, 4, 4, 0) => cpu.fpcr as u64,                // FPCR
            (3, 3, 4, 4, 1) => cpu.fpsr as u64,                // FPSR
            (3, 3, 0, 0, 7) => 4,                              // DCZID_EL0
            (3, 3, 0, 0, 1) => 0x8444_C004,                    // MIDR-ish stub
            _ => {
                log::warn!(
                    "arm64: MRS unknown sysreg op0={op0_sys} op1={op1} crn={crn} crm={crm} op2={op2}"
                );
                0
            }
        };
        write_xreg(cpu, rt, val);
    } else {
        let val = read_xreg(cpu, rt);
        match (op0_sys, op1, crn, crm, op2) {
            (3, 3, 13, 0, 2) => cpu.tpidr_el0 = val,
            (3, 3, 4, 2, 0) => {
                cpu.pstate = (cpu.pstate & !0xF000_0000) | (val & 0xF000_0000);
            }
            (3, 3, 4, 4, 0) => cpu.fpcr = val as u32,
            (3, 3, 4, 4, 1) => cpu.fpsr = val as u32,
            _ => {
                log::debug!(
                    "arm64: MSR ignored op0={op0_sys} op1={op1} crn={crn} crm={crm} op2={op2} val={val:#x}"
                );
            }
        }
    }
    Ok(StepOut::default())
}
