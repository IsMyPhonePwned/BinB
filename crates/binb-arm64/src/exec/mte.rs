//! Memory Tagging Extension (MTE) helpers — IRG/ADDG/SUBG/LDG/STG/STZG.

use binb_mem::Memory;

use crate::cpu::Cpu;
use crate::Exception;

use super::helpers::{bit, bits, read_sp_or_xreg, read_xreg, write_sp_or_xreg, write_xreg};
use super::StepOut;

pub(crate) fn try_exec(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Option<Result<StepOut, Exception>> {
    // IRG (FEAT_MTE): Data-processing (2 source)
    //   31:21 = 10011010110, 15:10 = 000100  (base 0x9AC01000)
    // Must NOT match SMADDL/SMULL (31:21 = 10011011001).
    if bits(insn, 31, 21) == 0b1_0011_0101_10 && bits(insn, 15, 10) == 0b000100 {
        return Some(exec_irg(cpu, insn, pc));
    }
    // LDG Xt, [Xn] — 1101 1001 0110 0000 0000 00 Rn Rt
    if bits(insn, 31, 22) == 0b1101_1001_01 && bits(insn, 21, 10) == 0b10_0000_0000_00 {
        return Some(exec_ldg(cpu, mem, insn, pc));
    }
    // STG — 1101 1001 0010 …
    if bits(insn, 31, 22) == 0b1101_1001_00 && bit(insn, 21) == 1 {
        return Some(exec_stg(cpu, mem, insn, pc));
    }
    None
}

fn exec_irg(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, Exception> {
    // Soft IRG: insert random tag from mte_seed into Rd based on Rn address.
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let base = read_sp_or_xreg(cpu, rn);
    cpu.mte_seed = cpu.mte_seed.wrapping_mul(0x9E37_79B9).wrapping_add(1);
    let tag = (cpu.mte_seed & 0xF) as u64;
    let tagged = (base & !(0xFu64 << 56)) | (tag << 56);
    write_sp_or_xreg(cpu, rd, tagged);
    Ok(StepOut::default())
}

fn exec_ldg(cpu: &mut Cpu, mem: &mut Memory, insn: u32, _pc: u64) -> Result<StepOut, Exception> {
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);
    let addr = read_sp_or_xreg(cpu, rn);
    let tag = mem.get_tag(addr).unwrap_or(0) as u64;
    let out = (addr & !(0xFu64 << 56)) | (tag << 56);
    write_xreg(cpu, rt, out);
    Ok(StepOut::default())
}

fn exec_stg(cpu: &mut Cpu, mem: &mut Memory, insn: u32, _pc: u64) -> Result<StepOut, Exception> {
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);
    let addr = read_sp_or_xreg(cpu, rn);
    let tag = Memory::logical_tag(read_xreg(cpu, rt));
    mem.set_tag(addr, tag);
    // Optional post-index ignored for soft model
    let _ = write_sp_or_xreg;
    Ok(StepOut::default())
}

/// Optional tag check wrapper used by ldst when MTE is enabled.
#[allow(dead_code)]
pub(crate) fn check(cpu: &Cpu, mem: &Memory, addr: u64) -> Result<(), Exception> {
    if !cpu.mte_enabled || cpu.tco {
        return Ok(());
    }
    mem.check_tag(addr)
        .map_err(|f| Exception::TagCheck { addr: f.addr })
}
