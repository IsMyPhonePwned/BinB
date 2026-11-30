//! AArch64 / AArch32 decode and execute.

mod aarch32;
mod branch_sys;
mod crc;
mod crypto;
mod disasm;
mod dp_imm;
mod dp_reg;
mod helpers;
mod ldst;
mod lse;
mod mte;
mod neon_ext;
mod pac;
mod simd_fp;
mod sve;

use binb_mem::Memory;

use crate::cpu::{Cpu, Mode};
use crate::exception::{Event, Exception};

use helpers::bits;

#[derive(Debug, Default)]
pub(crate) struct StepOut {
    pub halt: bool,
    pub syscall: bool,
    pub pc_modified: bool,
    #[allow(dead_code)]
    pub call_target: Option<u64>,
    #[allow(dead_code)]
    pub is_ret: bool,
}

/// Decode and execute one instruction at `cpu.pc`.
pub fn step(cpu: &mut Cpu, memory: &mut Memory) -> Result<Option<Event>, Exception> {
    if cpu.mode == Mode::AArch32 {
        let pc = cpu.pc;
        let out = match aarch32::step_aarch32(cpu, memory) {
            Ok(o) => o,
            Err(e) => {
                cpu.pc = pc;
                return Err(e);
            }
        };
        return finish_step(cpu, pc, out, if cpu.thumb { 2 } else { 4 });
    }

    let pc = cpu.pc;
    let insn = memory.read_u32(pc)?;

    if log::log_enabled!(log::Level::Trace) {
        log::trace!("{}", disasm::disasm_brief(insn, pc));
    }

    let out = match execute(cpu, memory, insn, pc) {
        Ok(o) => o,
        Err(e) => {
            cpu.pc = pc;
            return Err(e);
        }
    };

    if out.halt {
        cpu.pc = pc + 4;
        cpu.icount = cpu.icount.wrapping_add(1);
        return if (insn & 0xFFE0_001F) == 0xD420_0000 {
            Err(Exception::Breakpoint)
        } else {
            Err(Exception::Halt)
        };
    }

    finish_step(cpu, pc, out, 4)
}

fn finish_step(
    cpu: &mut Cpu,
    fetch_pc: u64,
    out: StepOut,
    insn_len: u64,
) -> Result<Option<Event>, Exception> {
    if !out.pc_modified {
        cpu.pc = fetch_pc.wrapping_add(insn_len);
    }
    cpu.icount = cpu.icount.wrapping_add(1);
    if out.syscall {
        Ok(Some(Event::Syscall))
    } else {
        Ok(None)
    }
}

fn execute(cpu: &mut Cpu, mem: &mut Memory, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    if let Some(r) = crc::try_exec(cpu, insn, pc) {
        return r;
    }
    if let Some(r) = pac::try_exec(cpu, insn, pc) {
        return r;
    }
    if let Some(r) = crypto::try_exec(cpu, insn, pc) {
        return r;
    }
    if let Some(r) = sve::try_exec(cpu, insn, pc) {
        return r;
    }
    if let Some(r) = mte::try_exec(cpu, mem, insn, pc) {
        return r;
    }

    let op0 = bits(insn, 28, 25);
    match op0 {
        0b1000 | 0b1001 => dp_imm::exec_dp_imm(cpu, mem, insn, pc),
        0b1010 | 0b1011 => branch_sys::exec_branch_sys(cpu, mem, insn, pc),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => ldst::exec_ldst(cpu, mem, insn, pc),
        0b0101 | 0b1101 => dp_reg::exec_dp_reg(cpu, mem, insn, pc),
        0b0111 | 0b1111 => simd_fp::exec_simd_fp(cpu, mem, insn, pc),
        0b0000 => {
            if insn == 0 {
                Err(Exception::Undefined { insn, addr: pc })
            } else {
                Err(Exception::Unimplemented {
                    name: format!("reserved {insn:#010x}"),
                    addr: pc,
                })
            }
        }
        _ => Err(Exception::Unimplemented {
            name: format!("unclassified {insn:#010x}"),
            addr: pc,
        }),
    }
}

pub use disasm::{disasm_at, disasm_range};
