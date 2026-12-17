//! AArch64 rt_sigframe (MVP).

use binb_arm64::cpu::reg;
use binb_arm64::Cpu;
use binb_mem::{Memory, MemoryError};

use super::{SigAction, SignalState, SA_ONSTACK, SA_RESTORER};

fn stack_pointer(state: &SignalState, cpu: &Cpu, act: SigAction) -> u64 {
    if act.flags & SA_ONSTACK != 0 && state.altstack.size > 0 {
        state.altstack.sp + state.altstack.size
    } else {
        cpu.sp()
    }
}

fn push_u64(memory: &mut Memory, sp: &mut u64, val: u64) -> Result<(), MemoryError> {
    *sp = sp.wrapping_sub(8);
    memory.write_u64(*sp, val).map_err(MemoryError::from)
}

pub fn deliver_arm64(
    state: &SignalState,
    cpu: &mut Cpu,
    memory: &mut Memory,
    sig: i32,
    act: SigAction,
) -> Result<(), MemoryError> {
    let mut sp = stack_pointer(state, cpu, act) & !0xFu64;

    // Save x0-x30, sp, pc, pstate, blocked
    for i in (0..31).rev() {
        push_u64(memory, &mut sp, cpu.x[i])?;
    }
    push_u64(memory, &mut sp, cpu.sp())?;
    push_u64(memory, &mut sp, cpu.pc)?;
    push_u64(memory, &mut sp, cpu.pstate)?;
    push_u64(memory, &mut sp, state.blocked.0)?;
    let ctx_addr = sp;

    let restorer = if act.flags & SA_RESTORER != 0 && act.restorer != 0 {
        act.restorer
    } else {
        // mov x8, #139; svc #0  (rt_sigreturn = 139 on arm64)
        sp = sp.wrapping_sub(16) & !0xF;
        let insn0: u32 = 0xD280_0000 | (139 << 5) | 8; // MOVZ X8, #139
        let insn1: u32 = 0xD400_0001; // SVC #0
        memory.write_bytes_unchecked(sp, &insn0.to_le_bytes());
        memory.write_bytes_unchecked(sp + 4, &insn1.to_le_bytes());
        sp
    };

    // LR = restorer; stack holds ctx_addr for sigreturn
    push_u64(memory, &mut sp, ctx_addr)?;
    cpu.set_sp(sp);
    cpu.x[reg::LR] = restorer;
    cpu.x[0] = sig as u64;
    cpu.x[1] = 0;
    cpu.x[2] = ctx_addr;
    cpu.pc = act.handler;
    Ok(())
}

pub fn restore_arm64(
    state: &mut SignalState,
    cpu: &mut Cpu,
    memory: &Memory,
) -> Result<(), MemoryError> {
    let ctx_addr = memory.read_u64(cpu.sp()).map_err(MemoryError::from)?;
    let mut a = ctx_addr;
    let mut pop = || -> Result<u64, MemoryError> {
        let v = memory.read_u64(a).map_err(MemoryError::from)?;
        a = a.wrapping_add(8);
        Ok(v)
    };
    // Pushed: x30..x0, then sp, pc, pstate, blocked — so ascending from ctx:
    // blocked was pushed last → at ctx_addr. Wait: last push is lowest address.
    // Order at ctx_addr: blocked, pstate, pc, sp, x0, x1, ... x30
    state.blocked.0 = pop()?;
    cpu.pstate = pop()?;
    cpu.pc = pop()?;
    let sp = pop()?;
    for i in 0..31 {
        cpu.x[i] = pop()?;
    }
    cpu.set_sp(sp);
    Ok(())
}
