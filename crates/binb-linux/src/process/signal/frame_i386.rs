//! i386 sigframe (MVP).

use binb_mem::{Memory, MemoryError};
use binb_x86::cpu::reg;
use binb_x86::Cpu;

use super::{SigAction, SignalState, SA_ONSTACK, SA_RESTORER};

fn stack_pointer(state: &SignalState, cpu: &Cpu, act: SigAction) -> u64 {
    if act.flags & SA_ONSTACK != 0 && state.altstack.size > 0 {
        state.altstack.sp + state.altstack.size
    } else {
        cpu.gpr[reg::RSP] & 0xFFFF_FFFF
    }
}

fn push_u32(memory: &mut Memory, sp: &mut u64, val: u32) -> Result<(), MemoryError> {
    *sp = sp.wrapping_sub(4) & 0xFFFF_FFFF;
    memory.write_u32(*sp, val).map_err(MemoryError::from)
}

pub fn deliver_i386(
    state: &SignalState,
    cpu: &mut Cpu,
    memory: &mut Memory,
    sig: i32,
    act: SigAction,
) -> Result<(), MemoryError> {
    let mut sp = stack_pointer(state, cpu, act) & !0xFu64;

    let words = [
        state.blocked.0 as u32,
        cpu.rflags as u32,
        cpu.rip as u32,
        cpu.gpr[reg::RSP] as u32,
        cpu.gpr[reg::RCX] as u32,
        cpu.gpr[reg::RAX] as u32,
        cpu.gpr[reg::RDX] as u32,
        cpu.gpr[reg::RBX] as u32,
        cpu.gpr[reg::RBP] as u32,
        cpu.gpr[reg::RSI] as u32,
        cpu.gpr[reg::RDI] as u32,
    ];
    for &w in &words {
        push_u32(memory, &mut sp, w)?;
    }
    let ctx_addr = sp as u32;

    let restorer = if act.flags & SA_RESTORER != 0 && act.restorer != 0 {
        act.restorer as u32
    } else {
        // int 0x80 with eax=119 (sigreturn) — use 173 rt_sigreturn on modern i386
        sp = sp.wrapping_sub(8) & !0xF;
        // mov eax, 173; int 0x80
        memory.write_bytes_unchecked(sp, &[0xb8, 173, 0, 0, 0, 0xcd, 0x80]);
        sp as u32
    };

    push_u32(memory, &mut sp, ctx_addr)?;
    push_u32(memory, &mut sp, restorer)?;

    cpu.gpr[reg::RSP] = sp;
    cpu.gpr[reg::RAX] = sig as u64; // some ABIs pass in eax; also stack
    cpu.rip = act.handler;
    Ok(())
}

pub fn restore_i386(
    state: &mut SignalState,
    cpu: &mut Cpu,
    memory: &Memory,
) -> Result<(), MemoryError> {
    let ctx_addr = memory.read_u32(cpu.gpr[reg::RSP]).map_err(MemoryError::from)? as u64;
    let mut a = ctx_addr;
    let mut pop = || -> Result<u32, MemoryError> {
        let v = memory.read_u32(a).map_err(MemoryError::from)?;
        a = a.wrapping_add(4);
        Ok(v)
    };
    // Ascending from ctx: rdi..blocked (reverse of push)
    cpu.gpr[reg::RDI] = pop()? as u64;
    cpu.gpr[reg::RSI] = pop()? as u64;
    cpu.gpr[reg::RBP] = pop()? as u64;
    cpu.gpr[reg::RBX] = pop()? as u64;
    cpu.gpr[reg::RDX] = pop()? as u64;
    cpu.gpr[reg::RAX] = pop()? as u64;
    cpu.gpr[reg::RCX] = pop()? as u64;
    cpu.gpr[reg::RSP] = pop()? as u64;
    cpu.rip = pop()? as u64;
    cpu.rflags = pop()? as u64;
    state.blocked.0 = pop()? as u64;
    Ok(())
}
