//! x86-64 rt_sigframe (MVP layout).

use binb_mem::{Memory, MemoryError};
use binb_x86::cpu::reg;
use binb_x86::Cpu;

use super::{SigAction, SignalState, SA_ONSTACK, SA_RESTORER};

const CTX_WORDS: usize = 19;

fn stack_pointer(state: &SignalState, cpu: &Cpu, act: SigAction) -> u64 {
    if act.flags & SA_ONSTACK != 0 && state.altstack.size > 0 {
        state.altstack.sp + state.altstack.size
    } else {
        cpu.gpr[reg::RSP]
    }
}

fn push_u64(memory: &mut Memory, sp: &mut u64, val: u64) -> Result<(), MemoryError> {
    *sp = sp.wrapping_sub(8);
    memory.write_u64(*sp, val).map_err(MemoryError::from)
}

pub fn deliver_x86_64(
    state: &SignalState,
    cpu: &mut Cpu,
    memory: &mut Memory,
    sig: i32,
    act: SigAction,
) -> Result<(), MemoryError> {
    let mut sp = stack_pointer(state, cpu, act) & !0xFu64;

    // Saved context block (low → high growing address as we push descending):
    // blocked, eflags, rip, rsp, rcx, rax, rdx, rbx, rbp, rsi, rdi, r15..r8
    let words = [
        state.blocked.0,
        cpu.rflags,
        cpu.rip,
        cpu.gpr[reg::RSP],
        cpu.gpr[reg::RCX],
        cpu.gpr[reg::RAX],
        cpu.gpr[reg::RDX],
        cpu.gpr[reg::RBX],
        cpu.gpr[reg::RBP],
        cpu.gpr[reg::RSI],
        cpu.gpr[reg::RDI],
        cpu.gpr[reg::R15],
        cpu.gpr[reg::R14],
        cpu.gpr[reg::R13],
        cpu.gpr[reg::R12],
        cpu.gpr[reg::R11],
        cpu.gpr[reg::R10],
        cpu.gpr[reg::R9],
        cpu.gpr[reg::R8],
    ];
    for &w in &words {
        push_u64(memory, &mut sp, w)?;
    }
    let ctx_addr = sp;

    let restorer = if act.flags & SA_RESTORER != 0 && act.restorer != 0 {
        act.restorer
    } else {
        // Plant trampoline: mov eax,15; syscall
        sp = sp.wrapping_sub(8) & !0xF;
        memory.write_bytes_unchecked(sp, &[0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05]);
        sp
    };

    // Stack at handler entry: [rsp]=restorer, [rsp+8]=ctx_addr
    // After `ret` into restorer, rsp points at ctx_addr for rt_sigreturn.
    push_u64(memory, &mut sp, ctx_addr)?;
    push_u64(memory, &mut sp, restorer)?;

    cpu.gpr[reg::RSP] = sp;
    cpu.gpr[reg::RDI] = sig as u64;
    cpu.gpr[reg::RSI] = 0;
    cpu.gpr[reg::RDX] = ctx_addr;
    cpu.rip = act.handler;
    let _ = CTX_WORDS;
    Ok(())
}

pub fn restore_x86_64(
    state: &mut SignalState,
    cpu: &mut Cpu,
    memory: &Memory,
) -> Result<(), MemoryError> {
    // At rt_sigreturn, RSP points at ctx_addr (see deliver).
    let ctx_addr = memory.read_u64(cpu.gpr[reg::RSP]).map_err(MemoryError::from)?;
    let mut a = ctx_addr;
    let mut pop = || -> Result<u64, MemoryError> {
        let v = memory.read_u64(a).map_err(MemoryError::from)?;
        a = a.wrapping_add(8);
        Ok(v)
    };
    // Push order was blocked..r8 with blocked first (lowest address after all pushes).
    // We pushed blocked first, so lowest address is blocked; highest is r8.
    // Wait: we pushed blocked first, so blocked is at the highest address.
    // Final ctx_addr = sp after all pushes = address of r8 (last pushed).
    // Order at ctx_addr ascending: r8, r9, ... blocked (opposite of push loop).
    cpu.gpr[reg::R8] = pop()?;
    cpu.gpr[reg::R9] = pop()?;
    cpu.gpr[reg::R10] = pop()?;
    cpu.gpr[reg::R11] = pop()?;
    cpu.gpr[reg::R12] = pop()?;
    cpu.gpr[reg::R13] = pop()?;
    cpu.gpr[reg::R14] = pop()?;
    cpu.gpr[reg::R15] = pop()?;
    cpu.gpr[reg::RDI] = pop()?;
    cpu.gpr[reg::RSI] = pop()?;
    cpu.gpr[reg::RBP] = pop()?;
    cpu.gpr[reg::RBX] = pop()?;
    cpu.gpr[reg::RDX] = pop()?;
    cpu.gpr[reg::RAX] = pop()?;
    cpu.gpr[reg::RCX] = pop()?;
    cpu.gpr[reg::RSP] = pop()?;
    cpu.rip = pop()?;
    cpu.rflags = pop()?;
    state.blocked.0 = pop()?;
    Ok(())
}
