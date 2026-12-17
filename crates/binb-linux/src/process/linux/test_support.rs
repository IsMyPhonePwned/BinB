//! Shared helpers for per-syscall unit tests.

use crate::process::{Abi, SyscallHandler};
use binb_mem::{Memory, Perms, PAGE_MASK, PAGE_SIZE};
use binb_x86::cpu::reg;
use binb_x86::{Cpu, Mode};

pub const DATA_BASE: u64 = 0x401000;
pub const STACK_TOP: u64 = 0x7fff_0000;

pub fn setup_64() -> (Cpu, Memory, SyscallHandler) {
    let cpu = Cpu::new(Mode::Bits64);
    let mut mem = Memory::new();
    let data_page = DATA_BASE & PAGE_MASK;
    let stack_page = (STACK_TOP - 1) & PAGE_MASK;
    mem.mmap(data_page, PAGE_SIZE as usize, Perms::RW)
        .expect("mmap data");
    mem.mmap(stack_page, PAGE_SIZE as usize, Perms::RW)
        .expect("mmap stack");
    let handler = SyscallHandler::new(0x10000, Abi::X86_64);
    (cpu, mem, handler)
}

pub fn setup_32() -> (Cpu, Memory, SyscallHandler) {
    let cpu = Cpu::new(Mode::Bits32);
    let mut mem = Memory::new();
    let data_page = (DATA_BASE as u32 as u64) & PAGE_MASK;
    let stack_page = ((STACK_TOP - 1) as u32 as u64) & PAGE_MASK;
    mem.mmap(data_page, PAGE_SIZE as usize, Perms::RW)
        .expect("mmap data");
    mem.mmap(stack_page, PAGE_SIZE as usize, Perms::RW)
        .expect("mmap stack");
    let handler = SyscallHandler::new(0x10000, Abi::I386);
    (cpu, mem, handler)
}

pub fn setup_arm64() -> (binb_arm64::Cpu, Memory, SyscallHandler) {
    let cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
    let mut mem = Memory::new();
    let data_page = DATA_BASE & PAGE_MASK;
    mem.mmap(data_page, PAGE_SIZE as usize, Perms::RW)
        .expect("mmap data");
    let handler = SyscallHandler::new(0x10000, Abi::Arm64);
    (cpu, mem, handler)
}

pub fn write_cstr(mem: &mut Memory, addr: u64, s: &str) {
    mem.write_bytes(addr, s.as_bytes()).expect("write path");
    mem.write_u8(addr + s.len() as u64, 0).expect("write null");
}

pub fn set_args_64(cpu: &mut Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    cpu.gpr[reg::RAX] = nr;
    cpu.gpr[reg::RDI] = a0;
    cpu.gpr[reg::RSI] = a1;
    cpu.gpr[reg::RDX] = a2;
    cpu.gpr[reg::R10] = a3;
    cpu.gpr[reg::R8] = a4;
    cpu.gpr[reg::R9] = a5;
}

pub fn set_args_32(cpu: &mut Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    let m = 0xFFFF_FFFFu64;
    cpu.gpr[reg::RAX] = nr & m;
    cpu.gpr[reg::RBX] = a0 & m;
    cpu.gpr[reg::RCX] = a1 & m;
    cpu.gpr[reg::RDX] = a2 & m;
    cpu.gpr[reg::RSI] = a3 & m;
    cpu.gpr[reg::RDI] = a4 & m;
    cpu.gpr[reg::RBP] = a5 & m;
}

pub fn set_args_arm64(
    cpu: &mut binb_arm64::Cpu,
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) {
    cpu.x[8] = nr;
    cpu.x[0] = a0;
    cpu.x[1] = a1;
    cpu.x[2] = a2;
    cpu.x[3] = a3;
    cpu.x[4] = a4;
    cpu.x[5] = a5;
}
