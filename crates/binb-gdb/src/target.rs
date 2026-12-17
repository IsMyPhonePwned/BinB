//! [`GdbTarget`] trait and [`binb_exec::Machine`] implementation.

use binb_elf::ElfArch;
use binb_exec::{ExitReason, Guest, Machine, MachineError};
use binb_x86::cpu::reg;
use binb_x86::Mode as X86Mode;

use crate::hexutil::{hex_to_bytes, le_hex, le_u32, le_u64};

/// Guest architecture as advertised to GDB via `target.xml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GdbArch {
    X86_64,
    I386,
    Arm64,
}

impl GdbArch {
    pub fn gdb_name(self) -> &'static str {
        match self {
            Self::X86_64 => "i386:x86-64",
            Self::I386 => "i386",
            Self::Arm64 => "aarch64",
        }
    }

    pub fn reg_size(self) -> usize {
        match self {
            Self::X86_64 | Self::Arm64 => 8,
            Self::I386 => 4,
        }
    }
}

/// Expedited registers included in `Txx` stop replies (SP / FP / PC).
#[derive(Debug, Clone, Copy)]
pub struct ExpeditedRegs {
    pub sp_num: u8,
    pub sp: u64,
    pub bp_num: u8,
    pub bp: u64,
    pub pc_num: u8,
    pub pc: u64,
}

/// Minimal CPU/memory surface the GDB RSP stub needs.
pub trait GdbTarget {
    type Error: std::fmt::Display;

    fn gdb_arch(&self) -> GdbArch;
    fn is_exited(&self) -> bool;
    fn exit_code(&self) -> Option<i32>;
    fn set_pc(&mut self, pc: u64);

    fn step(&mut self) -> Result<ExitReason, Self::Error>;
    fn continue_execution(&mut self) -> Result<ExitReason, Self::Error>;

    fn add_breakpoint(&mut self, addr: u64) -> bool;
    fn remove_breakpoint(&mut self, addr: u64) -> bool;

    fn read_all_registers_hex(&self) -> String;
    fn write_all_registers_hex(&mut self, hex: &str);
    fn read_register_hex(&self, regnum: usize) -> String;
    fn write_register_hex(&mut self, regnum: usize, hex: &str);

    /// Ok(hex) or Err for unmapped/fault (`E14`).
    fn read_memory_hex(&self, addr: u64, len: usize) -> Result<String, ()>;
    fn write_memory_hex(&mut self, addr: u64, hex: &str);

    fn expedited_regs(&self) -> ExpeditedRegs;
}

impl GdbTarget for Machine {
    type Error = MachineError;

    fn gdb_arch(&self) -> GdbArch {
        match self.info().arch {
            ElfArch::X86_64 => GdbArch::X86_64,
            ElfArch::I386 => GdbArch::I386,
            ElfArch::Arm64 => GdbArch::Arm64,
        }
    }

    fn is_exited(&self) -> bool {
        Machine::is_exited(self)
    }

    fn exit_code(&self) -> Option<i32> {
        Machine::exit_code(self)
    }

    fn set_pc(&mut self, pc: u64) {
        self.guest_mut().set_pc(pc);
    }

    fn step(&mut self) -> Result<ExitReason, Self::Error> {
        Machine::step(self)
    }

    fn continue_execution(&mut self) -> Result<ExitReason, Self::Error> {
        Machine::continue_execution(self)
    }

    fn add_breakpoint(&mut self, addr: u64) -> bool {
        Machine::add_breakpoint(self, addr)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> bool {
        Machine::remove_breakpoint(self, addr)
    }

    fn read_all_registers_hex(&self) -> String {
        match self.guest() {
            Guest::X86(cpu) => match cpu.mode {
                X86Mode::Bits64 => {
                    let mut hex = String::new();
                    let gdb_order = [
                        reg::RAX,
                        reg::RBX,
                        reg::RCX,
                        reg::RDX,
                        reg::RSI,
                        reg::RDI,
                        reg::RBP,
                        reg::RSP,
                        reg::R8,
                        reg::R9,
                        reg::R10,
                        reg::R11,
                        reg::R12,
                        reg::R13,
                        reg::R14,
                        reg::R15,
                    ];
                    for &r in &gdb_order {
                        hex.push_str(&le_hex(cpu.gpr[r], 8));
                    }
                    hex.push_str(&le_hex(cpu.rip, 8));
                    hex.push_str(&le_hex(cpu.rflags, 4));
                    hex.push_str(&le_hex(0x33, 4)); // cs
                    hex.push_str(&le_hex(0x2b, 4)); // ss
                    hex.push_str(&le_hex(0x00, 4)); // ds
                    hex.push_str(&le_hex(0x00, 4)); // es
                    hex.push_str(&le_hex(0x00, 4)); // fs
                    hex.push_str(&le_hex(0x00, 4)); // gs
                    hex
                }
                X86Mode::Bits32 => {
                    let mut hex = String::new();
                    let gdb_order = [
                        reg::RAX,
                        reg::RCX,
                        reg::RDX,
                        reg::RBX,
                        reg::RSP,
                        reg::RBP,
                        reg::RSI,
                        reg::RDI,
                    ];
                    for &r in &gdb_order {
                        hex.push_str(&le_hex(cpu.gpr[r], 4));
                    }
                    hex.push_str(&le_hex(cpu.rip, 4));
                    hex.push_str(&le_hex(cpu.rflags, 4));
                    hex.push_str(&le_hex(0x23, 4)); // cs
                    hex.push_str(&le_hex(0x2b, 4)); // ss
                    hex.push_str(&le_hex(0x2b, 4)); // ds
                    hex.push_str(&le_hex(0x2b, 4)); // es
                    hex.push_str(&le_hex(0x00, 4)); // fs
                    hex.push_str(&le_hex(0x00, 4)); // gs
                    hex
                }
            },
            Guest::Arm64(cpu) => {
                let mut hex = String::new();
                for i in 0..31 {
                    hex.push_str(&le_hex(cpu.x[i], 8));
                }
                hex.push_str(&le_hex(cpu.sp(), 8));
                hex.push_str(&le_hex(cpu.pc, 8));
                hex.push_str(&le_hex(cpu.pstate, 4));
                hex
            }
        }
    }

    fn write_all_registers_hex(&mut self, hex: &str) {
        let bytes = hex_to_bytes(hex);
        match self.guest_mut() {
            Guest::X86(cpu) => match cpu.mode {
                X86Mode::Bits64 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RBX,
                        reg::RCX,
                        reg::RDX,
                        reg::RSI,
                        reg::RDI,
                        reg::RBP,
                        reg::RSP,
                        reg::R8,
                        reg::R9,
                        reg::R10,
                        reg::R11,
                        reg::R12,
                        reg::R13,
                        reg::R14,
                        reg::R15,
                    ];
                    for (i, &r) in gdb_order.iter().enumerate() {
                        let off = i * 8;
                        if off + 8 <= bytes.len() {
                            cpu.gpr[r] = le_u64(&bytes[off..off + 8]);
                        }
                    }
                    let off = 16 * 8;
                    if off + 8 <= bytes.len() {
                        cpu.rip = le_u64(&bytes[off..off + 8]);
                    }
                    if off + 12 <= bytes.len() {
                        cpu.rflags = u64::from(le_u32(&bytes[off + 8..off + 12]));
                    }
                }
                X86Mode::Bits32 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RCX,
                        reg::RDX,
                        reg::RBX,
                        reg::RSP,
                        reg::RBP,
                        reg::RSI,
                        reg::RDI,
                    ];
                    for (i, &r) in gdb_order.iter().enumerate() {
                        let off = i * 4;
                        if off + 4 <= bytes.len() {
                            cpu.gpr[r] = u64::from(le_u32(&bytes[off..off + 4]));
                        }
                    }
                    let off = 8 * 4;
                    if off + 4 <= bytes.len() {
                        cpu.rip = u64::from(le_u32(&bytes[off..off + 4]));
                    }
                    if off + 8 <= bytes.len() {
                        cpu.rflags = u64::from(le_u32(&bytes[off + 4..off + 8]));
                    }
                }
            },
            Guest::Arm64(cpu) => {
                for i in 0..31 {
                    let off = i * 8;
                    if off + 8 <= bytes.len() {
                        cpu.x[i] = le_u64(&bytes[off..off + 8]);
                    }
                }
                let off = 31 * 8;
                if off + 8 <= bytes.len() {
                    cpu.set_sp(le_u64(&bytes[off..off + 8]));
                }
                let off = 32 * 8;
                if off + 8 <= bytes.len() {
                    cpu.pc = le_u64(&bytes[off..off + 8]);
                }
                let off = 33 * 8;
                if off + 4 <= bytes.len() {
                    cpu.pstate = u64::from(le_u32(&bytes[off..off + 4]));
                }
            }
        }
    }

    fn read_register_hex(&self, regnum: usize) -> String {
        match self.guest() {
            Guest::X86(cpu) => match cpu.mode {
                X86Mode::Bits64 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RBX,
                        reg::RCX,
                        reg::RDX,
                        reg::RSI,
                        reg::RDI,
                        reg::RBP,
                        reg::RSP,
                        reg::R8,
                        reg::R9,
                        reg::R10,
                        reg::R11,
                        reg::R12,
                        reg::R13,
                        reg::R14,
                        reg::R15,
                    ];
                    if regnum < 16 {
                        le_hex(cpu.gpr[gdb_order[regnum]], 8)
                    } else if regnum == 16 {
                        le_hex(cpu.rip, 8)
                    } else if regnum == 17 {
                        le_hex(cpu.rflags, 4)
                    } else if regnum <= 23 {
                        let val = match regnum {
                            18 => 0x33u64, // cs
                            19 => 0x2b,    // ss
                            _ => 0,
                        };
                        le_hex(val, 4)
                    } else {
                        "0000000000000000".into()
                    }
                }
                X86Mode::Bits32 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RCX,
                        reg::RDX,
                        reg::RBX,
                        reg::RSP,
                        reg::RBP,
                        reg::RSI,
                        reg::RDI,
                    ];
                    if regnum < 8 {
                        le_hex(cpu.gpr[gdb_order[regnum]], 4)
                    } else if regnum == 8 {
                        le_hex(cpu.rip, 4)
                    } else if regnum == 9 {
                        le_hex(cpu.rflags, 4)
                    } else if regnum <= 15 {
                        let val = match regnum {
                            10 => 0x23u64, // cs
                            11 => 0x2b,    // ss
                            _ => 0x2b,
                        };
                        le_hex(val, 4)
                    } else {
                        "00000000".into()
                    }
                }
            },
            Guest::Arm64(cpu) => {
                if regnum < 31 {
                    le_hex(cpu.x[regnum], 8)
                } else if regnum == 31 {
                    le_hex(cpu.sp(), 8)
                } else if regnum == 32 {
                    le_hex(cpu.pc, 8)
                } else if regnum == 33 {
                    le_hex(cpu.pstate, 4)
                } else {
                    "0000000000000000".into()
                }
            }
        }
    }

    fn write_register_hex(&mut self, regnum: usize, hex: &str) {
        let bytes = hex_to_bytes(hex);
        match self.guest_mut() {
            Guest::X86(cpu) => match cpu.mode {
                X86Mode::Bits64 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RBX,
                        reg::RCX,
                        reg::RDX,
                        reg::RSI,
                        reg::RDI,
                        reg::RBP,
                        reg::RSP,
                        reg::R8,
                        reg::R9,
                        reg::R10,
                        reg::R11,
                        reg::R12,
                        reg::R13,
                        reg::R14,
                        reg::R15,
                    ];
                    if regnum < 16 && bytes.len() >= 8 {
                        cpu.gpr[gdb_order[regnum]] = le_u64(&bytes[..8]);
                    } else if regnum == 16 && bytes.len() >= 8 {
                        cpu.rip = le_u64(&bytes[..8]);
                    } else if regnum == 17 && bytes.len() >= 4 {
                        cpu.rflags = u64::from(le_u32(&bytes[..4]));
                    }
                }
                X86Mode::Bits32 => {
                    let gdb_order = [
                        reg::RAX,
                        reg::RCX,
                        reg::RDX,
                        reg::RBX,
                        reg::RSP,
                        reg::RBP,
                        reg::RSI,
                        reg::RDI,
                    ];
                    if regnum < 8 && bytes.len() >= 4 {
                        cpu.gpr[gdb_order[regnum]] = u64::from(le_u32(&bytes[..4]));
                    } else if regnum == 8 && bytes.len() >= 4 {
                        cpu.rip = u64::from(le_u32(&bytes[..4]));
                    } else if regnum == 9 && bytes.len() >= 4 {
                        cpu.rflags = u64::from(le_u32(&bytes[..4]));
                    }
                }
            },
            Guest::Arm64(cpu) => {
                if regnum < 31 && bytes.len() >= 8 {
                    cpu.x[regnum] = le_u64(&bytes[..8]);
                } else if regnum == 31 && bytes.len() >= 8 {
                    cpu.set_sp(le_u64(&bytes[..8]));
                } else if regnum == 32 && bytes.len() >= 8 {
                    cpu.pc = le_u64(&bytes[..8]);
                } else if regnum == 33 && bytes.len() >= 4 {
                    cpu.pstate = u64::from(le_u32(&bytes[..4]));
                }
            }
        }
    }

    fn read_memory_hex(&self, addr: u64, len: usize) -> Result<String, ()> {
        let mut hex = String::with_capacity(len * 2);
        for i in 0..len {
            match self.memory().read_u8(addr + i as u64) {
                Ok(b) => hex.push_str(&format!("{:02x}", b)),
                Err(_) => return Err(()),
            }
        }
        Ok(hex)
    }

    fn write_memory_hex(&mut self, addr: u64, hex: &str) {
        let bytes = hex_to_bytes(hex);
        for (i, &b) in bytes.iter().enumerate() {
            let _ = self.memory_mut().write_u8(addr + i as u64, b);
        }
    }

    fn expedited_regs(&self) -> ExpeditedRegs {
        match self.guest() {
            Guest::X86(cpu) => match cpu.mode {
                X86Mode::Bits64 => ExpeditedRegs {
                    sp_num: 7,
                    sp: cpu.gpr[reg::RSP],
                    bp_num: 6,
                    bp: cpu.gpr[reg::RBP],
                    pc_num: 16,
                    pc: cpu.rip,
                },
                X86Mode::Bits32 => ExpeditedRegs {
                    sp_num: 4,
                    sp: cpu.gpr[reg::RSP],
                    bp_num: 5,
                    bp: cpu.gpr[reg::RBP],
                    pc_num: 8,
                    pc: cpu.rip,
                },
            },
            Guest::Arm64(cpu) => ExpeditedRegs {
                sp_num: 31,
                sp: cpu.sp(),
                bp_num: 29,
                bp: cpu.x[29],
                pc_num: 32,
                pc: cpu.pc,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use binb_exec::LoadOptions;

    fn load_hello() -> Machine {
        let bytes = std::fs::read("../binb-exec/testdata/hello-x64").expect("hello-x64");
        Machine::from_elf(
            &bytes,
            LoadOptions::default().args([b"hello-x64".as_slice()]),
        )
        .expect("load")
    }

    #[test]
    fn breakpoint_stops_continue() {
        let mut m = load_hello();
        let entry = m.guest().pc();
        assert!(m.add_breakpoint(entry));
        assert_eq!(m.continue_execution().unwrap(), ExitReason::Breakpoint);
        assert_eq!(m.guest().pc(), entry);
        // Resume past BP and run to exit.
        assert_eq!(m.continue_execution().unwrap(), ExitReason::Exit(0));
        assert!(m.is_exited());
        assert_eq!(m.exit_code(), Some(0));
    }

    #[test]
    fn register_hex_roundtrip_pc() {
        let mut m = load_hello();
        let pc = m.guest().pc();
        let hex = m.read_register_hex(16); // rip
        assert_eq!(hex, le_hex(pc, 8));
        m.write_register_hex(16, &le_hex(pc + 1, 8));
        assert_eq!(m.guest().pc(), pc + 1);
        m.set_pc(pc);
        assert_eq!(m.guest().pc(), pc);
    }
}
