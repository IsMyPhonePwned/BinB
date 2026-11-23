//! Architectural register state.

use serde::{Deserialize, Serialize};

use crate::cpuid::CpuidModel;
use crate::exec::ICache;

pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const TF: u64 = 1 << 8;
pub const IF: u64 = 1 << 9;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
pub const AC: u64 = 1 << 18;
pub const ID: u64 = 1 << 21;

/// The arithmetic status flags.
pub const STATUS_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;
/// Bits of RFLAGS that user code can change with POPF.
pub const USER_FLAGS: u64 = STATUS_FLAGS | TF | DF | AC | ID | (1 << 14) /* NT */;
/// RFLAGS value at process start (IF set, reserved bit 1 set).
pub const INITIAL_RFLAGS: u64 = 0x202;

pub const MXCSR_DEFAULT: u32 = 0x1F80;
/// MXCSR bits that may be set (everything except reserved bits; includes DAZ).
pub const MXCSR_MASK: u32 = 0xFFFF;
pub const FCW_DEFAULT: u16 = 0x037F;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    /// IA-32 protected mode (32-bit code segment).
    Bits32,
    /// 64-bit long mode.
    Bits64,
}

impl Mode {
    pub fn bitness(self) -> u32 {
        match self {
            Mode::Bits32 => 32,
            Mode::Bits64 => 64,
        }
    }
    /// Stack / pointer width in bytes.
    pub fn ptr_size(self) -> usize {
        match self {
            Mode::Bits32 => 4,
            Mode::Bits64 => 8,
        }
    }
}

/// Indices into [`Cpu::gpr`], in hardware encoding order.
pub mod reg {
    pub const RAX: usize = 0;
    pub const RCX: usize = 1;
    pub const RDX: usize = 2;
    pub const RBX: usize = 3;
    pub const RSP: usize = 4;
    pub const RBP: usize = 5;
    pub const RSI: usize = 6;
    pub const RDI: usize = 7;
    pub const R8: usize = 8;
    pub const R9: usize = 9;
    pub const R10: usize = 10;
    pub const R11: usize = 11;
    pub const R12: usize = 12;
    pub const R13: usize = 13;
    pub const R14: usize = 14;
    pub const R15: usize = 15;
}

/// Segment register indices into [`Cpu::seg`], in hardware encoding order.
pub mod sreg {
    pub const ES: usize = 0;
    pub const CS: usize = 1;
    pub const SS: usize = 2;
    pub const DS: usize = 3;
    pub const FS: usize = 4;
    pub const GS: usize = 5;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
}

/// Linux user-mode selectors as seen on an x86-64 kernel.
pub mod selectors {
    pub const USER32_CS: u16 = 0x23;
    pub const USER_DS: u16 = 0x2b;
    pub const USER_CS: u16 = 0x33;
    /// First GDT TLS slot on x86-64 kernels (GDT_ENTRY_TLS_MIN).
    pub const TLS_ENTRY_MIN: u16 = 12;
    pub const TLS_ENTRIES: usize = 3;
}

/// One user-settable GDT TLS descriptor (`set_thread_area`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsDescriptor {
    pub base: u32,
    pub limit: u32,
    pub present: bool,
}

/// x87 FPU state. Registers are stored by *physical* index; `ST(i)` is
/// `regs[(top + i) & 7]`. Each register holds the raw 80-bit extended value in
/// the low 80 bits of a `u128`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X87 {
    pub regs: [u128; 8],
    pub top: u8,
    pub cw: u16,
    /// Status word without the TOP field (bits 11..13 are kept zero here).
    pub sw: u16,
    /// Bit i set = physical register i is empty.
    pub empty: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
}

impl Default for X87 {
    fn default() -> Self {
        X87 { regs: [0; 8], top: 0, cw: FCW_DEFAULT, sw: 0, empty: 0xFF, last_opcode: 0, last_ip: 0, last_dp: 0 }
    }
}

impl X87 {
    /// Full status word including TOP.
    pub fn status_word(&self) -> u16 {
        (self.sw & !0x3800) | ((self.top as u16 & 7) << 11)
    }

    pub fn set_status_word(&mut self, sw: u16) {
        self.top = ((sw >> 11) & 7) as u8;
        self.sw = sw & !0x3800;
    }

    /// Two-bit-per-register tag word (00 valid, 01 zero, 10 special, 11 empty).
    pub fn tag_word(&self) -> u16 {
        let mut tw = 0u16;
        for i in 0..8 {
            let tag = if self.empty & (1 << i) != 0 {
                3
            } else {
                classify_tag(self.regs[i])
            };
            tw |= tag << (2 * i);
        }
        tw
    }

    pub fn set_tag_word(&mut self, tw: u16) {
        let mut empty = 0u8;
        for i in 0..8 {
            if (tw >> (2 * i)) & 3 == 3 {
                empty |= 1 << i;
            }
        }
        self.empty = empty;
    }

    /// FXSAVE abridged tag byte (bit set = register valid).
    pub fn abridged_tag(&self) -> u8 {
        !self.empty
    }
}

fn classify_tag(raw: u128) -> u16 {
    let exp = ((raw >> 64) & 0x7FFF) as u16;
    let mant = raw as u64;
    if exp == 0x7FFF {
        2
    } else if exp == 0 {
        if mant == 0 {
            1
        } else {
            2
        }
    } else if mant >> 63 == 0 {
        2 // unnormal
    } else {
        0
    }
}

/// Complete CPU state for one hardware thread.
#[derive(Clone, Serialize, Deserialize)]
pub struct Cpu {
    pub mode: Mode,
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub seg: [Segment; 6],
    pub tls: [TlsDescriptor; selectors::TLS_ENTRIES],
    pub xmm: [u128; 16],
    pub mxcsr: u32,
    pub x87: X87,
    pub cpuid: CpuidModel,
    /// Time-stamp counter; advanced by the executor (deterministic).
    pub tsc: u64,
    /// Instructions retired.
    pub icount: u64,
    #[serde(skip)]
    pub(crate) icache: ICache,
}

impl std::fmt::Debug for Cpu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.dump())
    }
}

impl Cpu {
    pub fn new(mode: Mode) -> Self {
        let mut seg = [Segment::default(); 6];
        match mode {
            Mode::Bits64 => {
                seg[sreg::CS].selector = selectors::USER_CS;
                seg[sreg::SS].selector = selectors::USER_DS;
            }
            Mode::Bits32 => {
                seg[sreg::CS].selector = selectors::USER32_CS;
                for s in [sreg::SS, sreg::DS, sreg::ES] {
                    seg[s].selector = selectors::USER_DS;
                }
            }
        }
        Cpu {
            mode,
            gpr: [0; 16],
            rip: 0,
            rflags: INITIAL_RFLAGS,
            seg,
            tls: Default::default(),
            xmm: [0; 16],
            mxcsr: MXCSR_DEFAULT,
            x87: X87::default(),
            cpuid: CpuidModel::default(),
            tsc: 0,
            icount: 0,
            icache: ICache::default(),
        }
    }

    #[inline]
    pub fn flag(&self, f: u64) -> bool {
        self.rflags & f != 0
    }

    #[inline]
    pub fn set_flag(&mut self, f: u64, v: bool) {
        if v {
            self.rflags |= f;
        } else {
            self.rflags &= !f;
        }
    }

    #[inline]
    pub fn fs_base(&self) -> u64 {
        self.seg[sreg::FS].base
    }

    #[inline]
    pub fn gs_base(&self) -> u64 {
        self.seg[sreg::GS].base
    }

    pub fn set_fs_base(&mut self, base: u64) {
        self.seg[sreg::FS].base = base;
    }

    pub fn set_gs_base(&mut self, base: u64) {
        self.seg[sreg::GS].base = base;
    }

    /// Stack pointer at the mode's width.
    #[inline]
    pub fn sp(&self) -> u64 {
        match self.mode {
            Mode::Bits64 => self.gpr[reg::RSP],
            Mode::Bits32 => self.gpr[reg::RSP] & 0xFFFF_FFFF,
        }
    }

    /// Drop all cached decoded instructions.
    pub fn flush_icache(&mut self) {
        self.icache.clear();
    }

    pub fn dump(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        match self.mode {
            Mode::Bits64 => {
                const N: [&str; 16] = [
                    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
                    "r14", "r15",
                ];
                for (i, n) in N.iter().enumerate() {
                    let _ = write!(s, "{n:>3}={:016x}{}", self.gpr[i], if i % 4 == 3 { "\n" } else { " " });
                }
                let _ = writeln!(s, "rip={:016x} rflags={:08x} fs={:x} gs={:x}", self.rip, self.rflags, self.fs_base(), self.gs_base());
            }
            Mode::Bits32 => {
                const N: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
                for (i, n) in N.iter().enumerate() {
                    let _ = write!(s, "{n}={:08x}{}", self.gpr[i] as u32, if i % 4 == 3 { "\n" } else { " " });
                }
                let _ = writeln!(s, "eip={:08x} eflags={:08x} gs={:04x}(base {:x})", self.rip as u32, self.rflags as u32, self.seg[sreg::GS].selector, self.gs_base());
            }
        }
        s
    }
}
