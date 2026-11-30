//! Architectural exceptions and execution events.

use std::fmt;

use binb_mem::Fault;

/// A fault or trap raised by an instruction. On a fault, `pc` still points at
/// the faulting instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exception {
    /// Undefined encoding (all-zero word, reserved).
    Undefined { insn: u32, addr: u64 },
    /// Recognised group but not yet implemented.
    Unimplemented { name: String, addr: u64 },
    /// `brk` (trap; `pc` advanced past the instruction).
    Breakpoint,
    /// `hlt`.
    Halt,
    /// Data / instruction abort mapped from [`Fault`].
    PageFault(Fault),
    /// Alignment fault (optional; currently unused for soft user-mode).
    Alignment,
    /// Unmasked FP exception (FPCR enable matched FPSR sticky bit).
    FpTrap { bit: u32 },
    /// MTE tag check fail.
    TagCheck { addr: u64 },
}

impl Exception {
    /// Linux signal the kernel would deliver for this exception.
    pub fn signal(&self) -> i32 {
        const SIGILL: i32 = 4;
        const SIGTRAP: i32 = 5;
        const SIGBUS: i32 = 7;
        const SIGFPE: i32 = 8;
        const SIGSEGV: i32 = 11;
        match self {
            Exception::Breakpoint => SIGTRAP,
            Exception::Halt | Exception::Undefined { .. } | Exception::Unimplemented { .. } => {
                SIGILL
            }
            Exception::PageFault(_) | Exception::TagCheck { .. } => SIGSEGV,
            Exception::Alignment => SIGBUS,
            Exception::FpTrap { .. } => SIGFPE,
        }
    }
}

impl From<Fault> for Exception {
    #[inline]
    fn from(f: Fault) -> Self {
        Exception::PageFault(f)
    }
}

impl fmt::Display for Exception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exception::Undefined { insn, addr } => {
                write!(f, "undefined insn {insn:#010x} at {addr:#x}")
            }
            Exception::Unimplemented { name, addr } => {
                write!(f, "unimplemented `{name}` at {addr:#x}")
            }
            Exception::Breakpoint => write!(f, "brk"),
            Exception::Halt => write!(f, "hlt"),
            Exception::PageFault(fault) => write!(f, "page fault {fault}"),
            Exception::Alignment => write!(f, "alignment fault"),
            Exception::FpTrap { bit } => write!(f, "fp trap bit {bit}"),
            Exception::TagCheck { addr } => write!(f, "mte tag check at {addr:#x}"),
        }
    }
}

impl std::error::Error for Exception {}

/// Something the interpreter cannot complete alone; handed to the OS layer.
/// `pc` already points past the instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `svc #0` (Linux syscall).
    Syscall,
}
