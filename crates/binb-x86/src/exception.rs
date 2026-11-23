//! Architectural exceptions and execution events.

use std::fmt;

use binb_mem::Fault;

/// A fault or trap raised by an instruction. On a fault, `rip` still points at
/// the faulting instruction and no architectural state was modified (except
/// partial progress of REP string instructions, as on hardware).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exception {
    /// #DE — divide error.
    DivideError,
    /// #BP — INT3 (trap: rip is after the instruction).
    Breakpoint,
    /// #OF — INTO with OF set (32-bit only).
    Overflow,
    /// #UD — invalid or unsupported opcode.
    InvalidOpcode,
    /// #GP — general protection (misaligned SSE access, privileged
    /// instruction, bad selector, INT n other than 3/0x80...).
    GeneralProtection(u16),
    /// #SS — stack segment fault.
    StackFault,
    /// #PF — page fault.
    PageFault(Fault),
    /// #MF — unmasked x87 floating-point exception.
    X87Fp,
    /// #XM — unmasked SIMD floating-point exception.
    SimdFp,
    /// #AC — alignment check.
    AlignmentCheck,
    /// The decoder recognised the instruction but the interpreter does not
    /// implement it yet. Reported to the guest as #UD.
    Unimplemented { mnemonic: String, addr: u64 },
}

impl Exception {
    /// The Linux signal number the kernel would deliver for this exception.
    pub fn signal(&self) -> i32 {
        const SIGILL: i32 = 4;
        const SIGTRAP: i32 = 5;
        const SIGBUS: i32 = 7;
        const SIGFPE: i32 = 8;
        const SIGSEGV: i32 = 11;
        match self {
            Exception::DivideError | Exception::X87Fp | Exception::SimdFp => SIGFPE,
            Exception::Breakpoint => SIGTRAP,
            Exception::Overflow => SIGSEGV,
            Exception::InvalidOpcode | Exception::Unimplemented { .. } => SIGILL,
            Exception::GeneralProtection(_) | Exception::StackFault | Exception::PageFault(_) => SIGSEGV,
            Exception::AlignmentCheck => SIGBUS,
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
            Exception::DivideError => write!(f, "#DE divide error"),
            Exception::Breakpoint => write!(f, "#BP breakpoint"),
            Exception::Overflow => write!(f, "#OF overflow"),
            Exception::InvalidOpcode => write!(f, "#UD invalid opcode"),
            Exception::GeneralProtection(e) => write!(f, "#GP({e:#x}) general protection"),
            Exception::StackFault => write!(f, "#SS stack fault"),
            Exception::PageFault(fault) => write!(f, "#PF {fault}"),
            Exception::X87Fp => write!(f, "#MF x87 floating-point exception"),
            Exception::SimdFp => write!(f, "#XM SIMD floating-point exception"),
            Exception::AlignmentCheck => write!(f, "#AC alignment check"),
            Exception::Unimplemented { mnemonic, addr } => {
                write!(f, "unimplemented instruction `{mnemonic}` at {addr:#x}")
            }
        }
    }
}

impl std::error::Error for Exception {}

/// Something the interpreter cannot complete by itself and hands to the
/// operating-system layer. `rip` already points past the instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `syscall` (64-bit).
    Syscall,
    /// `sysenter` (32-bit).
    Sysenter,
    /// `int imm8` with a vector the OS might handle (e.g. 0x80).
    Interrupt(u8),
}
