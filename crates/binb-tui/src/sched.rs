//! Cooperative multi-thread / multi-process scheduling for the TUI machine.
//!
//! Mirrors [`binb_exec::Machine`]'s fork/clone/wait handling so ELF demos that
//! spawn threads or fork are visible while stepping.

use binb_linux::{SyscallHandler, ThreadState};
use binb_mem::Memory;
use binb_x86::cpu::reg as x86reg;
use binb_x86::Cpu as X86Cpu;

/// Per-thread architectural state (CPU only — memory is process-wide).
#[derive(Clone)]
pub enum ThreadCpu {
    X86(X86Cpu),
    Arm64(binb_arm64::Cpu),
}

impl ThreadCpu {
    pub fn set_return_0(&mut self) {
        match self {
            Self::X86(c) => c.gpr[x86reg::RAX] = 0,
            Self::Arm64(c) => c.x[0] = 0,
        }
    }

    pub fn set_stack(&mut self, sp: u64) {
        match self {
            Self::X86(c) => c.gpr[x86reg::RSP] = sp,
            Self::Arm64(c) => c.set_sp(sp),
        }
    }

    pub fn set_tls(&mut self, tls: u64) {
        match self {
            Self::X86(c) => c.set_fs_base(tls),
            Self::Arm64(c) => c.tpidr_el0 = tls,
        }
    }

}

/// A forked process that is not currently active in the TUI.
pub struct ParkedProc {
    pub mem: Memory,
    pub linux: SyscallHandler,
    pub cpus: Vec<ThreadCpu>,
}

pub const WNOHANG: u32 = 0x1;

/// Find a fully-zombie parked child matching `want_pid` (`-1` = any).
pub fn find_zombie_parked(parked: &[ParkedProc], want_pid: i64) -> Option<(usize, u32, i32)> {
    for (idx, p) in parked.iter().enumerate() {
        let child_pid = p.linux.pid;
        if want_pid > 0 && child_pid as i64 != want_pid {
            continue;
        }
        let all_zombie = p
            .linux
            .threads
            .threads
            .iter()
            .all(|t| matches!(t.state, ThreadState::Zombie));
        if all_zombie {
            let code = p.linux.exit_code.unwrap_or(0);
            return Some((idx, child_pid, code));
        }
    }
    None
}
