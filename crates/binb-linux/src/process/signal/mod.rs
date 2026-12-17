//! Linux signal state, delivery, and rt_sig* syscalls (MVP).

mod frame_arm64;
mod frame_i386;
mod frame_x86_64;

use binb_arm64::Cpu as Arm64Cpu;
use binb_mem::{Memory, MemoryError};
use binb_x86::Cpu as X86Cpu;

pub use frame_arm64::{deliver_arm64, restore_arm64};
pub use frame_i386::{deliver_i386, restore_i386};
pub use frame_x86_64::{deliver_x86_64, restore_x86_64};

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
#[allow(dead_code)]
pub const SA_RESTART: u64 = 0x1000_0000;
#[allow(dead_code)]
pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_NODEFER: u64 = 0x4000_0000;

pub const SIG_BLOCK: i32 = 0;
pub const SIG_UNBLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 2;

pub const NSIG: usize = 64;

#[derive(Debug, Clone, Copy, Default)]
pub struct SigSet(pub u64);

impl SigSet {
    pub fn empty() -> Self {
        Self(0)
    }

    pub fn full() -> Self {
        Self(!0)
    }

    pub fn contains(self, sig: i32) -> bool {
        if !(1..=64).contains(&sig) {
            return false;
        }
        self.0 & (1u64 << (sig - 1)) != 0
    }

    pub fn add(&mut self, sig: i32) {
        if (1..=64).contains(&sig) {
            self.0 |= 1u64 << (sig - 1);
        }
    }

    pub fn del(&mut self, sig: i32) {
        if (1..=64).contains(&sig) {
            self.0 &= !(1u64 << (sig - 1));
        }
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: SigSet,
}

impl Default for SigAction {
    fn default() -> Self {
        Self {
            handler: SIG_DFL,
            flags: 0,
            restorer: 0,
            mask: SigSet::empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SigAltStack {
    pub sp: u64,
    pub size: u64,
    pub flags: i32,
}

#[derive(Debug, Clone)]
pub struct SignalState {
    pub actions: [SigAction; NSIG],
    pub blocked: SigSet,
    pub pending: SigSet,
    pub altstack: SigAltStack,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: [SigAction::default(); NSIG],
            blocked: SigSet::empty(),
            pending: SigSet::empty(),
            altstack: SigAltStack::default(),
        }
    }
}

impl SignalState {
    pub fn action(&self, sig: i32) -> SigAction {
        if !(1..=NSIG as i32).contains(&sig) {
            return SigAction::default();
        }
        self.actions[(sig - 1) as usize]
    }

    pub fn set_action(&mut self, sig: i32, act: SigAction) {
        if (1..=NSIG as i32).contains(&sig) {
            self.actions[(sig - 1) as usize] = act;
        }
    }

    pub fn queue(&mut self, sig: i32) {
        self.pending.add(sig);
    }

    /// Next deliverable pending signal, or None.
    pub fn next_pending(&self) -> Option<i32> {
        let ready = self.pending.difference(self.blocked);
        for sig in 1..=NSIG as i32 {
            if ready.contains(sig) {
                return Some(sig);
            }
        }
        None
    }

    pub fn clear_pending(&mut self, sig: i32) {
        self.pending.del(sig);
    }
}

/// Result of trying to deliver a fault-generated signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverResult {
    /// Handler installed; CPU was rewritten to enter it.
    Handled,
    /// Default action is terminate.
    Fatal(i32),
    /// Ignored or blocked (queued if blocked).
    Ignored,
}

fn is_fatal_default(sig: i32) -> bool {
    matches!(sig, 4 | 5 | 6 | 7 | 8 | 9 | 11 | 14 | 15 | 31)
}

fn is_ignored_default(sig: i32) -> bool {
    matches!(sig, 17 | 18 | 19 | 20 | 21 | 22) // CHLD/CONT/STOP family — MVP ignore
}

/// Deliver `sig` to an x86 guest. Updates CPU if a user handler runs.
pub fn deliver_x86(
    state: &mut SignalState,
    cpu: &mut X86Cpu,
    memory: &mut Memory,
    sig: i32,
    bits32: bool,
) -> Result<DeliverResult, MemoryError> {
    if !(1..=NSIG as i32).contains(&sig) {
        return Ok(DeliverResult::Ignored);
    }
    if state.blocked.contains(sig) {
        state.queue(sig);
        return Ok(DeliverResult::Ignored);
    }
    let act = state.action(sig);
    if act.handler == SIG_IGN || (act.handler == SIG_DFL && is_ignored_default(sig)) {
        return Ok(DeliverResult::Ignored);
    }
    if act.handler == SIG_DFL {
        if is_fatal_default(sig) {
            return Ok(DeliverResult::Fatal(sig));
        }
        return Ok(DeliverResult::Ignored);
    }

    state.clear_pending(sig);
    if bits32 {
        deliver_i386(state, cpu, memory, sig, act)?;
    } else {
        deliver_x86_64(state, cpu, memory, sig, act)?;
    }
    if act.flags & SA_NODEFER == 0 {
        state.blocked.add(sig);
    }
    state.blocked = state.blocked.union(act.mask);
    Ok(DeliverResult::Handled)
}

/// Deliver `sig` to an ARM64 guest.
pub fn deliver_arm64_sig(
    state: &mut SignalState,
    cpu: &mut Arm64Cpu,
    memory: &mut Memory,
    sig: i32,
) -> Result<DeliverResult, MemoryError> {
    if !(1..=NSIG as i32).contains(&sig) {
        return Ok(DeliverResult::Ignored);
    }
    if state.blocked.contains(sig) {
        state.queue(sig);
        return Ok(DeliverResult::Ignored);
    }
    let act = state.action(sig);
    if act.handler == SIG_IGN || (act.handler == SIG_DFL && is_ignored_default(sig)) {
        return Ok(DeliverResult::Ignored);
    }
    if act.handler == SIG_DFL {
        if is_fatal_default(sig) {
            return Ok(DeliverResult::Fatal(sig));
        }
        return Ok(DeliverResult::Ignored);
    }

    state.clear_pending(sig);
    deliver_arm64(state, cpu, memory, sig, act)?;
    if act.flags & SA_NODEFER == 0 {
        state.blocked.add(sig);
    }
    state.blocked = state.blocked.union(act.mask);
    Ok(DeliverResult::Handled)
}

/// Read/write `struct sigaction` (x86-64 layout: handler, flags, restorer, mask).
pub fn read_sigaction_64(memory: &Memory, addr: u64) -> Result<SigAction, MemoryError> {
    Ok(SigAction {
        handler: memory.read_u64(addr).map_err(MemoryError::from)?,
        flags: memory.read_u64(addr + 8).map_err(MemoryError::from)?,
        restorer: memory.read_u64(addr + 16).map_err(MemoryError::from)?,
        mask: SigSet(memory.read_u64(addr + 24).map_err(MemoryError::from)?),
    })
}

pub fn write_sigaction_64(memory: &mut Memory, addr: u64, act: &SigAction) -> Result<(), MemoryError> {
    memory.write_u64(addr, act.handler).map_err(MemoryError::from)?;
    memory.write_u64(addr + 8, act.flags).map_err(MemoryError::from)?;
    memory.write_u64(addr + 16, act.restorer).map_err(MemoryError::from)?;
    memory.write_u64(addr + 24, act.mask.0).map_err(MemoryError::from)?;
    Ok(())
}

pub fn read_sigaction_32(memory: &Memory, addr: u64) -> Result<SigAction, MemoryError> {
    Ok(SigAction {
        handler: memory.read_u32(addr).map_err(MemoryError::from)? as u64,
        flags: memory.read_u32(addr + 4).map_err(MemoryError::from)? as u64,
        restorer: memory.read_u32(addr + 8).map_err(MemoryError::from)? as u64,
        mask: SigSet(memory.read_u64(addr + 12).unwrap_or(0)),
    })
}

pub fn write_sigaction_32(memory: &mut Memory, addr: u64, act: &SigAction) -> Result<(), MemoryError> {
    memory.write_u32(addr, act.handler as u32).map_err(MemoryError::from)?;
    memory.write_u32(addr + 4, act.flags as u32).map_err(MemoryError::from)?;
    memory.write_u32(addr + 8, act.restorer as u32).map_err(MemoryError::from)?;
    let _ = memory.write_u64(addr + 12, act.mask.0);
    Ok(())
}
