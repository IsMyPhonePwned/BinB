//! Guest thread metadata and futex wait queues (MVP).

use super::signal::{SigSet, SignalState};

pub type Tid = u32;
pub type Pid = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    Runnable,
    BlockedFutex { uaddr: u64, val: u32 },
    BlockedPoll,
    /// Blocked in `wait4` / `waitid` for a child process.
    BlockedWait {
        /// `-1` = any child; `>0` = specific PID.
        want_pid: i32,
        status_ptr: u64,
        options: u32,
    },
    Zombie,
}

#[derive(Debug, Clone)]
pub struct Thread {
    pub tid: Tid,
    pub pid: Pid,
    pub state: ThreadState,
    pub clear_tid: Option<u64>,
    pub robust_list: Option<u64>,
    pub signal: SignalState,
    /// Child TLS descriptor base (CLONE_SETTLS) — applied by the VM on switch.
    pub tls_desc: Option<u64>,
}

impl Thread {
    pub fn new(tid: Tid, pid: Pid) -> Self {
        Self {
            tid,
            pid,
            state: ThreadState::Runnable,
            clear_tid: None,
            robust_list: None,
            signal: SignalState::default(),
            tls_desc: None,
        }
    }

    pub fn is_runnable(&self) -> bool {
        matches!(self.state, ThreadState::Runnable)
    }
}

#[derive(Debug, Clone)]
pub struct FutexWaiter {
    pub tid: Tid,
    pub uaddr: u64,
}

/// Clone flags (subset).
#[allow(dead_code)]
pub mod clone_flags {
    pub const CLONE_VM: u64 = 0x0000_0100;
    pub const CLONE_FS: u64 = 0x0000_0200;
    pub const CLONE_FILES: u64 = 0x0000_0400;
    pub const CLONE_SIGHAND: u64 = 0x0000_0800;
    pub const CLONE_THREAD: u64 = 0x0001_0000;
    pub const CLONE_SETTLS: u64 = 0x0008_0000;
    pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
}

#[derive(Debug, Default)]
pub struct ThreadTable {
    pub threads: Vec<Thread>,
    pub current: usize,
    pub next_tid: Tid,
    pub pid: Pid,
    pub futex_waiters: Vec<FutexWaiter>,
}

impl ThreadTable {
    pub fn new_main(pid: Pid) -> Self {
        let mut t = Self {
            threads: vec![Thread::new(pid, pid)],
            current: 0,
            next_tid: pid + 1,
            pid,
            futex_waiters: Vec::new(),
        };
        t.threads[0].tid = pid;
        t
    }

    pub fn current(&self) -> &Thread {
        &self.threads[self.current]
    }

    pub fn current_mut(&mut self) -> &mut Thread {
        &mut self.threads[self.current]
    }

    pub fn alloc_tid(&mut self) -> Tid {
        let t = self.next_tid;
        self.next_tid = self.next_tid.wrapping_add(1).max(2);
        t
    }

    pub fn find_tid(&self, tid: Tid) -> Option<usize> {
        self.threads.iter().position(|t| t.tid == tid)
    }

    /// Pick next runnable thread after `current` (round-robin). Returns false if none.
    pub fn schedule_next(&mut self) -> bool {
        let n = self.threads.len();
        if n == 0 {
            return false;
        }
        for i in 1..=n {
            let idx = (self.current + i) % n;
            if self.threads[idx].is_runnable() {
                self.current = idx;
                return true;
            }
        }
        false
    }

    pub fn wake_futex(&mut self, uaddr: u64, max: usize) -> usize {
        let mut woken = 0;
        let mut i = 0;
        while i < self.futex_waiters.len() && woken < max {
            if self.futex_waiters[i].uaddr == uaddr {
                let tid = self.futex_waiters[i].tid;
                self.futex_waiters.remove(i);
                if let Some(idx) = self.find_tid(tid) {
                    self.threads[idx].state = ThreadState::Runnable;
                    woken += 1;
                }
            } else {
                i += 1;
            }
        }
        woken
    }
}

/// Shared mask helper for CLONE_SIGHAND — copy parent's blocked set.
#[allow(dead_code)]
pub fn inherit_blocked(parent: &SignalState) -> SigSet {
    parent.blocked
}
