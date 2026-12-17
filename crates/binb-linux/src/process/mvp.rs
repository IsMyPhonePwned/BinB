//! Milestone MVP helpers: signals, clone/fork/execve, futex, poll wiring.

use binb_arm64::Cpu as Arm64Cpu;
use binb_mem::{Memory, MemoryError, Perms, PAGE_MASK, PAGE_SIZE};
use binb_x86::cpu::reg;
use binb_x86::Cpu;

use super::poll::{self, EpollState};
use super::signal::{
    deliver_arm64_sig, deliver_x86, read_sigaction_32, read_sigaction_64, restore_arm64,
    restore_i386, restore_x86_64, write_sigaction_32, write_sigaction_64, DeliverResult,
    SigAltStack, SigSet, SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK,
};
use super::thread::{self, Thread, ThreadState, ThreadTable};
use super::{SyscallAction, SyscallHandler};

impl SyscallHandler {
    pub(crate) fn init_mvp_fields(pid: u32) -> (ThreadTable, EpollState, u32) {
        (ThreadTable::new_main(pid), EpollState::new(), pid + 1)
    }

    /// Deep-copy OS state for `fork` (new PID, one main thread). Sinks are not cloned.
    pub fn fork_os_state(&self, child_pid: u32) -> Self {
        let mut child = Self::new(self.brk_start, self.abi);
        child.stdout = self.stdout.clone();
        child.stderr = self.stderr.clone();
        child.brk_addr = self.brk_addr;
        child.brk_start = self.brk_start;
        child.next_mmap = self.next_mmap;
        child.stdin_data = self.stdin_data.clone();
        child.stdin_pos = self.stdin_pos;
        child.trace = self.trace;
        child.vfs = self.vfs.clone();
        child.fd_table = self.fd_table.clone();
        child.exe_path = self.exe_path.clone();
        child.cwd = self.cwd.clone();
        child.umask = self.umask;
        child.clock_mono_ns = self.clock_mono_ns;
        child.allow_network = self.allow_network;
        // Native sockets are not cloneable; child starts with empty socket table (MVP).
        child.sockets = std::collections::HashMap::new();
        child.next_socket_fd = self.next_socket_fd;
        child.epoll = self.epoll.clone();
        child.pid = child_pid;
        child.next_child_pid = child_pid + 1;
        child.threads = ThreadTable::new_main(child_pid);
        // Inherit signal dispositions into the new main thread.
        child.threads.current_mut().signal = self.threads.current().signal.clone();
        child
    }

    pub fn current_tid(&self) -> u32 {
        self.threads.current().tid
    }

    pub fn current_pid(&self) -> u32 {
        self.threads.current().pid
    }

    pub fn deliver_fault_x86(
        &mut self,
        cpu: &mut Cpu,
        memory: &mut Memory,
        sig: i32,
    ) -> Result<DeliverResult, MemoryError> {
        let bits32 = matches!(cpu.mode, binb_x86::Mode::Bits32);
        deliver_x86(
            &mut self.threads.current_mut().signal,
            cpu,
            memory,
            sig,
            bits32,
        )
    }

    pub fn deliver_fault_arm64(
        &mut self,
        cpu: &mut Arm64Cpu,
        memory: &mut Memory,
        sig: i32,
    ) -> Result<DeliverResult, MemoryError> {
        deliver_arm64_sig(&mut self.threads.current_mut().signal, cpu, memory, sig)
    }

    pub(crate) fn sys_rt_sigaction(
        &mut self,
        memory: &mut Memory,
        sig: u64,
        act_ptr: u64,
        old_ptr: u64,
        bits32: bool,
    ) -> Result<u64, MemoryError> {
        let sig = sig as i32;
        if !(1..=64).contains(&sig) || sig == 9 || sig == 32 {
            return Ok((-22i64) as u64); // EINVAL (and SIGKILL)
        }
        let state = &mut self.threads.current_mut().signal;
        if old_ptr != 0 {
            let old = state.action(sig);
            if bits32 {
                write_sigaction_32(memory, old_ptr, &old)?;
            } else {
                write_sigaction_64(memory, old_ptr, &old)?;
            }
        }
        if act_ptr != 0 {
            let act = if bits32 {
                read_sigaction_32(memory, act_ptr)?
            } else {
                read_sigaction_64(memory, act_ptr)?
            };
            state.set_action(sig, act);
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigprocmask(
        &mut self,
        memory: &mut Memory,
        how: u64,
        set_ptr: u64,
        old_ptr: u64,
        bits32: bool,
    ) -> Result<u64, MemoryError> {
        let state = &mut self.threads.current_mut().signal;
        if old_ptr != 0 {
            if bits32 {
                memory
                    .write_u64(old_ptr, state.blocked.0)
                    .map_err(MemoryError::from)?;
            } else {
                memory
                    .write_u64(old_ptr, state.blocked.0)
                    .map_err(MemoryError::from)?;
            }
        }
        if set_ptr != 0 {
            let new_set = SigSet(memory.read_u64(set_ptr).map_err(MemoryError::from)?);
            match how as i32 {
                SIG_BLOCK => state.blocked = state.blocked.union(new_set),
                SIG_UNBLOCK => state.blocked = state.blocked.difference(new_set),
                SIG_SETMASK => state.blocked = new_set,
                _ => return Ok((-22i64) as u64),
            }
            // Cannot block SIGKILL/SIGSTOP
            state.blocked.del(9);
            state.blocked.del(19);
        }
        Ok(0)
    }

    pub(crate) fn sys_sigaltstack(
        &mut self,
        memory: &mut Memory,
        uss: u64,
        uoss: u64,
        bits32: bool,
    ) -> Result<u64, MemoryError> {
        let state = &mut self.threads.current_mut().signal;
        if uoss != 0 {
            if bits32 {
                memory
                    .write_u32(uoss, state.altstack.sp as u32)
                    .map_err(MemoryError::from)?;
                memory
                    .write_u32(uoss + 4, state.altstack.flags as u32)
                    .map_err(MemoryError::from)?;
                memory
                    .write_u32(uoss + 8, state.altstack.size as u32)
                    .map_err(MemoryError::from)?;
            } else {
                memory
                    .write_u64(uoss, state.altstack.sp)
                    .map_err(MemoryError::from)?;
                memory
                    .write_u32(uoss + 8, state.altstack.flags as u32)
                    .map_err(MemoryError::from)?;
                memory
                    .write_u64(uoss + 16, state.altstack.size)
                    .map_err(MemoryError::from)?;
            }
        }
        if uss != 0 {
            let (sp, flags, size) = if bits32 {
                (
                    memory.read_u32(uss).map_err(MemoryError::from)? as u64,
                    memory.read_u32(uss + 4).map_err(MemoryError::from)? as i32,
                    memory.read_u32(uss + 8).map_err(MemoryError::from)? as u64,
                )
            } else {
                (
                    memory.read_u64(uss).map_err(MemoryError::from)?,
                    memory.read_u32(uss + 8).map_err(MemoryError::from)? as i32,
                    memory.read_u64(uss + 16).map_err(MemoryError::from)?,
                )
            };
            state.altstack = SigAltStack { sp, size, flags };
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigreturn_x86(
        &mut self,
        cpu: &mut Cpu,
        memory: &Memory,
        bits32: bool,
    ) -> Result<u64, MemoryError> {
        let state = &mut self.threads.current_mut().signal;
        let r = if bits32 {
            restore_i386(state, cpu, memory)
        } else {
            restore_x86_64(state, cpu, memory)
        };
        match r {
            Ok(()) => Ok(cpu.gpr[reg::RAX]),
            Err(_) => Ok((-14i64) as u64), // EFAULT
        }
    }

    pub(crate) fn sys_rt_sigreturn_arm64(
        &mut self,
        cpu: &mut Arm64Cpu,
        memory: &Memory,
    ) -> Result<(), MemoryError> {
        let _ = restore_arm64(&mut self.threads.current_mut().signal, cpu, memory);
        Ok(())
    }

    pub(crate) fn sys_set_tid_address(&mut self, memory: &mut Memory, addr: u64) -> u64 {
        if addr != 0 {
            let page = addr & PAGE_MASK;
            if !memory.is_mapped(page) {
                let _ = memory.mmap(page, PAGE_SIZE as usize, Perms::RW);
            }
        }
        self.threads.current_mut().clear_tid = if addr == 0 { None } else { Some(addr) };
        self.arm64_clear_tid_address = self.threads.current().clear_tid;
        self.current_tid() as u64
    }

    pub(crate) fn sys_set_robust_list(&mut self, head: u64, _len: u64) -> u64 {
        self.threads.current_mut().robust_list = if head == 0 { None } else { Some(head) };
        0
    }

    pub(crate) fn sys_get_robust_list(
        &self,
        memory: &mut Memory,
        _pid: u64,
        head_ptr: u64,
        len_ptr: u64,
    ) -> Result<u64, MemoryError> {
        let head = self.threads.current().robust_list.unwrap_or(0);
        if head_ptr != 0 {
            memory.write_u64(head_ptr, head).map_err(MemoryError::from)?;
        }
        if len_ptr != 0 {
            memory.write_u64(len_ptr, 24).map_err(MemoryError::from)?; // sizeof(robust_list_head)
        }
        Ok(0)
    }

    /// Futex with real wait queues. Returns `(retval, optional Blocked)`.
    pub(crate) fn sys_futex_mvp(
        &mut self,
        memory: &mut Memory,
        uaddr: u64,
        op: u64,
        val: u64,
    ) -> Result<(u64, bool), MemoryError> {
        const FUTEX_WAIT: u64 = 0;
        const FUTEX_WAKE: u64 = 1;
        const EAGAIN: i32 = 11;
        let cmd = op & 0x7F;
        match cmd {
            FUTEX_WAIT => {
                let cur = match memory.read_u32(uaddr) {
                    Ok(v) => v as u64,
                    Err(_) => return Ok(((-14i64) as u64, false)), // EFAULT
                };
                if cur != val {
                    return Ok(((-EAGAIN) as i64 as u64, false));
                }
                // Single-thread fallback: force-unlock so glibc spin loops progress.
                let other_threads = self.threads.threads.len() > 1
                    || self
                        .threads
                        .threads
                        .iter()
                        .any(|t| !t.is_runnable() && t.tid != self.current_tid());
                if !other_threads && self.threads.futex_waiters.is_empty() {
                    let _ = memory.write_u32(uaddr, 0);
                    return Ok((0, false));
                }
                let tid = self.current_tid();
                self.threads.current_mut().state = ThreadState::BlockedFutex {
                    uaddr,
                    val: val as u32,
                };
                self.threads.futex_waiters.push(thread::FutexWaiter { tid, uaddr });
                Ok((0, true))
            }
            FUTEX_WAKE => {
                let n = self.threads.wake_futex(uaddr, val as usize);
                Ok((n as u64, false))
            }
            _ => Ok((0, false)),
        }
    }

    pub(crate) fn sys_clone_mvp(
        &mut self,
        memory: &mut Memory,
        flags: u64,
        stack: u64,
        parent_tid: u64,
        tls: u64,
        child_tid: u64,
    ) -> Result<SyscallAction, MemoryError> {
        use thread::clone_flags::*;
        if flags & CLONE_THREAD != 0 {
            let child_tid_num = self.threads.alloc_tid();
            let mut child = Thread::new(child_tid_num, self.current_pid());
            if flags & CLONE_SIGHAND != 0 {
                child.signal = self.threads.current().signal.clone();
            }
            if flags & CLONE_CHILD_CLEARTID != 0 && child_tid != 0 {
                child.clear_tid = Some(child_tid);
            }
            if flags & CLONE_SETTLS != 0 {
                child.tls_desc = Some(tls);
            }
            if flags & CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
                memory
                    .write_u32(parent_tid, child_tid_num)
                    .map_err(MemoryError::from)?;
            }
            if flags & CLONE_CHILD_SETTID != 0 && child_tid != 0 {
                memory
                    .write_u32(child_tid, child_tid_num)
                    .map_err(MemoryError::from)?;
            }
            self.threads.threads.push(child);
            return Ok(SyscallAction::SpawnThread {
                child_tid: child_tid_num,
                child_stack: stack,
                child_tls: if flags & CLONE_SETTLS != 0 {
                    Some(tls)
                } else {
                    None
                },
                parent_tid_addr: if flags & CLONE_PARENT_SETTID != 0 {
                    Some(parent_tid)
                } else {
                    None
                },
                child_tid_addr: if flags & CLONE_CHILD_SETTID != 0 {
                    Some(child_tid)
                } else {
                    None
                },
            });
        }
        // Process clone / fork-like
        let child_pid = self.next_child_pid;
        self.next_child_pid = self.next_child_pid.wrapping_add(1).max(2);
        if flags & CLONE_PARENT_SETTID != 0 && parent_tid != 0 {
            memory
                .write_u32(parent_tid, child_pid)
                .map_err(MemoryError::from)?;
        }
        Ok(SyscallAction::Fork { child_pid })
    }

    pub(crate) fn sys_fork_mvp(&mut self) -> SyscallAction {
        let child_pid = self.next_child_pid;
        self.next_child_pid = self.next_child_pid.wrapping_add(1).max(2);
        SyscallAction::Fork { child_pid }
    }

    pub(crate) fn read_string_vec(
        &self,
        memory: &Memory,
        ptr: u64,
    ) -> Result<Vec<Vec<u8>>, MemoryError> {
        if ptr == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut i = 0u64;
        loop {
            let p = memory.read_u64(ptr + i * 8).map_err(MemoryError::from)?;
            if p == 0 {
                break;
            }
            let s = self.read_string(memory, p)?;
            out.push(s.into_bytes());
            i += 1;
            if i > 1024 {
                break;
            }
        }
        Ok(out)
    }

    pub(crate) fn sys_execve_mvp(
        &self,
        memory: &Memory,
        path_ptr: u64,
        argv_ptr: u64,
        envp_ptr: u64,
    ) -> Result<SyscallAction, MemoryError> {
        if path_ptr == 0 {
            return Ok(SyscallAction::Continue); // caller should set -EFAULT
        }
        let path = match self.read_string(memory, path_ptr) {
            Ok(p) => p,
            Err(_) => return Ok(SyscallAction::Continue),
        };
        let argv = self.read_string_vec(memory, argv_ptr).unwrap_or_default();
        let envp = self.read_string_vec(memory, envp_ptr).unwrap_or_default();
        Ok(SyscallAction::Execve { path, argv, envp })
    }

    pub(crate) fn sys_poll_mvp(
        &mut self,
        memory: &mut Memory,
        fds: u64,
        nfds: u64,
        timeout_ms: i64,
    ) -> Result<(u64, bool), MemoryError> {
        let n = poll::sys_poll(self, memory, fds, nfds, timeout_ms)?;
        if n == 0 && timeout_ms != 0 && self.threads.threads.len() > 1 {
            self.threads.current_mut().state = ThreadState::BlockedPoll;
            return Ok((0, true));
        }
        Ok((n, false))
    }

    pub(crate) fn sys_select_mvp(
        &mut self,
        memory: &mut Memory,
        nfds: u64,
        readfds: u64,
        writefds: u64,
        exceptfds: u64,
        timeout_nonzero: bool,
    ) -> Result<(u64, bool), MemoryError> {
        let n = poll::sys_select(self, memory, nfds, readfds, writefds, exceptfds)?;
        if n == 0 && timeout_nonzero && self.threads.threads.len() > 1 {
            self.threads.current_mut().state = ThreadState::BlockedPoll;
            return Ok((0, true));
        }
        Ok((n, false))
    }

    /// On thread exit: clear tid + wake futex.
    pub fn finish_thread_exit(&mut self, memory: &mut Memory) {
        if let Some(addr) = self.threads.current().clear_tid {
            let _ = memory.write_u32(addr, 0);
            let _ = self.threads.wake_futex(addr, 1);
        }
        let tid = self.current_tid();
        if let Some(idx) = self.threads.find_tid(tid) {
            self.threads.threads[idx].state = ThreadState::Zombie;
        }
    }
}

