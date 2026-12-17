//! Process image + step/run loop for Linux ELF binaries.

use std::collections::HashSet;

use binb_elf::{load_elf, setup_stack, ElfArch, ElfError, ElfInfo, GuestFs};
use binb_linux::{Abi, DeliverResult, SyscallAction, SyscallHandler, VirtualFs};
use binb_mem::{Memory, MemoryError};
use thiserror::Error;

pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 100_000_000;

/// Named guest memory region (for UIs / debugging).
#[derive(Debug, Clone)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub label: String,
}

#[derive(Debug, Error)]
pub enum MachineError {
    #[error(transparent)]
    Elf(#[from] ElfError),
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[error("CPU fault: {0}")]
    Fault(String),
    #[error("all threads blocked")]
    Deadlock,
    #[error("execve failed: {0}")]
    Exec(String),
}

/// Why execution stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitReason {
    /// Still runnable after a single step.
    Running,
    /// Guest called `exit` / `exit_group`.
    Exit(i32),
    /// Instruction budget exhausted.
    MaxInstructions,
    /// Guest `read` needs more host stdin bytes.
    NeedsStdin(usize),
    /// Hit an instruction breakpoint (GDB / debugger).
    Breakpoint,
}

/// Architecture-specific guest CPU.
pub enum Guest {
    X86(binb_x86::Cpu),
    Arm64(binb_arm64::Cpu),
}

impl Clone for Guest {
    fn clone(&self) -> Self {
        match self {
            Self::X86(c) => Self::X86(c.clone()),
            Self::Arm64(c) => Self::Arm64(c.clone()),
        }
    }
}

impl Guest {
    pub fn pc(&self) -> u64 {
        match self {
            Self::X86(c) => c.rip,
            Self::Arm64(c) => c.pc,
        }
    }

    pub fn set_pc(&mut self, pc: u64) {
        match self {
            Self::X86(c) => c.rip = pc,
            Self::Arm64(c) => c.pc = pc,
        }
    }

    pub fn sp(&self) -> u64 {
        match self {
            Self::X86(c) => c.gpr[binb_x86::cpu::reg::RSP],
            Self::Arm64(c) => c.sp(),
        }
    }

    pub fn icount(&self) -> u64 {
        match self {
            Self::X86(c) => c.icount,
            Self::Arm64(c) => c.icount,
        }
    }

    pub fn flags(&self) -> u64 {
        match self {
            Self::X86(c) => c.rflags,
            Self::Arm64(c) => c.pstate,
        }
    }

    pub fn set_flags(&mut self, flags: u64) {
        match self {
            Self::X86(c) => c.rflags = flags,
            Self::Arm64(c) => c.pstate = flags,
        }
    }

    fn set_return_0(&mut self) {
        match self {
            Self::X86(c) => c.gpr[binb_x86::cpu::reg::RAX] = 0,
            Self::Arm64(c) => c.x[0] = 0,
        }
    }

    fn set_stack(&mut self, sp: u64) {
        match self {
            Self::X86(c) => c.gpr[binb_x86::cpu::reg::RSP] = sp,
            Self::Arm64(c) => c.set_sp(sp),
        }
    }

    fn set_tls(&mut self, tls: u64) {
        match self {
            Self::X86(c) => c.set_fs_base(tls),
            Self::Arm64(c) => c.tpidr_el0 = tls,
        }
    }
}

/// One in-VM process (memory + linux state + per-thread CPUs).
struct Proc {
    guest_threads: Vec<Guest>,
    memory: Memory,
    linux: SyscallHandler,
    info: ElfInfo,
    regions: Vec<Region>,
}

/// Options when loading an ELF into a [`Machine`].
pub struct LoadOptions {
    pub args: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub vfs: VirtualFs,
    pub max_instructions: u64,
    pub trace_syscalls: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            args: vec![b"program".to_vec()],
            env: Vec::new(),
            vfs: VirtualFs::new(),
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            trace_syscalls: false,
        }
    }
}

impl LoadOptions {
    pub fn with_sysroot(mut self, path: &str) -> Self {
        self.vfs = VirtualFs::with_sysroot(path);
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        self.args = args.into_iter().map(|s| s.as_ref().to_vec()).collect();
        self
    }

    pub fn env<I, S>(mut self, env: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        self.env = env.into_iter().map(|s| s.as_ref().to_vec()).collect();
        self
    }
}

/// Adapter so [`VirtualFs`] satisfies [`GuestFs`] for the ELF loader.
struct VfsGuestFs<'a>(&'a VirtualFs);

impl GuestFs for VfsGuestFs<'_> {
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self.0.read_file(path)
    }
}

/// Fully loaded Linux ELF process ready to step/run.
pub struct Machine {
    procs: Vec<Proc>,
    current_proc: usize,
    pub max_instructions: u64,
    /// Instruction breakpoints (checked by [`Self::continue_execution`]).
    breakpoints: HashSet<u64>,
    /// After stopping on a breakpoint, the next continue steps once past it.
    resuming_from_breakpoint: bool,
    /// Last exit code if the guest has exited (for GDB `Wxx` replies).
    last_exit_code: Option<i32>,
}

impl Machine {
    /// Load a static or dynamic ELF. Dynamic binaries need a VFS that can
    /// supply `PT_INTERP` (and later libc via syscalls).
    pub fn from_elf(elf_bytes: &[u8], mut opts: LoadOptions) -> Result<Self, MachineError> {
        let proc = Self::build_proc(elf_bytes, &mut opts)?;
        Ok(Self {
            procs: vec![proc],
            current_proc: 0,
            max_instructions: opts.max_instructions,
            breakpoints: HashSet::new(),
            resuming_from_breakpoint: false,
            last_exit_code: None,
        })
    }

    fn build_proc(elf_bytes: &[u8], opts: &mut LoadOptions) -> Result<Proc, MachineError> {
        let mut memory = Memory::new();
        let info = load_elf(&mut memory, elf_bytes, &VfsGuestFs(&opts.vfs))?;

        let arg_refs: Vec<&[u8]> = opts.args.iter().map(|a| a.as_slice()).collect();
        let env_refs: Vec<&[u8]> = opts.env.iter().map(|e| e.as_slice()).collect();
        let sp = setup_stack(&mut memory, &info, &arg_refs, &env_refs)?;

        let abi = match info.arch {
            ElfArch::X86_64 => Abi::X86_64,
            ElfArch::I386 => Abi::I386,
            ElfArch::Arm64 => Abi::Arm64,
        };
        let mut linux = SyscallHandler::new(info.brk_start, abi);
        linux.vfs = std::mem::replace(&mut opts.vfs, VirtualFs::new());
        // Keep vfs on opts for subsequent exec? Move into linux only.
        linux.trace = opts.trace_syscalls;
        if let Some(arg0) = opts.args.first() {
            linux.exe_path = String::from_utf8_lossy(arg0).into_owned();
        }

        let guest = match info.arch {
            ElfArch::X86_64 => {
                let mut cpu = binb_x86::Cpu::new(binb_x86::Mode::Bits64);
                cpu.rip = info.entry;
                cpu.gpr[binb_x86::cpu::reg::RSP] = sp;
                Guest::X86(cpu)
            }
            ElfArch::I386 => {
                let mut cpu = binb_x86::Cpu::new(binb_x86::Mode::Bits32);
                cpu.rip = info.entry;
                cpu.gpr[binb_x86::cpu::reg::RSP] = sp;
                Guest::X86(cpu)
            }
            ElfArch::Arm64 => {
                let mut cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
                cpu.pc = info.entry;
                cpu.set_sp(sp);
                Guest::Arm64(cpu)
            }
        };

        let mut regions = Vec::new();
        for &(s, e) in &info.main_ranges {
            regions.push(Region {
                start: s,
                end: e,
                label: "main".into(),
            });
        }
        let interp_label = info
            .interp_path
            .clone()
            .unwrap_or_else(|| "interpreter".into());
        for &(s, e) in &info.interp_ranges {
            regions.push(Region {
                start: s,
                end: e,
                label: interp_label.clone(),
            });
        }

        log::info!(
            "machine: arch={:?} entry={:#x} sp={:#x} brk={:#x} interp={:?}",
            info.arch,
            info.entry,
            sp,
            info.brk_start,
            info.interp_path
        );

        Ok(Proc {
            guest_threads: vec![guest],
            memory,
            linux,
            info,
            regions,
        })
    }

    /// Convenience: load with empty VFS (static binaries only).
    pub fn from_elf_static(elf_bytes: &[u8], args: &[&[u8]]) -> Result<Self, MachineError> {
        let opts = LoadOptions::default().args(args.iter().copied());
        Self::from_elf(elf_bytes, opts)
    }

    /// Convenience: load with a host sysroot mounted as guest `/`.
    pub fn from_elf_with_sysroot(
        elf_bytes: &[u8],
        args: &[&[u8]],
        sysroot: &str,
    ) -> Result<Self, MachineError> {
        let opts = LoadOptions::default()
            .args(args.iter().copied())
            .with_sysroot(sysroot);
        Self::from_elf(elf_bytes, opts)
    }

    fn proc(&self) -> &Proc {
        &self.procs[self.current_proc]
    }

    fn proc_mut(&mut self) -> &mut Proc {
        &mut self.procs[self.current_proc]
    }

    /// Active guest CPU (current thread of current process).
    pub fn guest(&self) -> &Guest {
        let p = self.proc();
        &p.guest_threads[p.linux.threads.current]
    }

    pub fn guest_mut(&mut self) -> &mut Guest {
        let idx = self.procs[self.current_proc].linux.threads.current;
        &mut self.procs[self.current_proc].guest_threads[idx]
    }

    pub fn memory(&self) -> &Memory {
        &self.proc().memory
    }

    pub fn memory_mut(&mut self) -> &mut Memory {
        &mut self.proc_mut().memory
    }

    pub fn linux(&self) -> &SyscallHandler {
        &self.proc().linux
    }

    pub fn linux_mut(&mut self) -> &mut SyscallHandler {
        &mut self.proc_mut().linux
    }

    pub fn info(&self) -> &ElfInfo {
        &self.proc().info
    }

    pub fn regions(&self) -> &[Region] {
        &self.proc().regions
    }

    /// Compatibility accessors used by existing callers.
    pub fn guest_field(&self) -> &Guest {
        self.guest()
    }

    fn sync_thread_count(&mut self) {
        let p = self.proc_mut();
        while p.guest_threads.len() < p.linux.threads.threads.len() {
            // Placeholder; SpawnThread fills properly.
            p.guest_threads.push(p.guest_threads[0].clone());
        }
    }

    fn schedule_next(&mut self) -> Result<(), MachineError> {
        // Try threads in current process first, then other processes.
        let start_proc = self.current_proc;
        for _ in 0..self.procs.len() {
            let p = &mut self.procs[self.current_proc];
            if p.linux.threads.schedule_next() {
                return Ok(());
            }
            // Also try current if runnable
            if p.linux.threads.current().is_runnable() {
                return Ok(());
            }
            self.current_proc = (self.current_proc + 1) % self.procs.len();
        }
        // Restore and check any runnable anywhere
        self.current_proc = start_proc;
        for (i, p) in self.procs.iter_mut().enumerate() {
            for (j, t) in p.linux.threads.threads.iter().enumerate() {
                if t.is_runnable() {
                    self.current_proc = i;
                    p.linux.threads.current = j;
                    return Ok(());
                }
            }
        }
        Err(MachineError::Deadlock)
    }

    /// Test helper: apply a syscall action (fork/spawn/…) without stepping.
    pub fn apply_syscall_action_for_test(
        &mut self,
        action: SyscallAction,
    ) -> Result<ExitReason, MachineError> {
        self.handle_action(action)
    }

    fn handle_action(&mut self, action: SyscallAction) -> Result<ExitReason, MachineError> {
        match action {
            SyscallAction::Continue => Ok(ExitReason::Running),
            SyscallAction::Exit(code) => {
                // If other runnable threads/processes remain, reap current and continue.
                let tid = self.linux().current_tid();
                let pid = self.linux().pid;
                if let Some(idx) = self.linux_mut().threads.find_tid(tid) {
                    self.linux_mut().threads.threads[idx].state =
                        binb_linux::ThreadState::Zombie;
                }
                self.linux_mut().exit_code = Some(code);
                let fully_dead = self
                    .linux()
                    .threads
                    .threads
                    .iter()
                    .all(|t| matches!(t.state, binb_linux::ThreadState::Zombie));
                if fully_dead {
                    self.wake_waiters_for_child(pid);
                }
                if self.schedule_next().is_ok() {
                    Ok(ExitReason::Running)
                } else {
                    self.last_exit_code = Some(code);
                    Ok(ExitReason::Exit(code))
                }
            }
            SyscallAction::NeedsStdin(n) => Ok(ExitReason::NeedsStdin(n)),
            SyscallAction::Blocked => {
                self.schedule_next()?;
                Ok(ExitReason::Running)
            }
            SyscallAction::SpawnThread {
                child_tid,
                child_stack,
                child_tls,
                ..
            } => {
                let mut child = self.guest().clone();
                child.set_return_0();
                if child_stack != 0 {
                    child.set_stack(child_stack);
                }
                if let Some(tls) = child_tls {
                    child.set_tls(tls);
                }
                // Align guest_threads with ThreadTable order (child was pushed last).
                let p = self.proc_mut();
                if let Some(idx) = p.linux.threads.find_tid(child_tid) {
                    while p.guest_threads.len() <= idx {
                        p.guest_threads.push(p.guest_threads[0].clone());
                    }
                    p.guest_threads[idx] = child;
                } else {
                    p.guest_threads.push(child);
                }
                let _ = child_tid;
                Ok(ExitReason::Running)
            }
            SyscallAction::Fork { child_pid } => {
                let parent_guest = self.guest().clone();
                let mut child_guest = parent_guest.clone();
                child_guest.set_return_0();

                let memory = self.memory().clone();
                let mut child_linux = self.linux().fork_os_state(child_pid);
                // Ensure child's main tid matches
                child_linux.threads = binb_linux::ThreadTable::new_main(child_pid);
                child_linux.threads.current_mut().signal =
                    self.linux().threads.current().signal.clone();

                let info = self.info().clone();
                let regions = self.regions().to_vec();
                self.procs.push(Proc {
                    guest_threads: vec![child_guest],
                    memory,
                    linux: child_linux,
                    info,
                    regions,
                });
                // Parent already has RAX/X0 = child_pid from syscall handler.
                Ok(ExitReason::Running)
            }
            SyscallAction::Execve { path, argv, envp } => {
                self.do_execve(&path, &argv, &envp)?;
                Ok(ExitReason::Running)
            }
            SyscallAction::Wait {
                pid,
                options,
                status_ptr,
            } => self.handle_wait(pid, options, status_ptr),
        }
    }

    const WNOHANG: u32 = 0x1;

    fn set_syscall_return(&mut self, val: u64) {
        match self.guest_mut() {
            Guest::X86(cpu) => cpu.gpr[binb_x86::cpu::reg::RAX] = val,
            Guest::Arm64(cpu) => cpu.x[0] = val,
        }
    }

    fn find_zombie_child(&self, want_pid: i64) -> Option<(usize, u32, i32)> {
        let parent_pid = self.linux().pid;
        for (idx, p) in self.procs.iter().enumerate() {
            if idx == self.current_proc {
                continue;
            }
            // MVP: any other process is treated as a child of the waiter.
            let _ = parent_pid;
            let child_pid = p.linux.pid;
            if want_pid > 0 && child_pid as i64 != want_pid {
                continue;
            }
            let all_zombie = p
                .linux
                .threads
                .threads
                .iter()
                .all(|t| matches!(t.state, binb_linux::ThreadState::Zombie));
            if all_zombie {
                let code = p.linux.exit_code.unwrap_or(0);
                return Some((idx, child_pid, code));
            }
        }
        None
    }

    /// When a child becomes fully zombie, complete one matching `wait4` if any.
    /// Leaves `BlockedWait` params intact until reap (do not clear to Runnable first).
    fn wake_waiters_for_child(&mut self, child_pid: u32) {
        let waiter = {
            let mut found = None;
            for (pi, p) in self.procs.iter().enumerate() {
                for (ti, t) in p.linux.threads.threads.iter().enumerate() {
                    if let binb_linux::ThreadState::BlockedWait {
                        want_pid,
                        status_ptr,
                        options,
                    } = t.state
                    {
                        if want_pid < 0 || want_pid as u32 == child_pid {
                            found = Some((pi, ti, want_pid, status_ptr, options));
                            break;
                        }
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            found
        };
        let Some((pi, ti, want_pid, status_ptr, options)) = waiter else {
            return;
        };
        self.current_proc = pi;
        self.procs[pi].linux.threads.current = ti;
        self.procs[pi].linux.threads.threads[ti].state =
            binb_linux::ThreadState::Runnable;
        let _ = self.handle_wait(want_pid as i64, options, status_ptr);
    }

    fn handle_wait(
        &mut self,
        want_pid: i64,
        options: u32,
        status_ptr: u64,
    ) -> Result<ExitReason, MachineError> {
        if let Some((idx, child_pid, code)) = self.find_zombie_child(want_pid) {
            if status_ptr != 0 {
                // Normal exit: status = (code & 0xff) << 8
                let status = ((code as u32) & 0xff) << 8;
                self.memory_mut()
                    .write_u32(status_ptr, status)
                    .map_err(|e| MachineError::Fault(e.to_string()))?;
            }
            // Fold child stdio into the waiting parent before reap.
            let (out, err) = {
                let child = &self.procs[idx].linux;
                (child.stdout.clone(), child.stderr.clone())
            };
            self.linux_mut().stdout.extend_from_slice(&out);
            self.linux_mut().stderr.extend_from_slice(&err);
            let removing_current = idx == self.current_proc;
            self.procs.remove(idx);
            if removing_current {
                self.current_proc = 0.min(self.procs.len().saturating_sub(1));
            } else if self.current_proc > idx {
                self.current_proc -= 1;
            }
            self.set_syscall_return(child_pid as u64);
            return Ok(ExitReason::Running);
        }

        // No matching child left at all → ECHILD.
        let has_any_other = self.procs.len() > 1;
        if !has_any_other {
            self.set_syscall_return((-10i64) as u64); // ECHILD
            return Ok(ExitReason::Running);
        }

        if options & Self::WNOHANG != 0 {
            self.set_syscall_return(0);
            return Ok(ExitReason::Running);
        }

        // Block until a child exits; cooperative schedule runs the child.
        self.linux_mut().threads.current_mut().state =
            binb_linux::ThreadState::BlockedWait {
                want_pid: want_pid as i32,
                status_ptr,
                options,
            };
        self.schedule_next()?;
        Ok(ExitReason::Running)
    }

    /// Reload an ELF from the current process VFS into this process (also used by tests).
    pub fn execve_path(
        &mut self,
        path: &str,
        argv: &[Vec<u8>],
        envp: &[Vec<u8>],
    ) -> Result<(), MachineError> {
        self.do_execve(path, argv, envp)
    }

    fn do_execve(
        &mut self,
        path: &str,
        argv: &[Vec<u8>],
        envp: &[Vec<u8>],
    ) -> Result<(), MachineError> {
        let bytes = self
            .linux()
            .vfs
            .read_file(path)
            .ok_or_else(|| MachineError::Exec(format!("ENOENT {path}")))?;

        let vfs = self.linux().vfs.clone();
        let mut opts = LoadOptions {
            args: if argv.is_empty() {
                vec![path.as_bytes().to_vec()]
            } else {
                argv.to_vec()
            },
            env: envp.to_vec(),
            vfs,
            max_instructions: self.max_instructions,
            trace_syscalls: self.linux().trace,
        };
        let new_proc = Self::build_proc(&bytes, &mut opts)?;
        // Preserve pid
        let pid = self.linux().pid;
        let mut np = new_proc;
        np.linux.pid = pid;
        np.linux.threads = binb_linux::ThreadTable::new_main(pid);
        // Swap current process image
        let idx = self.current_proc;
        self.procs[idx] = np;
        Ok(())
    }

    /// If the current thread is blocked in wait4 and a zombie child exists, finish the wait.
    fn complete_pending_wait(&mut self) -> Result<(), MachineError> {
        let pending = match self.linux().threads.current().state {
            binb_linux::ThreadState::BlockedWait {
                want_pid,
                status_ptr,
                options,
            } => Some((want_pid, status_ptr, options)),
            _ => None,
        };
        let Some((want_pid, status_ptr, options)) = pending else {
            return Ok(());
        };
        if self.find_zombie_child(want_pid as i64).is_some() {
            self.linux_mut().threads.current_mut().state =
                binb_linux::ThreadState::Runnable;
            let _ = self.handle_wait(want_pid as i64, options, status_ptr)?;
        }
        Ok(())
    }

    /// Execute one instruction (and handle a syscall if it traps).
    ///
    /// Does **not** check instruction breakpoints (use [`Self::continue_execution`] for that).
    pub fn step(&mut self) -> Result<ExitReason, MachineError> {
        if let Some(code) = self.last_exit_code {
            return Ok(ExitReason::Exit(code));
        }
        if self.guest().icount() >= self.max_instructions {
            return Ok(ExitReason::MaxInstructions);
        }
        self.complete_pending_wait()?;
        // Still blocked in wait — switch away.
        if matches!(
            self.linux().threads.current().state,
            binb_linux::ThreadState::BlockedWait { .. }
        ) {
            self.schedule_next()?;
            return Ok(ExitReason::Running);
        }
        self.sync_thread_count();

        let proc_idx = self.current_proc;
        let thr_idx = self.procs[proc_idx].linux.threads.current;

        let step_result: Result<Option<SyscallAction>, MachineError> = {
            let p = &mut self.procs[proc_idx];
            p.linux.current_ic = p.guest_threads[thr_idx].icount();
            match &mut p.guest_threads[thr_idx] {
                Guest::X86(cpu) => match binb_x86::step(cpu, &mut p.memory) {
                    Ok(None) => Ok(None),
                    Ok(Some(event)) => {
                        let action = p.linux.dispatch_x86(cpu, &mut p.memory, event)?;
                        Ok(Some(action))
                    }
                    Err(e) => {
                        let sig = e.signal();
                        match p.linux.deliver_fault_x86(cpu, &mut p.memory, sig)? {
                            DeliverResult::Handled | DeliverResult::Ignored => Ok(None),
                            DeliverResult::Fatal(s) => {
                                self.last_exit_code = Some(128 + s);
                                return Ok(ExitReason::Exit(128 + s));
                            }
                        }
                    }
                },
                Guest::Arm64(cpu) => match binb_arm64::step(cpu, &mut p.memory) {
                    Ok(None) => Ok(None),
                    Ok(Some(binb_arm64::Event::Syscall)) => {
                        let action = p.linux.handle_arm64_cpu(cpu, &mut p.memory)?;
                        Ok(Some(action))
                    }
                    Err(e) => {
                        let sig = e.signal();
                        match p.linux.deliver_fault_arm64(cpu, &mut p.memory, sig)? {
                            DeliverResult::Handled | DeliverResult::Ignored => Ok(None),
                            DeliverResult::Fatal(s) => {
                                self.last_exit_code = Some(128 + s);
                                return Ok(ExitReason::Exit(128 + s));
                            }
                        }
                    }
                },
            }
        };

        match step_result? {
            None => Ok(ExitReason::Running),
            Some(action) => self.handle_action(action),
        }
    }

    /// Run until exit / budget / stdin / breakpoint (if any are set).
    pub fn run(&mut self) -> Result<ExitReason, MachineError> {
        if self.breakpoints.is_empty() {
            loop {
                match self.step()? {
                    ExitReason::Running => {}
                    other => return Ok(other),
                }
            }
        } else {
            self.continue_execution()
        }
    }

    /// Continue until exit, budget, stdin, or an instruction breakpoint.
    ///
    /// When resuming from a breakpoint stop, steps once without re-trapping so
    /// GDB `continue` can leave the breakpoint address.
    pub fn continue_execution(&mut self) -> Result<ExitReason, MachineError> {
        if let Some(code) = self.last_exit_code {
            return Ok(ExitReason::Exit(code));
        }
        if self.resuming_from_breakpoint {
            self.resuming_from_breakpoint = false;
            match self.step()? {
                ExitReason::Running => {}
                other => return Ok(other),
            }
        }
        loop {
            let pc = self.guest().pc();
            if self.breakpoints.contains(&pc) {
                self.resuming_from_breakpoint = true;
                return Ok(ExitReason::Breakpoint);
            }
            match self.step()? {
                ExitReason::Running => {}
                other => return Ok(other),
            }
        }
    }

    /// Insert an instruction breakpoint at `addr`. Returns `true` if newly added.
    pub fn add_breakpoint(&mut self, addr: u64) -> bool {
        self.breakpoints.insert(addr)
    }

    /// Remove an instruction breakpoint. Returns `true` if it was present.
    pub fn remove_breakpoint(&mut self, addr: u64) -> bool {
        self.breakpoints.remove(&addr)
    }

    /// Whether `addr` has an instruction breakpoint.
    pub fn has_breakpoint(&self, addr: u64) -> bool {
        self.breakpoints.contains(&addr)
    }

    /// Guest has exited (for GDB stop replies).
    pub fn is_exited(&self) -> bool {
        self.last_exit_code.is_some()
    }

    /// Exit code when [`Self::is_exited`].
    pub fn exit_code(&self) -> Option<i32> {
        self.last_exit_code
    }

    /// Bytes written to guest stdout (fd 1) across all in-VM processes.
    pub fn stdout(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for p in &self.procs {
            out.extend_from_slice(&p.linux.stdout);
        }
        out
    }

    /// Bytes written to guest stderr (fd 2) across all in-VM processes.
    pub fn stderr(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for p in &self.procs {
            out.extend_from_slice(&p.linux.stderr);
        }
        out
    }
}

// Public field-style compatibility: expose nested state via methods used in tests.
impl Machine {
    /// Number of threads in the current process.
    pub fn thread_count(&self) -> usize {
        self.linux().threads.threads.len()
    }

    /// Number of processes in the in-VM table.
    pub fn process_count(&self) -> usize {
        self.procs.len()
    }

    /// Peek guest memory of the current process (fault → [`MachineError::Fault`]).
    pub fn peek(&self, addr: u64, buf: &mut [u8]) -> Result<(), MachineError> {
        self.memory()
            .peek(addr, buf)
            .map_err(|e| MachineError::Fault(e.to_string()))
    }

    /// Peek guest memory of process `idx`.
    pub fn peek_process(
        &self,
        idx: usize,
        addr: u64,
        buf: &mut [u8],
    ) -> Result<(), MachineError> {
        self.procs
            .get(idx)
            .ok_or_else(|| MachineError::Exec(format!("no process {idx}")))?
            .memory
            .peek(addr, buf)
            .map_err(|e| MachineError::Fault(e.to_string()))
    }

    /// Switch the active process (test / debugger helper).
    pub fn switch_process_for_test(&mut self, idx: usize) -> Result<(), MachineError> {
        if idx >= self.procs.len() {
            return Err(MachineError::Exec(format!("no process {idx}")));
        }
        self.current_proc = idx;
        Ok(())
    }

    /// Syscall return register of the current guest (RAX / X0).
    pub fn syscall_return(&self) -> u64 {
        match self.guest() {
            Guest::X86(cpu) => cpu.gpr[binb_x86::cpu::reg::RAX],
            Guest::Arm64(cpu) => cpu.x[0],
        }
    }
}
