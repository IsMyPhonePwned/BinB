//! Linux syscall and process model (ported from elfbrowser).
//!
//! Implements 80+ Linux system calls for x86-64, i386, and ARM64 ABIs —
//! enough for most statically-linked programs and, with a sysroot,
//! dynamically-linked ones too.

use binb_mem::{Memory, MemoryError};
use binb_x86::cpu::reg;
use binb_x86::{Cpu, Event, Mode};
use crate::vfs::{FdTable, VirtualFs};

mod linux;
mod mvp;
mod poll;
mod signal;
mod thread;

pub use linux::network::NetSocket;
pub use poll::EpollState;
pub use signal::{DeliverResult, SignalState};
pub use thread::{Thread, ThreadState, ThreadTable};

// ═══════════════════════════════════════════════════════════════════════════
//  Public types
// ═══════════════════════════════════════════════════════════════════════════

/// The result of a syscall: either we continue or exit.
#[derive(Debug)]
pub enum SyscallAction {
    Continue,
    Exit(i32),
    /// Guest called read(0, buf, count) but no stdin data/source; host should prompt and feed stdin.
    NeedsStdin(usize),
    /// Current thread blocked on futex/poll; cooperative scheduler should switch.
    Blocked,
    /// Request Machine to spawn a `CLONE_THREAD` sibling using the current CPU as template.
    SpawnThread {
        child_tid: u32,
        child_stack: u64,
        child_tls: Option<u64>,
        parent_tid_addr: Option<u64>,
        child_tid_addr: Option<u64>,
    },
    /// Request Machine to fork: deep-copy memory + handler OS state.
    Fork { child_pid: u32 },
    /// Request Machine to reload an ELF into the calling process.
    Execve {
        path: String,
        argv: Vec<Vec<u8>>,
        envp: Vec<Vec<u8>>,
    },
    /// Request Machine to wait for a child process (cross-process).
    Wait {
        /// `-1` = any child; `>0` = specific PID.
        pid: i64,
        options: u32,
        status_ptr: u64,
    },
}

// ═══════════════════════════════════════════════════════════════════════════
//  Stub macro: set return value and stub_warning for trace + log
// ═══════════════════════════════════════════════════════════════════════════

macro_rules! stub64 {
    ($self:ident, $cpu:ident, $nr:expr, $ret:expr) => {{
        $cpu.gpr[reg::RAX] = ($ret as i64) as u64;
        $self.stub_warning = Some(syscall_name_64($nr).to_string());
    }};
}

macro_rules! stub32 {
    ($self:ident, $cpu:ident, $nr:expr, $ret:expr, $m:ident) => {{
        $cpu.gpr[reg::RAX] = ($ret as i64) as u64 & $m;
        $self.stub_warning = Some(syscall_name_32($nr).to_string());
    }};
}

//  SyscallHandler — per-process state
// ═══════════════════════════════════════════════════════════════════════════

/// Guest CPU width / ABI used to pick brk/mmap layout defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    X86_64,
    I386,
    Arm64,
}

/// Per-process Linux syscall state (fds, brk, vfs, buffered stdio, …).
pub struct SyscallHandler {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub brk_addr: u64,
    pub brk_start: u64,
    pub next_mmap: u64,
    pub stdin_data: Vec<u8>,
    pub stdin_pos: usize,
    pub trace: bool,
    pub trace_log: Vec<String>,
    /// Current instruction count; set by the VM before each handle() call.
    pub current_ic: u64,
    pub vfs: VirtualFs,
    pub fd_table: FdTable,
    pub exe_path: String,
    /// Current working directory (virtual).
    pub cwd: String,
    /// Current umask value.
    pub umask: u32,
    /// Monotonic clock counter (incremented on each clock_gettime call).
    pub(crate) clock_mono_ns: u64,
    /// ARM64: clear_tid address from set_tid_address(96).
    pub arm64_clear_tid_address: Option<u64>,
    /// Optional stdin source when the pre-loaded buffer is exhausted.
    pub stdin_source: Option<Box<dyn FnMut(usize) -> Vec<u8> + Send>>,
    /// Optional live stdout sink.
    pub stdout_sink: Option<Box<dyn FnMut(&[u8]) + Send>>,
    /// Optional live stderr sink.
    pub stderr_sink: Option<Box<dyn FnMut(&[u8]) + Send>>,
    /// Deferred stdout/stderr chunks; drained at the start of the next handle().
    pub(crate) pending_stdout: Vec<Vec<u8>>,
    pub(crate) pending_stderr: Vec<Vec<u8>>,
    /// When set, emit_trace logs a stub warning and appends " (stub)" to the trace line.
    stub_warning: Option<String>,
    /// Regions registered by mmap (start, end, label).
    pub(crate) pending_regions: Vec<(u64, u64, String)>,
    /// Whether real network I/O is authorized.
    pub allow_network: bool,
    /// Open socket descriptors: fd → native TcpStream/UdpSocket abstraction.
    pub sockets: std::collections::HashMap<u32, NetSocket>,
    /// Next socket fd (allocated above normal fds).
    pub next_socket_fd: u32,
    /// Guest threads + futex waiters.
    pub threads: ThreadTable,
    /// epoll interest lists.
    pub epoll: EpollState,
    /// Process id (main thread tid typically equals pid).
    pub pid: u32,
    /// Next PID to allocate on fork.
    pub next_child_pid: u32,
    /// ABI selected at construction (used by fork clone).
    pub abi: Abi,
}

/// Alias matching the BinB “process model” naming.
pub type Process = SyscallHandler;

impl SyscallHandler {
    pub fn new(brk_start: u64, abi: Abi) -> Self {
        let next_mmap = match abi {
            Abi::X86_64 | Abi::Arm64 => 0x0000_7F00_0000_0000u64,
            Abi::I386 => 0x4000_0000u64,
        };
        let pid = 1000u32;
        let (threads, epoll, next_child_pid) = Self::init_mvp_fields(pid);
        Self {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: None,
            brk_addr: brk_start,
            brk_start,
            next_mmap,
            stdin_data: Vec::new(),
            stdin_pos: 0,
            trace: false,
            trace_log: Vec::new(),
            current_ic: 0,
            vfs: VirtualFs::new(),
            fd_table: FdTable::new(),
            exe_path: String::from("/program"),
            cwd: String::from("/"),
            umask: 0o022,
            clock_mono_ns: 0,
            arm64_clear_tid_address: None,
            stdin_source: None,
            stdout_sink: None,
            stderr_sink: None,
            pending_stdout: Vec::new(),
            pending_stderr: Vec::new(),
            stub_warning: None,
            pending_regions: Vec::new(),
            allow_network: false,
            sockets: std::collections::HashMap::new(),
            next_socket_fd: 0x8000,
            threads,
            epoll,
            pid,
            next_child_pid,
            abi,
        }
    }

    /// Convenience: x86-64 layout from a [`Mode`].
    pub fn for_x86(brk_start: u64, mode: Mode) -> Self {
        let abi = match mode {
            Mode::Bits64 => Abi::X86_64,
            Mode::Bits32 => Abi::I386,
        };
        Self::new(brk_start, abi)
    }

    /// Register a mapped region for UI (e.g. mmap). VM drains via take_pending_regions.
    pub fn push_region(&mut self, start: u64, end: u64, label: &str) {
        self.pending_regions.push((start, end, label.to_string()));
    }

    /// Take and clear regions registered since last call (called by VM after each syscall).
    pub fn take_pending_regions(&mut self) -> Vec<(u64, u64, String)> {
        std::mem::take(&mut self.pending_regions)
    }

    /// Drain pending stdout/stderr into sinks. Called at start of handle() so the previous syscall's
    /// trace line is already printed before we emit guest output.
    fn drain_pending_sinks(&mut self) {
        for data in self.pending_stdout.drain(..) {
            if let Some(ref mut sink) = self.stdout_sink {
                sink(&data);
            }
        }
        for data in self.pending_stderr.drain(..) {
            if let Some(ref mut sink) = self.stderr_sink {
                sink(&data);
            }
        }
    }

    /// Dispatch a Linux syscall for the current x86 CPU mode (64 or 32).
    pub fn handle(
        &mut self,
        cpu: &mut Cpu,
        memory: &mut Memory,
    ) -> Result<SyscallAction, MemoryError> {
        self.drain_pending_sinks();
        match cpu.mode {
            Mode::Bits64 => self.handle_64(cpu, memory),
            Mode::Bits32 => self.handle_32(cpu, memory),
        }
    }

    /// Dispatch a Linux aarch64 syscall (`svc #0`). Uses [`binb_arm64::Cpu`].
    pub fn handle_arm64_cpu(
        &mut self,
        cpu: &mut binb_arm64::Cpu,
        memory: &mut Memory,
    ) -> Result<SyscallAction, MemoryError> {
        self.drain_pending_sinks();
        self.handle_arm64(cpu, memory)
    }

    /// Handle an x86 interpreter stop that is a Linux syscall entry point.
    ///
    /// Accepts `syscall`, `sysenter`, and `int 0x80`. Other events yield
    /// [`SyscallAction::Continue`] without touching registers.
    pub fn dispatch_x86(
        &mut self,
        cpu: &mut Cpu,
        memory: &mut Memory,
        event: Event,
    ) -> Result<SyscallAction, MemoryError> {
        match event {
            Event::Syscall | Event::Sysenter | Event::Interrupt(0x80) => self.handle(cpu, memory),
            _ => Ok(SyscallAction::Continue),
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  x86-64 syscall ABI — RAX=nr, args: RDI RSI RDX R10 R8 R9
    // ═══════════════════════════════════════════════════════════════════════

    fn handle_64(
        &mut self,
        cpu: &mut Cpu,
        memory: &mut Memory,
    ) -> Result<SyscallAction, MemoryError> {
        let nr = cpu.gpr[reg::RAX];
        let a0 = cpu.gpr[reg::RDI];
        let a1 = cpu.gpr[reg::RSI];
        let a2 = cpu.gpr[reg::RDX];
        let a3 = cpu.gpr[reg::R10];
        let a4 = cpu.gpr[reg::R8];
        let a5 = cpu.gpr[reg::R9];

        let entry_str = if self.trace {
            Some(format_syscall_entry_64(nr, a0, a1, a2, a3, a4, a5, memory))
        } else {
            None
        };

        match nr {
            0 => match self.sys_read(memory, a0, a1, a2)? {
                linux::read::ReadResult::Bytes(n) => cpu.gpr[reg::RAX] = n,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            },
            1 => cpu.gpr[reg::RAX] = self.sys_write(memory, a0, a1, a2)?,
            2 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_openat(&path, a1 as u32);
            }
            3 => cpu.gpr[reg::RAX] = self.sys_close(a0),
            4 => {
                // stat(path, buf)
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_stat(memory, &path, a1)?;
            }
            5 => cpu.gpr[reg::RAX] = self.sys_fstat(memory, a0, a1)?,
            6 => {
                // lstat — same as stat for us (no real symlink layer)
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_stat(memory, &path, a1)?;
            }
            7 => {
                let (n, blocked) = self.sys_poll_mvp(memory, a0, a1, a2 as i64)?;
                cpu.gpr[reg::RAX] = n;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(n, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            8 => cpu.gpr[reg::RAX] = self.sys_lseek(a0, a1 as i64, a2 as u32),
            9 => cpu.gpr[reg::RAX] = self.sys_mmap(memory, a0, a1, a2, a3, a4 as i64, a5)?,
            10 => cpu.gpr[reg::RAX] = self.sys_mprotect(memory, a0, a1, a2)?,
            11 => { self.sys_munmap(memory, a0, a1); cpu.gpr[reg::RAX] = 0; }
            12 => cpu.gpr[reg::RAX] = self.sys_brk(memory, a0)?,
            13 => cpu.gpr[reg::RAX] = self.sys_rt_sigaction(memory, a0, a1, a2, false)?,
            14 => cpu.gpr[reg::RAX] = self.sys_rt_sigprocmask(memory, a0, a1, a2, false)?,
            15 => {
                cpu.gpr[reg::RAX] = self.sys_rt_sigreturn_x86(cpu, memory, false)?;
                let stub = self.stub_warning.take();
                self.emit_trace(cpu.gpr[reg::RAX], entry_str, None, stub);
                return Ok(SyscallAction::Continue);
            }
            16 => cpu.gpr[reg::RAX] = self.sys_ioctl(memory, a0, a1, a2), // ioctl
            17 => cpu.gpr[reg::RAX] = self.sys_pread64(memory, a0, a1, a2, a3)?,
            18 => cpu.gpr[reg::RAX] = self.sys_pwrite64(memory, a0, a1, a2, a3)?,
            19 => match self.sys_readv(memory, a0, a1, a2, false)? {
                linux::read::ReadResult::Bytes(n) => cpu.gpr[reg::RAX] = n,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            }, // readv
            20 => cpu.gpr[reg::RAX] = self.sys_writev(memory, a0, a1, a2, false)?, // writev
            21 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path);
            }
            22 => {
                // pipe(pipefd)
                cpu.gpr[reg::RAX] = self.sys_pipe(memory, a0, 0)?;
            }
            23 => {
                // select(nfds, readfds, writefds, exceptfds, timeout)
                let (n, blocked) = self.sys_select_mvp(memory, a0, a1, a2, a3, a4 != 0)?;
                cpu.gpr[reg::RAX] = n;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(n, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            24 => stub64!(self, cpu, nr, 0), // sched_yield
            25 => cpu.gpr[reg::RAX] = self.sys_mremap(memory, a0, a1, a2, a3)?, // mremap
            28 => stub64!(self, cpu, nr, 0), // madvise
            32 => cpu.gpr[reg::RAX] = self.sys_dup(a0),   // dup
            33 => cpu.gpr[reg::RAX] = self.sys_dup2(a0, a1), // dup2
            35 => stub64!(self, cpu, nr, 0), // nanosleep
            37 => stub64!(self, cpu, nr, 0), // alarm
            38 => stub64!(self, cpu, nr, 0), // setitimer
            39 => cpu.gpr[reg::RAX] = self.current_pid() as u64, // getpid
            41 => cpu.gpr[reg::RAX] = self.sys_socket(a0, a1, a2),
            42 => cpu.gpr[reg::RAX] = self.sys_connect(memory, a0, a1, a2),
            43 => cpu.gpr[reg::RAX] = self.sys_accept(memory, a0, a1, a2),
            44 => cpu.gpr[reg::RAX] = self.sys_sendto(memory, a0, a1, a2, a3, a4, a5),
            45 => cpu.gpr[reg::RAX] = self.sys_recvfrom(memory, a0, a1, a2, a3, a4, a5),
            46 => cpu.gpr[reg::RAX] = self.sys_sendmsg(memory, a0, a1, a2),
            47 => cpu.gpr[reg::RAX] = self.sys_recvmsg(memory, a0, a1, a2),
            48 => cpu.gpr[reg::RAX] = self.sys_shutdown(a0, a1),
            49 => cpu.gpr[reg::RAX] = self.sys_bind(memory, a0, a1, a2),
            50 => cpu.gpr[reg::RAX] = self.sys_listen(a0, a1),
            51 => cpu.gpr[reg::RAX] = self.sys_getsockname(memory, a0, a1, a2),
            52 => cpu.gpr[reg::RAX] = self.sys_getpeername(memory, a0, a1, a2),
            53 => stub64!(self, cpu, nr, -93i64), // socketpair (not implemented)
            54 => cpu.gpr[reg::RAX] = self.sys_setsockopt(a0),
            55 => cpu.gpr[reg::RAX] = self.sys_getsockopt(memory, a0, a1, a2, a3, a4),
            56 => {
                // clone(flags, stack, parent_tid, child_tid, tls) — x86-64 arg order
                let action = self.sys_clone_mvp(memory, a0, a1, a2, a4, a3)?;
                match action {
                    SyscallAction::SpawnThread { child_tid, .. } => {
                        cpu.gpr[reg::RAX] = child_tid as u64;
                        let stub = self.stub_warning.take();
                        self.emit_trace(child_tid as u64, entry_str, None, stub);
                        return Ok(action);
                    }
                    SyscallAction::Fork { child_pid } => {
                        cpu.gpr[reg::RAX] = child_pid as u64;
                        let stub = self.stub_warning.take();
                        self.emit_trace(child_pid as u64, entry_str, None, stub);
                        return Ok(action);
                    }
                    other => return Ok(other),
                }
            }
            57 | 58 => {
                let action = self.sys_fork_mvp();
                if let SyscallAction::Fork { child_pid } = &action {
                    cpu.gpr[reg::RAX] = *child_pid as u64;
                    let stub = self.stub_warning.take();
                    self.emit_trace(*child_pid as u64, entry_str, None, stub);
                }
                return Ok(action);
            }
            59 => {
                let action = self.sys_execve_mvp(memory, a0, a1, a2)?;
                match action {
                    SyscallAction::Continue => {
                        cpu.gpr[reg::RAX] = (-14i64) as u64; // EFAULT
                    }
                    other => {
                        cpu.gpr[reg::RAX] = 0;
                        let stub = self.stub_warning.take();
                        self.emit_trace(0, entry_str, None, stub);
                        return Ok(other);
                    }
                }
            }
            60 => {
                let code = a0 as i32;
                self.finish_thread_exit(memory);
                self.emit_trace_exit(entry_str, nr, code);
                self.exit_code = Some(code);
                return Ok(SyscallAction::Exit(code));
            }
            61 => {
                // wait4(pid, status, options, rusage) — Machine reaps sibling processes.
                let action = SyscallAction::Wait {
                    pid: a0 as i64,
                    options: a2 as u32,
                    status_ptr: a1,
                };
                let stub = self.stub_warning.take();
                self.emit_trace(0, entry_str, None, stub);
                return Ok(action);
            }
            62 => stub64!(self, cpu, nr, 0), // kill
            63 => cpu.gpr[reg::RAX] = self.sys_uname(memory, a0)?,
            72 => cpu.gpr[reg::RAX] = self.sys_fcntl(a0, a1, a2),
            73 => stub64!(self, cpu, nr, 0), // flock
            74 => stub64!(self, cpu, nr, 0), // fsync
            75 => stub64!(self, cpu, nr, 0), // fdatasync
            76 => stub64!(self, cpu, nr, 0), // truncate
            77 => stub64!(self, cpu, nr, 0), // ftruncate
            78 => cpu.gpr[reg::RAX] = self.sys_getdents64(memory, a0, a1, a2)?, // getdents
            79 => cpu.gpr[reg::RAX] = self.sys_getcwd(memory, a0, a1)?,
            80 => {
                // chdir
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_chdir(&path);
            }
            81 => stub64!(self, cpu, nr, 0), // fchdir
            82 => stub64!(self, cpu, nr, 0), // rename
            83 => stub64!(self, cpu, nr, 0), // mkdir
            84 => stub64!(self, cpu, nr, 0), // rmdir
            85 => {
                // creat — equivalent to open(path, O_CREAT|O_WRONLY|O_TRUNC)
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_openat(&path, 0o101);
            }
            86 => stub64!(self, cpu, nr, 0), // link
            87 => stub64!(self, cpu, nr, 0), // unlink
            88 => stub64!(self, cpu, nr, 0), // symlink
            89 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_readlink(memory, &path, a1, a2)?;
            }
            90 => stub64!(self, cpu, nr, 0), // chmod
            91 => stub64!(self, cpu, nr, 0), // fchmod
            92 => stub64!(self, cpu, nr, 0), // chown
            93 => stub64!(self, cpu, nr, 0), // fchown
            94 => stub64!(self, cpu, nr, 0), // lchown
            95 => cpu.gpr[reg::RAX] = self.sys_umask(a0 as u32) as u64,
            96 => cpu.gpr[reg::RAX] = self.sys_gettimeofday(memory, a0)?, // gettimeofday
            97 => cpu.gpr[reg::RAX] = self.sys_getrlimit(memory, a0, a1)?, // getrlimit
            98 => cpu.gpr[reg::RAX] = self.sys_getrusage(memory, a0 as i32, a1)?, // getrusage
            99 => cpu.gpr[reg::RAX] = self.sys_sysinfo(memory, a0)?, // sysinfo
            100 => stub64!(self, cpu, nr, 0), // times
            101 => stub64!(self, cpu, nr, -1i64), // ptrace
            102 => cpu.gpr[reg::RAX] = 1000, // getuid
            103 => stub64!(self, cpu, nr, 0), // syslog
            104 => cpu.gpr[reg::RAX] = 1000, // getgid
            105 => stub64!(self, cpu, nr, 0), // setuid
            106 => stub64!(self, cpu, nr, 0), // setgid
            107 => cpu.gpr[reg::RAX] = 1000, // geteuid
            108 => cpu.gpr[reg::RAX] = 1000, // getegid
            109 => stub64!(self, cpu, nr, 0), // setpgid
            110 => cpu.gpr[reg::RAX] = 1,    // getppid
            111 => cpu.gpr[reg::RAX] = 1000, // getpgrp
            112 => stub64!(self, cpu, nr, 1000), // setsid
            113 => stub64!(self, cpu, nr, 0), // setreuid
            114 => stub64!(self, cpu, nr, 0), // setregid
            115 => stub64!(self, cpu, nr, 0), // getgroups
            116 => stub64!(self, cpu, nr, 0), // setgroups
            117 => {
                // getresuid(ruid*, euid*, suid*)
                cpu.gpr[reg::RAX] = self.sys_getresuid(memory, a0, a1, a2)?;
            }
            118 => stub64!(self, cpu, nr, 0), // setresuid
            119 => {
                // getresgid(rgid*, egid*, sgid*)
                cpu.gpr[reg::RAX] = self.sys_getresgid(memory, a0, a1, a2)?;
            }
            120 => stub64!(self, cpu, nr, 0), // setresgid
            121 => cpu.gpr[reg::RAX] = 1000, // getpgid
            122 => stub64!(self, cpu, nr, 0), // setfsuid
            123 => stub64!(self, cpu, nr, 0), // setfsgid
            124 => cpu.gpr[reg::RAX] = 1000, // getsid
            125 => stub64!(self, cpu, nr, 0), // capget
            126 => stub64!(self, cpu, nr, 0), // capset
            131 => cpu.gpr[reg::RAX] = self.sys_sigaltstack(memory, a0, a1, false)?,
            135 => stub64!(self, cpu, nr, 0), // personality
            137 => cpu.gpr[reg::RAX] = self.sys_statfs(memory, a1)?, // statfs
            138 => cpu.gpr[reg::RAX] = self.sys_statfs(memory, a1)?, // fstatfs
            155 => stub64!(self, cpu, nr, 0), // pivot_root
            157 => cpu.gpr[reg::RAX] = self.sys_prctl(a0, a1), // prctl
            158 => cpu.gpr[reg::RAX] = self.sys_arch_prctl(cpu, memory, a0, a1)?,
            160 => stub64!(self, cpu, nr, 0), // setrlimit
            161 => stub64!(self, cpu, nr, 0), // chroot
            162 => stub64!(self, cpu, nr, 0), // sync
            186 => cpu.gpr[reg::RAX] = self.current_tid() as u64, // gettid
            200 => stub64!(self, cpu, nr, 0), // tkill
            201 => cpu.gpr[reg::RAX] = self.sys_time(memory, a0)?, // time
            202 => {
                let (ret, blocked) = self.sys_futex_mvp(memory, a0, a1, a2)?;
                cpu.gpr[reg::RAX] = ret;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(ret, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            203 => stub64!(self, cpu, nr, 0), // sched_setaffinity
            204 => cpu.gpr[reg::RAX] = self.sys_sched_getaffinity(memory, a1, a2)?, // sched_getaffinity
            213 => cpu.gpr[reg::RAX] = poll::sys_epoll_create1(self, 0), // epoll_create
            217 => cpu.gpr[reg::RAX] = self.sys_getdents64(memory, a0, a1, a2)?, // getdents64
            218 => cpu.gpr[reg::RAX] = self.sys_set_tid_address(memory, a0),
            228 => cpu.gpr[reg::RAX] = self.sys_clock_gettime(memory, a0, a1)?,
            229 => cpu.gpr[reg::RAX] = self.sys_clock_getres(memory, a0, a1)?,
            230 => stub64!(self, cpu, nr, 0), // clock_nanosleep
            231 => {
                let code = a0 as i32;
                self.finish_thread_exit(memory);
                self.emit_trace_exit(entry_str, nr, code);
                self.exit_code = Some(code);
                return Ok(SyscallAction::Exit(code));
            }
            232 => {
                let (n, blocked) = {
                    let n = poll::sys_epoll_wait(self, memory, a0 as u32, a1, a2, a3 as i64)?;
                    let blocked = n == 0 && a3 as i64 != 0 && self.threads.threads.len() > 1;
                    if blocked {
                        self.threads.current_mut().state = ThreadState::BlockedPoll;
                    }
                    (n, blocked)
                };
                cpu.gpr[reg::RAX] = n;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(n, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            233 => {
                cpu.gpr[reg::RAX] =
                    poll::sys_epoll_ctl(self, memory, a0 as u32, a1 as u32, a2 as u32, a3)?;
            }
            234 => stub64!(self, cpu, nr, 0), // tgkill
            257 => {
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_openat(&path, a2 as u32);
            }
            258 => stub64!(self, cpu, nr, 0), // mkdirat
            260 => stub64!(self, cpu, nr, 0), // fchownat
            261 => stub64!(self, cpu, nr, 0), // futimesat
            262 => {
                // newfstatat(dirfd, path, statbuf, flag)
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = if path.is_empty() {
                    // Empty path with AT_EMPTY_PATH: do fstat on dirfd
                    self.sys_fstat(memory, a0, a2)?
                } else {
                    self.sys_stat(memory, &path, a2)?
                };
            }
            263 => stub64!(self, cpu, nr, 0), // unlinkat
            264 => stub64!(self, cpu, nr, 0), // renameat
            265 => stub64!(self, cpu, nr, 0), // linkat
            266 => stub64!(self, cpu, nr, 0), // symlinkat
            267 => {
                // readlinkat(dirfd, path, buf, bufsiz)
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_readlink(memory, &path, a2, a3)?;
            }
            268 => stub64!(self, cpu, nr, 0), // fchmodat
            269 => {
                // faccessat(dirfd, path, mode, flags)
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path);
            }
            270 => {
                // pselect6(nfds, read, write, except, timeout, sigmask)
                let timeout_nonzero = a4 != 0;
                let (n, blocked) =
                    self.sys_select_mvp(memory, a0, a1, a2, a3, timeout_nonzero)?;
                cpu.gpr[reg::RAX] = n;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(n, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            271 => {
                // ppoll(fds, nfds, timeout, sigmask)
                let timeout_ms = if a2 == 0 {
                    -1i64
                } else {
                    // struct timespec
                    let sec = memory.read_u64(a2).unwrap_or(0) as i64;
                    let nsec = memory.read_u64(a2 + 8).unwrap_or(0) as i64;
                    sec * 1000 + nsec / 1_000_000
                };
                let (n, blocked) = self.sys_poll_mvp(memory, a0, a1, timeout_ms)?;
                cpu.gpr[reg::RAX] = n;
                if blocked {
                    let stub = self.stub_warning.take();
                    self.emit_trace(n, entry_str, None, stub);
                    return Ok(SyscallAction::Blocked);
                }
            }
            272 => stub64!(self, cpu, nr, -38i64), // unshare
            273 => cpu.gpr[reg::RAX] = self.sys_set_robust_list(a0, a1),
            274 => cpu.gpr[reg::RAX] = self.sys_get_robust_list(memory, a0, a1, a2)?,
            275 => stub64!(self, cpu, nr, 0), // splice
            276 => stub64!(self, cpu, nr, 0), // tee
            278 => stub64!(self, cpu, nr, 0), // vmsplice
            281 => {
                let n = poll::sys_epoll_wait(self, memory, a0 as u32, a1, a2, a3 as i64)?;
                cpu.gpr[reg::RAX] = n;
            }
            284 => cpu.gpr[reg::RAX] = self.sys_eventfd(), // eventfd
            288 => cpu.gpr[reg::RAX] = self.sys_accept(memory, a0, a1, a2), // accept4
            289 => stub64!(self, cpu, nr, 0), // signalfd4
            290 => cpu.gpr[reg::RAX] = self.sys_eventfd(), // eventfd2
            291 => cpu.gpr[reg::RAX] = poll::sys_epoll_create1(self, a0 as u32), // epoll_create1
            292 => cpu.gpr[reg::RAX] = self.sys_dup3(a0, a1, a2 as u32), // dup3
            293 => cpu.gpr[reg::RAX] = self.sys_pipe(memory, a0, a1 as u32)?, // pipe2
            296 => stub64!(self, cpu, nr, 0), // timerfd_settime
            302 => cpu.gpr[reg::RAX] = self.sys_prlimit64(memory, a0, a1, a2, a3)?,
            318 => cpu.gpr[reg::RAX] = self.sys_getrandom(memory, a0, a1)?,
            319 => cpu.gpr[reg::RAX] = self.sys_memfd_create(a1 as u32), // memfd_create
            322 => {
                // execveat(dirfd, path, argv, envp, flags)
                let action = self.sys_execve_mvp(memory, a1, a2, a3)?;
                match action {
                    SyscallAction::Continue => {
                        cpu.gpr[reg::RAX] = (-14i64) as u64;
                    }
                    other => {
                        cpu.gpr[reg::RAX] = 0;
                        let stub = self.stub_warning.take();
                        self.emit_trace(0, entry_str, None, stub);
                        return Ok(other);
                    }
                }
            }
            332 => {
                // statx(dirfd, path, flags, mask, statxbuf)
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_statx(memory, &path, a4)?;
            }
            334 => cpu.gpr[reg::RAX] = 0, // rseq — success so glibc uses rseq path (no stub warning)
            435 => {
                // clone3(struct clone_args *uargs, size)
                // Minimal: read flags, stack, tls from clone_args
                let flags = memory.read_u64(a0).unwrap_or(0);
                let pidfd = memory.read_u64(a0 + 8).unwrap_or(0);
                let child_tid = memory.read_u64(a0 + 16).unwrap_or(0);
                let parent_tid = memory.read_u64(a0 + 24).unwrap_or(0);
                let _exit_signal = memory.read_u64(a0 + 32).unwrap_or(0);
                let stack = memory.read_u64(a0 + 40).unwrap_or(0);
                let stack_size = memory.read_u64(a0 + 48).unwrap_or(0);
                let tls = memory.read_u64(a0 + 56).unwrap_or(0);
                let child_stack = if stack_size != 0 {
                    stack.wrapping_add(stack_size)
                } else {
                    stack
                };
                let _ = pidfd;
                let action =
                    self.sys_clone_mvp(memory, flags, child_stack, parent_tid, tls, child_tid)?;
                match action {
                    SyscallAction::SpawnThread { child_tid, .. } => {
                        cpu.gpr[reg::RAX] = child_tid as u64;
                        let stub = self.stub_warning.take();
                        self.emit_trace(child_tid as u64, entry_str, None, stub);
                        return Ok(action);
                    }
                    SyscallAction::Fork { child_pid } => {
                        cpu.gpr[reg::RAX] = child_pid as u64;
                        let stub = self.stub_warning.take();
                        self.emit_trace(child_pid as u64, entry_str, None, stub);
                        return Ok(action);
                    }
                    other => return Ok(other),
                }
            }
            439 => {
                // faccessat2
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path);
            }
            _ => {
                cpu.gpr[reg::RAX] = (-38i64) as u64; // ENOSYS
                self.stub_warning = Some(format!("{} (unimplemented)", syscall_name_64(nr)));
            }
        }

        let detail = if self.trace {
            Self::trace_detail_64(memory, nr, a0, a1, a2, a3, a4, a5, cpu.gpr[reg::RAX])
        } else {
            None
        };
        let stub = self.stub_warning.take();
        self.emit_trace(cpu.gpr[reg::RAX], entry_str, detail, stub);
        Ok(SyscallAction::Continue)
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  AArch64 syscall ABI — X8=nr, args: X0 X1 X2 X3 X4 X5, return: X0
    // ═══════════════════════════════════════════════════════════════════════

    fn handle_arm64(
        &mut self,
        cpu: &mut binb_arm64::Cpu,
        memory: &mut Memory,
    ) -> Result<SyscallAction, MemoryError> {
        let nr = cpu.x[8];   // X8 = syscall number
        let a0 = cpu.x[0];   // X0
        let a1 = cpu.x[1];   // X1
        let a2 = cpu.x[2];   // X2
        let a3 = cpu.x[3];   // X3
        let a4 = cpu.x[4];   // X4
        let a5 = cpu.x[5];   // X5

        let name = syscall_name_arm64(nr);
        log::info!(
            "arm64 syscall {} ({}) X0={:#x} X1={:#x} X2={:#x} X3={:#x} X4={:#x} X5={:#x}",
            name, nr, a0, a1, a2, a3, a4, a5
        );
        if self.trace {
            self.trace_log.push(format!(
                "@{} arm64 syscall {} ({}) X0={:#x} X1={:#x} X2={:#x} X3={:#x} X4={:#x} X5={:#x}",
                self.current_ic, name, nr, a0, a1, a2, a3, a4, a5
            ));
        }

        match nr {
            // ── File I/O ────────────────────────────────────────────────
            56 => {
                // openat(dirfd, path, flags, mode)
                let path = self.read_string(memory, a1)?;
                cpu.x[0] = self.sys_openat(&path, a2 as u32);
            }
            57 => cpu.x[0] = self.sys_close(a0),
            62 => cpu.x[0] = self.sys_lseek(a0, a1 as i64, a2 as u32),
            63 => match self.sys_read(memory, a0, a1, a2)? {
                linux::read::ReadResult::Bytes(n) => cpu.x[0] = n,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            },
            64 => cpu.x[0] = self.sys_write(memory, a0, a1, a2)?,
            65 => match self.sys_readv(memory, a0, a1, a2, false)? {
                linux::read::ReadResult::Bytes(n) => cpu.x[0] = n,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            },
            66 => cpu.x[0] = self.sys_writev(memory, a0, a1, a2, false)?,
            20 => cpu.x[0] = poll::sys_epoll_create1(self, a0 as u32), // epoll_create1
            21 => {
                cpu.x[0] =
                    poll::sys_epoll_ctl(self, memory, a0 as u32, a1 as u32, a2 as u32, a3)?;
            }
            22 => {
                cpu.x[0] = poll::sys_epoll_wait(self, memory, a0 as u32, a1, a2, a3 as i64)?;
            }
            23 => cpu.x[0] = self.sys_dup(a0),
            24 => cpu.x[0] = self.sys_dup3(a0, a1, a2 as u32),
            25 => cpu.x[0] = self.sys_fcntl(a0, a1, a2),
            29 => cpu.x[0] = self.sys_ioctl(memory, a0, a1, a2),
            46 => {
                // ftruncate — stub, return success
                cpu.x[0] = 0;
            }
            48 => {
                // faccessat(dirfd, path, mode, flags)
                let path = self.read_string(memory, a1)?;
                cpu.x[0] = self.sys_access(&path);
            }
            78 => {
                // readlinkat(dirfd, path, buf, bufsiz)
                let path = self.read_string(memory, a1)?;
                cpu.x[0] = self.sys_readlink(memory, &path, a2, a3)?;
            }
            79 => {
                // fstatat / newfstatat(dirfd, path, statbuf, flags)
                let path = self.read_string(memory, a1)?;
                cpu.x[0] = self.sys_stat(memory, &path, a2)?;
            }
            80 => {
                // fstat(fd, statbuf)
                cpu.x[0] = self.sys_fstat(memory, a0, a1)?;
            }

            // ── Memory management ───────────────────────────────────────
            214 => cpu.x[0] = self.sys_brk(memory, a0)?,
            222 => cpu.x[0] = self.sys_mmap(memory, a0, a1, a2, a3, a4 as i64, a5)?,
            226 => cpu.x[0] = self.sys_mprotect(memory, a0, a1, a2)?,
            215 => { self.sys_munmap(memory, a0, a1); cpu.x[0] = 0; }

            // ── Process / identity ──────────────────────────────────────
            93  => {
                self.finish_thread_exit(memory);
                return Ok(SyscallAction::Exit(a0 as i32));
            }
            94  => {
                self.finish_thread_exit(memory);
                return Ok(SyscallAction::Exit(a0 as i32));
            } // exit_group
            172 => cpu.x[0] = self.current_pid() as u64, // getpid
            174 => cpu.x[0] = 1000, // getuid
            175 => cpu.x[0] = 1000, // geteuid
            176 => cpu.x[0] = 1000, // getgid
            177 => cpu.x[0] = 1000, // getegid
            178 => cpu.x[0] = self.current_tid() as u64, // gettid

            // ── Info ────────────────────────────────────────────────────
            160 => cpu.x[0] = self.sys_uname(memory, a0)?,
            17 => cpu.x[0] = self.sys_getcwd(memory, a0, a1)?,

            // ── Threading / TLS ─────────────────────────────────────────
            96  => {
                cpu.x[0] = self.sys_set_tid_address(memory, a0);
            }
            98  => {
                let (ret, blocked) = self.sys_futex_mvp(memory, a0, a1, a2)?;
                cpu.x[0] = ret;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }
            99  => cpu.x[0] = self.sys_set_robust_list(a0, a1),
            220 => {
                // aarch64 clone(flags, stack, parent_tid, tls, child_tid)
                let action = self.sys_clone_mvp(memory, a0, a1, a2, a3, a4)?;
                match action {
                    SyscallAction::SpawnThread { child_tid, .. } => {
                        cpu.x[0] = child_tid as u64;
                        return Ok(action);
                    }
                    SyscallAction::Fork { child_pid } => {
                        cpu.x[0] = child_pid as u64;
                        return Ok(action);
                    }
                    other => return Ok(other),
                }
            }
            221 => {
                let action = self.sys_execve_mvp(memory, a0, a1, a2)?;
                cpu.x[0] = 0;
                return Ok(action);
            }
            261 => {
                // prlimit64(pid, resource, new_limit, old_limit)
                cpu.x[0] = self.sys_prlimit64(memory, a0, a1, a2, a3)?;
            }

            // ── Signals ─────────────────────────────────────────────────
            134 => cpu.x[0] = self.sys_rt_sigaction(memory, a0, a1, a2, false)?,
            135 => cpu.x[0] = self.sys_rt_sigprocmask(memory, a0, a1, a2, false)?,
            139 => {
                self.sys_rt_sigreturn_arm64(cpu, memory)?;
                return Ok(SyscallAction::Continue);
            }
            132 => cpu.x[0] = self.sys_sigaltstack(memory, a0, a1, false)?,
            72 => {
                let (n, blocked) = self.sys_select_mvp(memory, a0, a1, a2, a3, a4 != 0)?;
                cpu.x[0] = n;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }
            73 => {
                let timeout_ms = if a2 == 0 {
                    -1i64
                } else {
                    let sec = memory.read_u64(a2).unwrap_or(0) as i64;
                    let nsec = memory.read_u64(a2 + 8).unwrap_or(0) as i64;
                    sec * 1000 + nsec / 1_000_000
                };
                let (n, blocked) = self.sys_poll_mvp(memory, a0, a1, timeout_ms)?;
                cpu.x[0] = n;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }

            // ── Time ────────────────────────────────────────────────────
            113 => cpu.x[0] = self.sys_clock_gettime(memory, a0, a1)?,
            169 => {
                // gettimeofday(tv, tz)
                if a0 != 0 {
                    memory.write_u64(a0, 1_700_000_000)?;
                    memory.write_u64(a0 + 8, 0)?;
                }
                cpu.x[0] = 0;
            }
            278 => {
                // getrandom(buf, buflen, flags)
                cpu.x[0] = self.sys_getrandom(memory, a0, a1)?;
            }

            // ── Network (ARM64 uses syscall numbers 198-210) ─────────
            198 => cpu.x[0] = self.sys_socket(a0, a1, a2),
            199 => cpu.x[0] = self.sys_bind(memory, a0, a1, a2),
            200 => cpu.x[0] = self.sys_listen(a0, a1),
            201 => cpu.x[0] = self.sys_accept(memory, a0, a1, a2),
            202 => cpu.x[0] = self.sys_connect(memory, a0, a1, a2),
            203 => cpu.x[0] = self.sys_getsockname(memory, a0, a1, a2),
            204 => cpu.x[0] = self.sys_getpeername(memory, a0, a1, a2),
            205 => cpu.x[0] = self.sys_sendto(memory, a0, a1, a2, a3, a4, a5),
            206 => cpu.x[0] = self.sys_recvfrom(memory, a0, a1, a2, a3, a4, a5),
            207 => cpu.x[0] = self.sys_setsockopt(a0),
            208 => cpu.x[0] = self.sys_getsockopt(memory, a0, a1, a2, a3, a4),
            209 => cpu.x[0] = self.sys_shutdown(a0, a1),
            210 => cpu.x[0] = self.sys_sendmsg(memory, a0, a1, a2),
            211 => cpu.x[0] = self.sys_recvmsg(memory, a0, a1, a2),
            242 => cpu.x[0] = self.sys_accept(memory, a0, a1, a2), // accept4

            // ── wait / yield ─────────────────────────────────────────────
            260 => {
                // wait4(pid, status, options, rusage)
                return Ok(SyscallAction::Wait {
                    pid: a0 as i64,
                    options: a2 as u32,
                    status_ptr: a1,
                });
            }
            233 => cpu.x[0] = 0, // madvise → ok
            131 => cpu.x[0] = 0, // tgkill → stub
            124 => cpu.x[0] = 0, // sched_yield → ok

            other => {
                log::warn!("arm64: unhandled syscall {} ({}) X0={:#x}", syscall_name_arm64(other), other, a0);
                cpu.x[0] = (-38_i64) as u64; // -ENOSYS
            }
        }

        if self.trace {
            self.trace_log.push(format!("  → X0={:#x}", cpu.x[0]));
        }

        Ok(SyscallAction::Continue)
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  i386 syscall ABI — EAX=nr, args: EBX ECX EDX ESI EDI EBP
    // ═══════════════════════════════════════════════════════════════════════

    fn handle_32(
        &mut self,
        cpu: &mut Cpu,
        memory: &mut Memory,
    ) -> Result<SyscallAction, MemoryError> {
        let nr = cpu.gpr[reg::RAX] & 0xFFFFFFFF;
        let a0 = cpu.gpr[reg::RBX] & 0xFFFFFFFF;
        let a1 = cpu.gpr[reg::RCX] & 0xFFFFFFFF;
        let a2 = cpu.gpr[reg::RDX] & 0xFFFFFFFF;
        let a3 = cpu.gpr[reg::RSI] & 0xFFFFFFFF;
        let a4 = cpu.gpr[reg::RDI] & 0xFFFFFFFF;
        let a5 = cpu.gpr[reg::RBP] & 0xFFFFFFFF;

        let m = 0xFFFFFFFFu64; // 32-bit mask

        let entry_str = if self.trace {
            Some(format_syscall_entry_32(nr, a0, a1, a2, a3, a4, a5, memory))
        } else {
            None
        };

        match nr {
            1 => {
                let code = a0 as i32;
                self.emit_trace_exit(entry_str, nr, code);
                self.exit_code = Some(code);
                return Ok(SyscallAction::Exit(code));
            }
            3 => match self.sys_read(memory, a0, a1, a2)? {
                linux::read::ReadResult::Bytes(n) => cpu.gpr[reg::RAX] = n & m,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            },
            4 => cpu.gpr[reg::RAX] = self.sys_write(memory, a0, a1, a2)? & m,
            5 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_openat(&path, a1 as u32) & m;
            }
            6 => cpu.gpr[reg::RAX] = self.sys_close(a0) & m,
            10 => stub32!(self, cpu, nr, 0, m), // unlink
            11 => {
                let action = self.sys_execve_mvp(memory, a0, a1, a2)?;
                cpu.gpr[reg::RAX] = 0;
                return Ok(action);
            }
            12 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_chdir(&path) & m;
            }
            13 => cpu.gpr[reg::RAX] = self.sys_time(memory, a0)? & m, // time
            15 => stub32!(self, cpu, nr, 0, m), // chmod
            19 => cpu.gpr[reg::RAX] = self.sys_lseek(a0, a1 as i32 as i64, a2 as u32) & m, // lseek
            20 => cpu.gpr[reg::RAX] = 1000, // getpid
            33 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path) & m;
            }
            36 => stub32!(self, cpu, nr, 0, m), // sync
            37 => stub32!(self, cpu, nr, 0, m), // kill
            39 => stub32!(self, cpu, nr, 0, m), // mkdir
            40 => stub32!(self, cpu, nr, 0, m), // rmdir
            41 => cpu.gpr[reg::RAX] = self.sys_dup(a0) & m,
            42 => cpu.gpr[reg::RAX] = self.sys_pipe(memory, a0, 0)? & m,
            45 => cpu.gpr[reg::RAX] = self.sys_brk(memory, a0)? & m,
            47 => cpu.gpr[reg::RAX] = 1000, // getgid
            49 => cpu.gpr[reg::RAX] = 1000, // geteuid
            50 => cpu.gpr[reg::RAX] = 1000, // getegid
            54 => cpu.gpr[reg::RAX] = self.sys_ioctl(memory, a0, a1, a2) & m, // ioctl
            55 => cpu.gpr[reg::RAX] = self.sys_fcntl(a0, a1, a2) & m, // fcntl
            60 => cpu.gpr[reg::RAX] = self.sys_umask(a0 as u32) as u64 & m,
            63 => cpu.gpr[reg::RAX] = self.sys_dup2(a0, a1) & m,
            64 => cpu.gpr[reg::RAX] = 1, // getppid
            65 => cpu.gpr[reg::RAX] = 1000, // getpgrp
            66 => stub32!(self, cpu, nr, 1000, m), // setsid
            78 => cpu.gpr[reg::RAX] = self.sys_gettimeofday(memory, a0)? & m,
            85 => {
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_readlink(memory, &path, a1, a2)? & m;
            }
            90 => stub32!(self, cpu, nr, -38i64, m), // old mmap
            91 => { self.sys_munmap(memory, a0, a1); cpu.gpr[reg::RAX] = 0; }
            96 => cpu.gpr[reg::RAX] = self.sys_getrlimit(memory, a0, a1)? & m, // getpriority — or getrlimit
            102 => {
                // socketcall(call, args*) — i386 multiplexed socket syscall
                let call = a0;
                let args_ptr = a1;
                let sa = |idx: usize| -> u64 {
                    memory.read_val(args_ptr + (idx * 4) as u64, 4).unwrap_or(0)
                };
                cpu.gpr[reg::RAX] = match call {
                    1 => self.sys_socket(sa(0), sa(1), sa(2)),         // socket
                    2 => self.sys_bind(memory, sa(0), sa(1), sa(2)),   // bind
                    3 => self.sys_connect(memory, sa(0), sa(1), sa(2)),// connect
                    4 => self.sys_listen(sa(0), sa(1)),                // listen
                    5 => self.sys_accept(memory, sa(0), sa(1), sa(2)), // accept
                    6 => self.sys_getsockname(memory, sa(0), sa(1), sa(2)), // getsockname
                    7 => self.sys_getpeername(memory, sa(0), sa(1), sa(2)), // getpeername
                    9 => self.sys_sendto(memory, sa(0), sa(1), sa(2), sa(3), 0, 0), // send
                    10 => self.sys_recvfrom(memory, sa(0), sa(1), sa(2), sa(3), 0, 0), // recv
                    11 => self.sys_sendto(memory, sa(0), sa(1), sa(2), sa(3), sa(4), sa(5)), // sendto
                    12 => self.sys_recvfrom(memory, sa(0), sa(1), sa(2), sa(3), sa(4), sa(5)), // recvfrom
                    13 => self.sys_shutdown(sa(0), sa(1)),             // shutdown
                    14 => self.sys_setsockopt(sa(0)),                  // setsockopt
                    15 => self.sys_getsockopt(memory, sa(0), sa(1), sa(2), sa(3), sa(4)), // getsockopt
                    _ => (-93i64) as u64, // ENOTSUP
                } & m;
            }
            108 => cpu.gpr[reg::RAX] = self.sys_fstat(memory, a0, a1)? & m, // fstat (old)
            114 => {
                // wait4(pid, status, options, rusage)
                return Ok(SyscallAction::Wait {
                    pid: a0 as i64,
                    options: a2 as u32,
                    status_ptr: a1,
                });
            }
            116 => cpu.gpr[reg::RAX] = self.sys_sysinfo(memory, a0)? & m,
            120 => {
                // i386 clone(flags, stack, ...)
                let action = self.sys_clone_mvp(memory, a0, a1, a2, a3, a4)?;
                match action {
                    SyscallAction::SpawnThread { child_tid, .. } => {
                        cpu.gpr[reg::RAX] = child_tid as u64 & m;
                        return Ok(action);
                    }
                    SyscallAction::Fork { child_pid } => {
                        cpu.gpr[reg::RAX] = child_pid as u64 & m;
                        return Ok(action);
                    }
                    other => return Ok(other),
                }
            }
            122 => cpu.gpr[reg::RAX] = self.sys_uname(memory, a0)? & m,
            125 => cpu.gpr[reg::RAX] = self.sys_mprotect(memory, a0, a1, a2)? & m,
            140 => {
                // _llseek(fd, offset_high, offset_low, result_ptr, whence)
                let offset = ((a1 as i64) << 32) | (a2 as i64);
                let result = self.sys_lseek(a0, offset, a4 as u32);
                if (result as i64) >= 0 {
                    memory.write_u64(a3, result)?;
                    cpu.gpr[reg::RAX] = 0;
                } else {
                    cpu.gpr[reg::RAX] = result & m;
                }
            }
            142 => {
                let (n, blocked) = self.sys_select_mvp(memory, a0, a1, a2, a3, a4 != 0)?;
                cpu.gpr[reg::RAX] = n & m;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }
            145 => match self.sys_readv(memory, a0, a1, a2, true)? {
                linux::read::ReadResult::Bytes(n) => cpu.gpr[reg::RAX] = n & m,
                linux::read::ReadResult::NeedStdin(n) => return Ok(SyscallAction::NeedsStdin(n)),
            },
            146 => cpu.gpr[reg::RAX] = self.sys_writev(memory, a0, a1, a2, true)? & m,
            162 => stub32!(self, cpu, nr, 0, m), // nanosleep
            168 => {
                let (n, blocked) = self.sys_poll_mvp(memory, a0, a1, a2 as i64)?;
                cpu.gpr[reg::RAX] = n & m;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }
            174 => cpu.gpr[reg::RAX] = self.sys_rt_sigaction(memory, a0, a1, a2, true)? & m,
            175 => cpu.gpr[reg::RAX] = self.sys_rt_sigprocmask(memory, a0, a1, a2, true)? & m,
            173 => {
                cpu.gpr[reg::RAX] = self.sys_rt_sigreturn_x86(cpu, memory, true)? & m;
                return Ok(SyscallAction::Continue);
            }
            180 => {
                // pread64(fd, buf, count, offset_lo, offset_hi) — 64-bit offset in two args
                let offset = (a4 << 32) | a3;
                cpu.gpr[reg::RAX] = self.sys_pread64(memory, a0, a1, a2, offset)? & m;
            }
            181 => {
                // pwrite64(fd, buf, count, offset_lo, offset_hi)
                let offset = (a4 << 32) | a3;
                cpu.gpr[reg::RAX] = self.sys_pwrite64(memory, a0, a1, a2, offset)? & m;
            }
            183 => cpu.gpr[reg::RAX] = self.sys_getcwd(memory, a0, a1)? & m,
            191 => cpu.gpr[reg::RAX] = self.sys_getrlimit(memory, a0, a1)? & m, // ugetrlimit
            192 => {
                let ret = self.sys_mmap(memory, a0, a1, a2, a3, a4 as i64, a5 * 4096)?;
                cpu.gpr[reg::RAX] = ret & m;
            }
            195 => {
                // stat64
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_stat(memory, &path, a1)? & m;
            }
            196 => {
                // lstat64
                let path = self.read_string(memory, a0)?;
                cpu.gpr[reg::RAX] = self.sys_stat(memory, &path, a1)? & m;
            }
            197 => cpu.gpr[reg::RAX] = self.sys_fstat(memory, a0, a1)? & m,
            199 => cpu.gpr[reg::RAX] = 1000, // getuid32
            200 => cpu.gpr[reg::RAX] = 1000, // getgid32
            201 => cpu.gpr[reg::RAX] = 1000, // geteuid32
            202 => cpu.gpr[reg::RAX] = 1000, // getegid32
            207 => stub32!(self, cpu, nr, 0, m), // fchown32
            208 => stub32!(self, cpu, nr, 0, m), // setresuid32
            209 => cpu.gpr[reg::RAX] = self.sys_getresuid(memory, a0, a1, a2)? & m,
            210 => stub32!(self, cpu, nr, 0, m), // setresgid32
            211 => cpu.gpr[reg::RAX] = self.sys_getresgid(memory, a0, a1, a2)? & m,
            220 => cpu.gpr[reg::RAX] = self.sys_getdents64(memory, a0, a1, a2)? & m,
            221 => cpu.gpr[reg::RAX] = self.sys_fcntl(a0, a1, a2) & m, // fcntl64
            224 => cpu.gpr[reg::RAX] = 1000, // gettid
            240 => {
                let (ret, blocked) = self.sys_futex_mvp(memory, a0, a1, a2)?;
                cpu.gpr[reg::RAX] = ret & m;
                if blocked {
                    return Ok(SyscallAction::Blocked);
                }
            }
            241 => stub32!(self, cpu, nr, 0, m), // sched_setaffinity
            242 => cpu.gpr[reg::RAX] = self.sys_sched_getaffinity(memory, a1, a2)? & m,
            243 => cpu.gpr[reg::RAX] = self.sys_set_thread_area(cpu, memory, a0)?,
            252 => {
                let code = a0 as i32;
                self.emit_trace_exit(entry_str, nr, code);
                self.exit_code = Some(code);
                return Ok(SyscallAction::Exit(code));
            }
            258 => cpu.gpr[reg::RAX] = self.sys_set_tid_address(memory, a0) & m,
            265 => cpu.gpr[reg::RAX] = self.sys_clock_gettime(memory, a0, a1)? & m,
            266 => cpu.gpr[reg::RAX] = self.sys_clock_getres(memory, a0, a1)? & m,
            268 => cpu.gpr[reg::RAX] = self.sys_statfs(memory, a1)? & m, // statfs64
            270 => stub32!(self, cpu, nr, 0, m), // fadvise64_64
            295 => {
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_openat(&path, a2 as u32) & m;
            }
            296 => stub32!(self, cpu, nr, 0, m), // mkdirat
            298 => stub32!(self, cpu, nr, 0, m), // fchownat
            300 => {
                // fstatat64
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = if path.is_empty() {
                    self.sys_fstat(memory, a0, a2)?
                } else {
                    self.sys_stat(memory, &path, a2)?
                } & m;
            }
            301 => stub32!(self, cpu, nr, 0, m), // unlinkat
            305 => {
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_readlink(memory, &path, a2, a3)? & m;
            }
            307 => {
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path) & m;
            }
            308 => stub32!(self, cpu, nr, 0, m), // pselect6
            309 => stub32!(self, cpu, nr, 0, m), // ppoll
            310 => stub32!(self, cpu, nr, -38i64, m), // unshare
            311 => cpu.gpr[reg::RAX] = self.sys_set_robust_list(a0, a1) & m,
            328 => cpu.gpr[reg::RAX] = self.sys_eventfd() & m,
            340 => cpu.gpr[reg::RAX] = self.sys_prlimit64(memory, a0, a1, a2, a3)? & m,
            345 => stub32!(self, cpu, nr, -38i64, m), // sendmmsg
            354 => cpu.gpr[reg::RAX] = 0, // rseq — success (no stub warning)
            // Direct socket syscalls (Linux ≥ 4.3, i386 nr 359–373)
            359 => cpu.gpr[reg::RAX] = self.sys_socket(a0, a1, a2) & m,
            360 => stub32!(self, cpu, nr, -93i64, m), // socketpair
            361 => cpu.gpr[reg::RAX] = self.sys_bind(memory, a0, a1, a2) & m,
            362 => cpu.gpr[reg::RAX] = self.sys_connect(memory, a0, a1, a2) & m,
            363 => cpu.gpr[reg::RAX] = self.sys_listen(a0, a1) & m,
            364 => cpu.gpr[reg::RAX] = self.sys_accept(memory, a0, a1, a2) & m,
            365 => cpu.gpr[reg::RAX] = self.sys_getsockopt(memory, a0, a1, a2, a3, a4) & m,
            366 => cpu.gpr[reg::RAX] = self.sys_setsockopt(a0) & m,
            367 => cpu.gpr[reg::RAX] = self.sys_getsockname(memory, a0, a1, a2) & m,
            368 => cpu.gpr[reg::RAX] = self.sys_getpeername(memory, a0, a1, a2) & m,
            369 => cpu.gpr[reg::RAX] = self.sys_sendto(memory, a0, a1, a2, a3, a4, a5) & m,
            370 => cpu.gpr[reg::RAX] = self.sys_sendmsg(memory, a0, a1, a2) & m,
            371 => cpu.gpr[reg::RAX] = self.sys_recvfrom(memory, a0, a1, a2, a3, a4, a5) & m,
            372 => cpu.gpr[reg::RAX] = self.sys_recvmsg(memory, a0, a1, a2) & m,
            373 => cpu.gpr[reg::RAX] = self.sys_shutdown(a0, a1) & m,
            355 => cpu.gpr[reg::RAX] = self.sys_getrandom(memory, a0, a1)? & m,
            383 => {
                // statx
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_statx(memory, &path, a4)? & m;
            }
            384 => cpu.gpr[reg::RAX] = self.sys_clock_gettime(memory, a0, a1)? & m, // clock_gettime64
            439 => {
                let path = self.read_string(memory, a1)?;
                cpu.gpr[reg::RAX] = self.sys_access(&path) & m;
            }
            _ => {
                cpu.gpr[reg::RAX] = (-38i64) as u64 & m;
                self.stub_warning = Some(format!("{} (unimplemented)", syscall_name_32(nr)));
            }
        }

        let detail = if self.trace {
            Self::trace_detail_32(memory, nr, a0, a1, a2, a3, a4, a5, cpu.gpr[reg::RAX])
        } else {
            None
        };
        let stub = self.stub_warning.take();
        self.emit_trace(cpu.gpr[reg::RAX], entry_str, detail, stub);
        Ok(SyscallAction::Continue)
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Shared syscall implementations
    // ═══════════════════════════════════════════════════════════════════════

    // ── Helpers ──────────────────────────────────────────────────────────

    fn read_string(&self, memory: &Memory, addr: u64) -> Result<String, MemoryError> {
        let mut bytes = Vec::new();
        let mut a = addr;
        loop {
            let b = memory.read_u8(a)?;
            if b == 0 { break; }
            bytes.push(b);
            a += 1;
            if bytes.len() > 4096 { break; }
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    // ── File I/O ────────────────────────────────────────────────────────

    /// Resolve a fd that might be a dup of a stdio fd.
    /// Returns 0/1/2 if it maps to stdin/stdout/stderr, or the original fd.
    fn resolve_stdio_fd(&self, fd: u64) -> u64 {
        match fd {
            0 | 1 | 2 => fd,
            _ => {
                if let Some(path) = self.fd_table.get_path(fd as u32) {
                    match path.as_str() {
                        "/dev/stdin" => 0,
                        "/dev/stdout" => 1,
                        "/dev/stderr" => 2,
                        _ => fd,
                    }
                } else {
                    fd
                }
            }
        }
    }

    fn sys_read(
        &mut self,
        memory: &mut Memory,
        fd: u64,
        buf: u64,
        count: u64,
    ) -> Result<linux::read::ReadResult, MemoryError> {
        linux::read::sys_read(self, memory, fd, buf, count)
    }

    fn sys_pread64(
        &self,
        memory: &mut Memory,
        fd: u64,
        buf: u64,
        count: u64,
        offset: u64,
    ) -> Result<u64, MemoryError> {
        linux::pread64::sys_pread64(self, memory, fd, buf, count, offset)
    }

    fn sys_pwrite64(
        &mut self,
        memory: &mut Memory,
        fd: u64,
        buf: u64,
        count: u64,
        offset: u64,
    ) -> Result<u64, MemoryError> {
        linux::pwrite64::sys_pwrite64(self, memory, fd, buf, count, offset)
    }

    fn sys_write(
        &mut self,
        memory: &Memory,
        fd: u64,
        buf: u64,
        count: u64,
    ) -> Result<u64, MemoryError> {
        linux::write::sys_write(self, memory, fd, buf, count)
    }

    fn sys_readv(
        &mut self,
        memory: &mut Memory,
        fd: u64,
        iov_addr: u64,
        iovcnt: u64,
        is_32bit: bool,
    ) -> Result<linux::read::ReadResult, MemoryError> {
        linux::readv::sys_readv(self, memory, fd, iov_addr, iovcnt, is_32bit)
    }

    fn sys_writev(
        &mut self,
        memory: &mut Memory,
        fd: u64,
        iov_addr: u64,
        iovcnt: u64,
        is_32bit: bool,
    ) -> Result<u64, MemoryError> {
        linux::writev::sys_writev(self, memory, fd, iov_addr, iovcnt, is_32bit)
    }

    fn sys_openat(&mut self, path: &str, flags: u32) -> u64 {
        linux::openat::sys_openat(self, path, flags)
    }

    fn sys_close(&mut self, fd: u64) -> u64 {
        linux::close::sys_close(self, fd)
    }

    fn sys_lseek(&mut self, fd: u64, offset: i64, whence: u32) -> u64 {
        linux::lseek::sys_lseek(self, fd, offset, whence)
    }

    fn sys_dup(&mut self, fd: u64) -> u64 {
        linux::dup::sys_dup(self, fd)
    }

    fn sys_dup2(&mut self, oldfd: u64, newfd: u64) -> u64 {
        linux::dup2::sys_dup2(self, oldfd, newfd)
    }

    fn sys_dup3(&mut self, oldfd: u64, newfd: u64, flags: u32) -> u64 {
        linux::dup3::sys_dup3(self, oldfd, newfd, flags)
    }

    fn sys_pipe(
        &mut self,
        memory: &mut Memory,
        pipefd_addr: u64,
        flags: u32,
    ) -> Result<u64, MemoryError> {
        linux::pipe::sys_pipe(self, memory, pipefd_addr, flags)
    }

    fn sys_fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> u64 {
        linux::fcntl::sys_fcntl(self, fd, cmd, arg)
    }

    fn sys_ioctl(&self, memory: &mut Memory, fd: u64, request: u64, arg: u64) -> u64 {
        linux::ioctl::sys_ioctl(self, memory, fd, request, arg)
    }

    fn sys_eventfd(&mut self) -> u64 {
        linux::eventfd::sys_eventfd(self)
    }

    fn sys_memfd_create(&mut self, flags: u32) -> u64 {
        linux::memfd_create::sys_memfd_create(self, flags)
    }

    // ── Stat / file info ────────────────────────────────────────────────

    fn sys_fstat(
        &self,
        memory: &mut Memory,
        fd: u64,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::fstat::sys_fstat(self, memory, fd, buf)
    }

    fn sys_stat(
        &self,
        memory: &mut Memory,
        path: &str,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::stat::sys_stat(self, memory, path, buf)
    }

    fn sys_statx(
        &self,
        memory: &mut Memory,
        path: &str,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::statx::sys_statx(self, memory, path, buf)
    }

    /// Write a struct stat (x86-64 layout, 144 bytes).
    pub(crate) fn write_stat64(
        &self,
        memory: &mut Memory,
        buf: u64,
        size: u64,
        is_char: bool,
        is_dir: bool,
    ) -> Result<(), MemoryError> {
        for i in 0..144u64 {
            memory.write_u8(buf + i, 0)?;
        }
        // st_dev at offset 0 (8 bytes)
        memory.write_u64(buf, 0x801)?; // fake device
        // st_ino at offset 8 (8 bytes)
        memory.write_u64(buf + 8, 1)?;
        // st_nlink at offset 16 (8 bytes)
        memory.write_u64(buf + 16, 1)?;
        // st_mode at offset 24 (4 bytes)
        let mode: u32 = if is_char {
            0o020666
        } else if is_dir {
            0o040755
        } else {
            0o100644
        };
        memory.write_u32(buf + 24, mode)?;
        // st_uid at offset 28 (4 bytes)
        memory.write_u32(buf + 28, 1000)?;
        // st_gid at offset 32 (4 bytes)
        memory.write_u32(buf + 32, 1000)?;
        // st_rdev at offset 40 (8 bytes) — 0 for regular
        // st_size at offset 48 (8 bytes)
        memory.write_u64(buf + 48, size)?;
        // st_blksize at offset 56 (8 bytes)
        memory.write_u64(buf + 56, 4096)?;
        // st_blocks at offset 64 (8 bytes)
        memory.write_u64(buf + 64, (size + 511) / 512)?;
        // st_atime at offset 72 (8 bytes)
        memory.write_u64(buf + 72, 1_700_000_000)?;
        // st_mtime at offset 88 (8 bytes)
        memory.write_u64(buf + 88, 1_700_000_000)?;
        // st_ctime at offset 104 (8 bytes)
        memory.write_u64(buf + 104, 1_700_000_000)?;
        Ok(())
    }

    fn sys_statfs(
        &self,
        memory: &mut Memory,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::statfs::sys_statfs(self, memory, buf)
    }

    fn sys_getdents64(
        &self,
        memory: &mut Memory,
        fd: u64,
        buf: u64,
        count: u64,
    ) -> Result<u64, MemoryError> {
        linux::getdents64::sys_getdents64(self, memory, fd, buf, count)
    }

    fn sys_access(&self, path: &str) -> u64 {
        linux::access::sys_access(self, path)
    }

    fn sys_readlink(
        &self,
        memory: &mut Memory,
        path: &str,
        buf: u64,
        bufsiz: u64,
    ) -> Result<u64, MemoryError> {
        linux::readlink::sys_readlink(self, memory, path, buf, bufsiz)
    }

    fn sys_getcwd(
        &self,
        memory: &mut Memory,
        buf: u64,
        size: u64,
    ) -> Result<u64, MemoryError> {
        linux::getcwd::sys_getcwd(self, memory, buf, size)
    }

    fn sys_chdir(&mut self, path: &str) -> u64 {
        linux::chdir::sys_chdir(self, path)
    }

    fn sys_umask(&mut self, mask: u32) -> u32 {
        linux::umask::sys_umask(self, mask)
    }

    // ── Memory management ───────────────────────────────────────────────

    fn sys_brk(
        &mut self,
        memory: &mut Memory,
        addr: u64,
    ) -> Result<u64, MemoryError> {
        linux::brk::sys_brk(self, memory, addr)
    }

    fn sys_mmap(
        &mut self,
        memory: &mut Memory,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i64,
        offset: u64,
    ) -> Result<u64, MemoryError> {
        linux::mmap::sys_mmap(self, memory, addr, len, prot, flags, fd, offset)
    }

    fn sys_mprotect(
        &self,
        memory: &mut Memory,
        addr: u64,
        len: u64,
        prot: u64,
    ) -> Result<u64, MemoryError> {
        linux::mprotect::sys_mprotect(self, memory, addr, len, prot)
    }

    fn sys_munmap(&self, memory: &mut Memory, addr: u64, len: u64) {
        linux::munmap::sys_munmap(self, memory, addr, len);
    }

    fn sys_mremap(
        &mut self,
        memory: &mut Memory,
        old_addr: u64,
        old_size: u64,
        new_size: u64,
        flags: u64,
    ) -> Result<u64, MemoryError> {
        linux::mremap::sys_mremap(self, memory, old_addr, old_size, new_size, flags)
    }

    // ── Process / system info ───────────────────────────────────────────

    fn sys_arch_prctl(
        &self,
        cpu: &mut Cpu,
        memory: &mut Memory,
        code: u64,
        addr: u64,
    ) -> Result<u64, MemoryError> {
        linux::arch_prctl::sys_arch_prctl(self, cpu, memory, code, addr)
    }

    fn sys_set_thread_area(
        &self,
        cpu: &mut Cpu,
        memory: &mut Memory,
        u_info: u64,
    ) -> Result<u64, MemoryError> {
        linux::set_thread_area::sys_set_thread_area(self, cpu, memory, u_info)
    }

    fn sys_prctl(&self, option: u64, arg: u64) -> u64 {
        linux::prctl::sys_prctl(self, option, arg)
    }

    fn sys_uname(
        &self,
        memory: &mut Memory,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::uname::sys_uname(self, memory, buf)
    }

    fn sys_sysinfo(
        &self,
        memory: &mut Memory,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::sysinfo::sys_sysinfo(self, memory, buf)
    }

    fn sys_getrlimit(
        &self,
        memory: &mut Memory,
        resource: u64,
        rlim: u64,
    ) -> Result<u64, MemoryError> {
        linux::getrlimit::sys_getrlimit(self, memory, resource, rlim)
    }

    fn sys_prlimit64(
        &self,
        memory: &mut Memory,
        pid: u64,
        resource: u64,
        new_rlim: u64,
        old_rlim: u64,
    ) -> Result<u64, MemoryError> {
        linux::prlimit64::sys_prlimit64(self, memory, pid, resource, new_rlim, old_rlim)
    }

    fn sys_getrusage(
        &self,
        memory: &mut Memory,
        who: i32,
        buf: u64,
    ) -> Result<u64, MemoryError> {
        linux::getrusage::sys_getrusage(self, memory, who, buf)
    }

    fn sys_getresuid(
        &self,
        memory: &mut Memory,
        ruid: u64,
        euid: u64,
        suid: u64,
    ) -> Result<u64, MemoryError> {
        linux::getresuid::sys_getresuid(self, memory, ruid, euid, suid)
    }

    fn sys_getresgid(
        &self,
        memory: &mut Memory,
        rgid: u64,
        egid: u64,
        sgid: u64,
    ) -> Result<u64, MemoryError> {
        linux::getresgid::sys_getresgid(self, memory, rgid, egid, sgid)
    }

    fn sys_sched_getaffinity(
        &self,
        memory: &mut Memory,
        cpusetsize: u64,
        mask: u64,
    ) -> Result<u64, MemoryError> {
        linux::sched_getaffinity::sys_sched_getaffinity(self, memory, cpusetsize, mask)
    }

    // ── Time ────────────────────────────────────────────────────────────

    fn sys_time(
        &self,
        memory: &mut Memory,
        t: u64,
    ) -> Result<u64, MemoryError> {
        linux::time::sys_time(self, memory, t)
    }

    fn sys_gettimeofday(
        &self,
        memory: &mut Memory,
        tv: u64,
    ) -> Result<u64, MemoryError> {
        linux::gettimeofday::sys_gettimeofday(self, memory, tv)
    }

    fn sys_clock_gettime(
        &mut self,
        memory: &mut Memory,
        clockid: u64,
        tp: u64,
    ) -> Result<u64, MemoryError> {
        linux::clock_gettime::sys_clock_gettime(self, memory, clockid, tp)
    }

    fn sys_clock_getres(
        &self,
        memory: &mut Memory,
        clockid: u64,
        res: u64,
    ) -> Result<u64, MemoryError> {
        linux::clock_getres::sys_clock_getres(self, memory, clockid, res)
    }

    fn sys_getrandom(
        &self,
        memory: &mut Memory,
        buf: u64,
        count: u64,
    ) -> Result<u64, MemoryError> {
        linux::getrandom::sys_getrandom(self, memory, buf, count)
    }

    // ── Tracing ─────────────────────────────────────────────────────────

    fn emit_trace(&mut self, ret: u64, entry: Option<String>, detail: Option<String>, stub: Option<String>) {
        if let Some(entry) = entry {
            if let Some(ref s) = stub {
                log::warn!("syscall stub: {}", s);
            }
            let ret_display = format_return_value(ret);
            let stub_suffix = if stub.is_some() { " (stub)" } else { "" };
            let line = if let Some(extra) = detail {
                format!("@{} {} = {} {}{}", self.current_ic, entry, ret_display, extra, stub_suffix)
            } else {
                format!("@{} {} = {}{}", self.current_ic, entry, ret_display, stub_suffix)
            };
            log::info!("{}", line);
            self.trace_log.push(line);
        }
    }

    fn emit_trace_exit(&mut self, entry: Option<String>, nr: u64, code: i32) {
        if let Some(_entry) = entry {
            let name = if nr == 60 || nr == 1 { "exit" } else { "exit_group" };
            let line = format!("@{} {}({:#x}) = ?", self.current_ic, name, code as u32);
            log::info!("{}", line);
            self.trace_log.push(line);
        }
    }

    /// Max bytes to show in read/write-style buffer previews (keeps strace lines short).
    const PREVIEW_DISPLAY_MAX: usize = 32;

    /// Read a buffer from guest memory and format it as a quoted string preview.
    /// Shows at most PREVIEW_DISPLAY_MAX bytes in the string, then "..." if longer.
    fn preview_buffer(memory: &Memory, addr: u64, len: u64, max_len: usize) -> Option<String> {
        let show = (len as usize).min(max_len);
        let mut bytes = Vec::with_capacity(show);
        for i in 0..show as u64 {
            match memory.read_u8(addr + i) {
                Ok(b) => bytes.push(b),
                Err(_) => break,
            }
        }
        if bytes.is_empty() {
            return None;
        }
        let display_count = bytes.len().min(Self::PREVIEW_DISPLAY_MAX);
        let mut s = String::with_capacity(display_count * 2 + 8);
        s.push('"');
        for &b in bytes[..display_count].iter() {
            match b {
                b'\n' => s.push_str("\\n"),
                b'\r' => s.push_str("\\r"),
                b'\t' => s.push_str("\\t"),
                b'\0' => s.push_str("\\0"),
                b'\\' => s.push_str("\\\\"),
                b'"' => s.push_str("\\\""),
                0x20..=0x7e => s.push(b as char),
                _ => s.push_str(&format!("\\x{:02x}", b)),
            }
        }
        s.push('"');
        if bytes.len() > display_count || (len as usize) > max_len {
            s.push_str("...");
        }
        Some(s)
    }

    /// Build a detail annotation for a syscall that just executed.
    /// Reads buffer/struct contents from guest memory for inspection.
    #[allow(unused_variables)]
    fn trace_detail_64(memory: &Memory, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, ret: u64) -> Option<String> {
        let ret_signed = ret as i64;
        if ret_signed < 0 { return None; }
        match nr {
            // read(fd, buf, count) — show buffer just read
            0 => Self::preview_buffer(memory, a1, ret, 64),
            // write(fd, buf, count) — show buffer written
            1 => Self::preview_buffer(memory, a1, a2.min(ret), 64),
            // pread64(fd, buf, count, offset)
            17 => Self::preview_buffer(memory, a1, ret, 64),
            // pwrite64(fd, buf, count, offset)
            18 => Self::preview_buffer(memory, a1, a2.min(ret), 64),
            // readv(fd, iov, iovcnt)
            19 => Self::preview_iov_64(memory, a1, a2, 64),
            // writev(fd, iov, iovcnt)
            20 => Self::preview_iov_64(memory, a1, a2, 64),
            // pipe(pipefd) — show [read_fd, write_fd]
            22 => Self::preview_pipe(memory, a0, false),
            // sendto(fd, buf, len, ...)
            44 => Self::preview_buffer(memory, a1, a2.min(ret), 64),
            // recvfrom(fd, buf, len, ...)
            45 => Self::preview_buffer(memory, a1, ret, 64),
            // uname(buf) — show sysname and release
            63 => Self::preview_uname_64(memory, a0),
            // getcwd(buf, size) — show resolved path
            79 => Self::preview_cstring(memory, a0, 256),
            // readlink(path, buf, size) — show resolved target
            89 => Self::preview_cstring(memory, a1, 256),
            // getdents/getdents64(fd, buf, count) — show entry names
            78 | 217 => Self::preview_dents(memory, a1, ret, nr == 217 || nr == 78),
            // clock_gettime(clk_id, tp) — show {sec, nsec}
            228 => Self::preview_timespec_64(memory, a1),
            // gettimeofday(tv, tz) — show {sec, usec}
            96 => Self::preview_timeval_64(memory, a0),
            // nanosleep(req, rem) — show requested time
            35 => Self::preview_timespec_64(memory, a0),
            // readlinkat(dirfd, path, buf, size)
            267 => Self::preview_cstring(memory, a2, 256),
            // pipe2(pipefd, flags)
            293 => Self::preview_pipe(memory, a0, false),
            // getrandom(buf, len, flags) — show buffer content
            318 => Self::preview_buffer(memory, a0, ret, 32),
            _ => None,
        }
    }

    #[allow(unused_variables)]
    fn trace_detail_32(memory: &Memory, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, ret: u64) -> Option<String> {
        let ret_signed = ret as i32;
        if ret_signed < 0 { return None; }
        let ret32 = ret & 0xFFFFFFFF;
        match nr {
            // read(fd, buf, count)
            3 => Self::preview_buffer(memory, a1, ret32, 64),
            // write(fd, buf, count)
            4 => Self::preview_buffer(memory, a1, a2.min(ret32), 64),
            // pread64(fd, buf, count, offset)
            180 => Self::preview_buffer(memory, a1, ret32, 64),
            // pipe(pipefd)
            42 => Self::preview_pipe(memory, a0, true),
            // readlink(path, buf, size)
            85 => Self::preview_cstring(memory, a1, 256),
            // uname(buf) — show sysname and release
            122 => Self::preview_uname_32(memory, a0),
            // readv(fd, iov, iovcnt)
            145 => Self::preview_iov_32(memory, a1, a2, 64),
            // writev(fd, iov, iovcnt)
            146 => Self::preview_iov_32(memory, a1, a2, 64),
            // nanosleep(req, rem)
            162 => Self::preview_timespec_32(memory, a0),
            // getcwd(buf, size)
            183 => Self::preview_cstring(memory, a0, 256),
            // getdents64(fd, buf, count)
            220 => Self::preview_dents(memory, a1, ret32, true),
            // clock_gettime(clk_id, tp) — 32-bit
            265 => Self::preview_timespec_32(memory, a1),
            // gettimeofday(tv, tz)
            78 => Self::preview_timeval_32(memory, a0),
            // readlinkat(dirfd, path, buf, size)
            305 => Self::preview_cstring(memory, a2, 256),
            // clock_gettime64
            384 => Self::preview_timespec_64(memory, a1),
            // getrandom(buf, len, flags)
            355 => Self::preview_buffer(memory, a0, ret32, 32),
            _ => None,
        }
    }

    // ── Preview helpers ────────────────────────────────────────────────

    /// Read a NUL-terminated C string from guest memory.
    fn preview_cstring(memory: &Memory, addr: u64, max_len: usize) -> Option<String> {
        if addr == 0 { return None; }
        let read_limit = max_len.min(256);
        let mut buf = Vec::with_capacity(read_limit);
        for i in 0..read_limit as u64 {
            match memory.read_u8(addr + i) {
                Ok(0) => break,
                Ok(b) => buf.push(b),
                Err(_) => break,
            }
        }
        if buf.is_empty() { return None; }
        let display_limit = buf.len().min(Self::PREVIEW_DISPLAY_MAX);
        let s = String::from_utf8_lossy(&buf[..display_limit]);
        let suffix = if buf.len() > display_limit { "..." } else { "" };
        Some(format!("\"{}{}\"", s, suffix))
    }

    /// Preview pipe fds: reads two int32 from addr.
    fn preview_pipe(memory: &Memory, addr: u64, _is_32bit: bool) -> Option<String> {
        let fd0 = memory.read_u32(addr).ok()?;
        let fd1 = memory.read_u32(addr + 4).ok()?;
        Some(format!("[{:#x}, {:#x}]", fd0, fd1))
    }

    /// Preview struct utsname (65-byte fields) — 64-bit layout.
    fn preview_uname_64(memory: &Memory, addr: u64) -> Option<String> {
        // struct utsname has 6 fields of 65 bytes each on Linux
        let sysname = Self::preview_cstring(memory, addr, 64)?;
        let nodename = Self::preview_cstring(memory, addr + 65, 64).unwrap_or_default();
        let release = Self::preview_cstring(memory, addr + 130, 64).unwrap_or_default();
        Some(format!("{{sys={}, node={}, rel={}}}", sysname, nodename, release))
    }

    fn preview_uname_32(memory: &Memory, addr: u64) -> Option<String> {
        // Same layout as 64-bit — 65-byte fields
        Self::preview_uname_64(memory, addr)
    }

    /// Preview struct timespec { i64 tv_sec; i64 tv_nsec; }
    fn preview_timespec_64(memory: &Memory, addr: u64) -> Option<String> {
        let sec = memory.read_u64(addr).ok()? as i64;
        let nsec = memory.read_u64(addr + 8).ok()? as i64;
        Some(format!("{{tv_sec={}, tv_nsec={}}}", sec, nsec))
    }

    /// Preview struct timespec { i32 tv_sec; i32 tv_nsec; } (32-bit)
    fn preview_timespec_32(memory: &Memory, addr: u64) -> Option<String> {
        let sec = memory.read_u32(addr).ok()? as i32;
        let nsec = memory.read_u32(addr + 4).ok()? as i32;
        Some(format!("{{tv_sec={}, tv_nsec={}}}", sec, nsec))
    }

    /// Preview struct timeval { i64 tv_sec; i64 tv_usec; } (64-bit)
    fn preview_timeval_64(memory: &Memory, addr: u64) -> Option<String> {
        let sec = memory.read_u64(addr).ok()? as i64;
        let usec = memory.read_u64(addr + 8).ok()? as i64;
        Some(format!("{{tv_sec={}, tv_usec={}}}", sec, usec))
    }

    /// Preview struct timeval { i32 tv_sec; i32 tv_usec; } (32-bit)
    fn preview_timeval_32(memory: &Memory, addr: u64) -> Option<String> {
        let sec = memory.read_u32(addr).ok()? as i32;
        let usec = memory.read_u32(addr + 4).ok()? as i32;
        Some(format!("{{tv_sec={}, tv_usec={}}}", sec, usec))
    }

    /// Preview directory entry names from a getdents64 buffer.
    fn preview_dents(memory: &Memory, buf: u64, bytes_read: u64, is_64: bool) -> Option<String> {
        let mut names = Vec::new();
        let mut off = 0u64;
        let limit = 5; // show at most 5 entries
        while off < bytes_read && names.len() < limit {
            // struct linux_dirent64 { u64 d_ino; u64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }
            if is_64 {
                let reclen = memory.read_u16(buf + off + 16).ok()? as u64;
                if reclen == 0 { break; }
                let name_addr = buf + off + 19; // after d_ino(8) + d_off(8) + d_reclen(2) + d_type(1)
                if let Some(name) = Self::preview_cstring(memory, name_addr, 64) {
                    names.push(name);
                }
                off += reclen;
            } else {
                // struct linux_dirent { u32 d_ino; u32 d_off; u16 d_reclen; char d_name[]; }
                let reclen = memory.read_u16(buf + off + 8).ok()? as u64;
                if reclen == 0 { break; }
                let name_addr = buf + off + 10;
                if let Some(name) = Self::preview_cstring(memory, name_addr, 64) {
                    names.push(name);
                }
                off += reclen;
            }
        }
        if names.is_empty() { return None; }
        let more = if off < bytes_read { ", ..." } else { "" };
        Some(format!("[{}{}]", names.join(", "), more))
    }

    /// Preview the first iov entry's data from a readv/writev call.
    fn preview_iov_64(memory: &Memory, iov_addr: u64, iovcnt: u64, max_len: usize) -> Option<String> {
        if iovcnt == 0 { return None; }
        // 64-bit: struct iovec { u64 iov_base; u64 iov_len; } — 16 bytes
        let base = memory.read_u64(iov_addr).ok()?;
        let len = memory.read_u64(iov_addr + 8).ok()?;
        Self::preview_buffer(memory, base, len, max_len)
    }

    fn preview_iov_32(memory: &Memory, iov_addr: u64, iovcnt: u64, max_len: usize) -> Option<String> {
        if iovcnt == 0 { return None; }
        // 32-bit: struct iovec { u32 iov_base; u32 iov_len; } — 8 bytes
        let base = memory.read_u32(iov_addr).ok()? as u64;
        let len = memory.read_u32(iov_addr + 4).ok()? as u64;
        Self::preview_buffer(memory, base, len, max_len)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Format a syscall return value (`0x16` or `-1 (errno 0x26=ENOSYS)`).
pub fn format_return_value(ret: u64) -> String {
    let signed = ret as i64;
    if signed >= -4095 && signed < 0 {
        let errno = (-signed) as u64;
        format!("-1 (errno {:#x}={})", errno, errno_name(errno))
    } else {
        format!("{:#x}", ret)
    }
}

/// Build a complete strace-style line for an x86-64 syscall that just finished.
pub fn format_syscall_line_64(
    memory: &Memory,
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    ret: u64,
) -> String {
    let entry = format_syscall_entry_64(nr, a0, a1, a2, a3, a4, a5, memory);
    let ret_s = format_return_value(ret);
    match SyscallHandler::trace_detail_64(memory, nr, a0, a1, a2, a3, a4, a5, ret) {
        Some(extra) => format!("{entry} = {ret_s} {extra}"),
        None => format!("{entry} = {ret_s}"),
    }
}

/// Build a complete strace-style line for an i386 syscall that just finished.
pub fn format_syscall_line_32(
    memory: &Memory,
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    ret: u64,
) -> String {
    let entry = format_syscall_entry_32(nr, a0, a1, a2, a3, a4, a5, memory);
    let ret_s = format_return_value(ret);
    match SyscallHandler::trace_detail_32(memory, nr, a0, a1, a2, a3, a4, a5, ret) {
        Some(extra) => format!("{entry} = {ret_s} {extra}"),
        None => format!("{entry} = {ret_s}"),
    }
}

/// Format an AArch64 syscall call site (best-effort; falls back to raw args).
pub fn format_syscall_entry_arm64(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    memory: &Memory,
) -> String {
    let name = syscall_name_arm64(nr);
    match nr {
        63 => format!("read({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        64 => format!("write({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        56 => format!(
            "openat({}, {}, {})",
            format_at_fd(a0),
            read_guest_string(memory, a1, 128),
            format_open_flags(a2)
        ),
        57 => format!("close({})", format_fd(a0)),
        62 => format!("lseek({}, {:#x}, {})", format_fd(a0), a1, format_lseek_whence(a2)),
        214 => format!("brk({})", if a0 == 0 { "NULL".into() } else { format!("{a0:#x}") }),
        222 => format!(
            "mmap({:#x}, {:#x}, {}, {}, {:#x}, {:#x})",
            a0,
            a1,
            format_prot(a2),
            format_mmap_flags(a3),
            a4,
            a5
        ),
        226 => format!("mprotect({:#x}, {:#x}, {})", a0, a1, format_prot(a2)),
        215 => format!("munmap({:#x}, {:#x})", a0, a1),
        93 | 94 => format!("{}({:#x})", name, a0),
        160 => format!("uname({:#x})", a0),
        17 => format!("getcwd({:#x}, {:#x})", a0, a1),
        172 => "getpid()".into(),
        178 => "gettid()".into(),
        113 => format!("clock_gettime({}, {:#x})", format_clock_id(a0), a1),
        278 => format!("getrandom({:#x}, {:#x}, {:#x})", a0, a1, a2),
        198 => format!(
            "socket({}, {}, {:#x})",
            format_socket_domain(a0),
            format_socket_type(a1),
            a2
        ),
        _ => format!(
            "{}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
            name, a0, a1, a2, a3, a4, a5
        ),
    }
}

/// Complete strace-style line for an AArch64 syscall that just finished.
pub fn format_syscall_line_arm64(
    memory: &Memory,
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    ret: u64,
) -> String {
    let entry = format_syscall_entry_arm64(nr, a0, a1, a2, a3, a4, a5, memory);
    let ret_s = format_return_value(ret);
    // Reuse x86-64 buffer previews where the arg layout matches common cases.
    let detail = match nr {
        63 => SyscallHandler::trace_detail_64(memory, 0, a0, a1, a2, a3, a4, a5, ret), // read
        64 => SyscallHandler::trace_detail_64(memory, 1, a0, a1, a2, a3, a4, a5, ret), // write
        160 => SyscallHandler::preview_uname_64(memory, a0),
        17 => SyscallHandler::preview_cstring(memory, a0, 256),
        113 => SyscallHandler::preview_timespec_64(memory, a1),
        278 => SyscallHandler::preview_buffer(memory, a0, ret, 32),
        _ => None,
    };
    match detail {
        Some(extra) => format!("{entry} = {ret_s} {extra}"),
        None => format!("{entry} = {ret_s}"),
    }
}

fn errno_name(errno: u64) -> &'static str {
    match errno {
        1 => "EPERM", 2 => "ENOENT", 3 => "ESRCH", 4 => "EINTR",
        5 => "EIO", 6 => "ENXIO", 7 => "E2BIG", 8 => "ENOEXEC",
        9 => "EBADF", 10 => "ECHILD", 11 => "EAGAIN", 12 => "ENOMEM",
        13 => "EACCES", 14 => "EFAULT", 16 => "EBUSY", 17 => "EEXIST",
        19 => "ENODEV", 20 => "ENOTDIR", 21 => "EISDIR", 22 => "EINVAL",
        23 => "ENFILE", 24 => "EMFILE", 25 => "ENOTTY", 26 => "ETXTBSY",
        27 => "EFBIG", 28 => "ENOSPC", 29 => "ESPIPE", 30 => "EROFS",
        31 => "EMLINK", 32 => "EPIPE", 33 => "EDOM", 34 => "ERANGE",
        36 => "ENAMETOOLONG", 38 => "ENOSYS", 39 => "ENOTEMPTY",
        40 => "ELOOP", 61 => "ENODATA", 75 => "EOVERFLOW",
        93 => "ENOTSUP", 95 => "EOPNOTSUPP",
        _ => "E???",
    }
}

fn format_fd(fd: u64) -> String {
    match fd {
        0 => "0x0<stdin>".into(),
        1 => "0x1<stdout>".into(),
        2 => "0x2<stderr>".into(),
        _ => format!("{:#x}", fd),
    }
}

fn format_prot(prot: u64) -> String {
    if prot == 0 { return "PROT_NONE".into(); }
    let mut parts = Vec::new();
    if prot & 1 != 0 { parts.push("PROT_READ"); }
    if prot & 2 != 0 { parts.push("PROT_WRITE"); }
    if prot & 4 != 0 { parts.push("PROT_EXEC"); }
    if parts.is_empty() { format!("{:#x}", prot) } else { parts.join("|") }
}

fn format_mmap_flags(flags: u64) -> String {
    let mut parts = Vec::new();
    if flags & 0x01 != 0 { parts.push("MAP_SHARED"); }
    if flags & 0x02 != 0 { parts.push("MAP_PRIVATE"); }
    if flags & 0x10 != 0 { parts.push("MAP_FIXED"); }
    if flags & 0x20 != 0 { parts.push("MAP_ANONYMOUS"); }
    if flags & 0x100 != 0 { parts.push("MAP_GROWSDOWN"); }
    if flags & 0x800 != 0 { parts.push("MAP_DENYWRITE"); }
    if flags & 0x100000 != 0 { parts.push("MAP_FIXED_NOREPLACE"); }
    if parts.is_empty() { format!("{:#x}", flags) } else { parts.join("|") }
}

fn format_arch_prctl_code(code: u64) -> String {
    let name = match code {
        0x1001 => "ARCH_SET_GS",
        0x1002 => "ARCH_SET_FS",
        0x1003 => "ARCH_GET_FS",
        0x1004 => "ARCH_GET_GS",
        0x3001 => "ARCH_CET_STATUS",
        0x3002 => "ARCH_CET_DISABLE",
        0x3003 => "ARCH_CET_LOCK",
        0x3004 => "ARCH_CET_ALLOC",
        0x3005 => "ARCH_CET_LEGACY_BITMAP",
        _ => return format!("{:#x}", code),
    };
    name.to_string()
}

fn format_signal(sig: u64) -> String {
    match sig {
        0 => "0".into(),
        1 => "SIGHUP".into(), 2 => "SIGINT".into(), 3 => "SIGQUIT".into(),
        4 => "SIGILL".into(), 5 => "SIGTRAP".into(), 6 => "SIGABRT".into(),
        7 => "SIGBUS".into(), 8 => "SIGFPE".into(), 9 => "SIGKILL".into(),
        10 => "SIGUSR1".into(), 11 => "SIGSEGV".into(), 12 => "SIGUSR2".into(),
        13 => "SIGPIPE".into(), 14 => "SIGALRM".into(), 15 => "SIGTERM".into(),
        16 => "SIGSTKFLT".into(), 17 => "SIGCHLD".into(), 18 => "SIGCONT".into(),
        19 => "SIGSTOP".into(), 20 => "SIGTSTP".into(), 21 => "SIGTTIN".into(),
        22 => "SIGTTOU".into(), 23 => "SIGURG".into(), 24 => "SIGXCPU".into(),
        25 => "SIGXFSZ".into(), 26 => "SIGVTALRM".into(), 27 => "SIGPROF".into(),
        28 => "SIGWINCH".into(), 29 => "SIGIO".into(), 30 => "SIGPWR".into(),
        31 => "SIGSYS".into(),
        32..=64 => format!("SIGRT_{}", sig - 32),
        _ => format!("{}", sig),
    }
}

fn format_sigprocmask_how(how: u64) -> &'static str {
    match how {
        0 => "SIG_BLOCK", 1 => "SIG_UNBLOCK", 2 => "SIG_SETMASK",
        _ => "???",
    }
}

fn format_fcntl_cmd(cmd: u64) -> &'static str {
    match cmd {
        0 => "F_DUPFD", 1 => "F_GETFD", 2 => "F_SETFD", 3 => "F_GETFL",
        4 => "F_SETFL", 5 => "F_GETLK", 6 => "F_SETLK", 7 => "F_SETLKW",
        8 => "F_SETOWN", 9 => "F_GETOWN", 10 => "F_SETSIG", 11 => "F_GETSIG",
        1024 => "F_DUPFD_CLOEXEC",
        _ => "???",
    }
}

fn format_ioctl_cmd(cmd: u64) -> String {
    match cmd {
        0x5401 => "TCGETS".into(),
        0x5402 => "TCSETS".into(),
        0x5403 => "TCSETSW".into(),
        0x5404 => "TCSETSF".into(),
        0x5413 => "TIOCGWINSZ".into(),
        0x5414 => "TIOCSWINSZ".into(),
        0x540B => "TCFLSH".into(),
        0x540F => "TIOCGPGRP".into(),
        0x5410 => "TIOCSPGRP".into(),
        0x5421 => "FIONBIO".into(),
        0x541B => "FIONREAD".into(),
        _ => format!("{:#x}", cmd),
    }
}

fn format_socket_domain(domain: u64) -> &'static str {
    match domain {
        0 => "AF_UNSPEC", 1 => "AF_UNIX", 2 => "AF_INET", 3 => "AF_AX25",
        10 => "AF_INET6", 16 => "AF_NETLINK", 17 => "AF_PACKET",
        _ => "AF_???",
    }
}

fn format_socket_type(stype: u64) -> String {
    let base = stype & 0xFF;
    let base_str = match base {
        1 => "SOCK_STREAM", 2 => "SOCK_DGRAM", 3 => "SOCK_RAW",
        5 => "SOCK_SEQPACKET",
        _ => return format!("{:#x}", stype),
    };
    let mut parts = vec![base_str];
    if stype & 0x80000 != 0 { parts.push("SOCK_NONBLOCK"); }
    if stype & 0x80800 != 0 { parts.push("SOCK_CLOEXEC"); }
    parts.join("|")
}

fn format_lseek_whence(whence: u64) -> &'static str {
    match whence {
        0 => "SEEK_SET", 1 => "SEEK_CUR", 2 => "SEEK_END",
        3 => "SEEK_DATA", 4 => "SEEK_HOLE",
        _ => "???",
    }
}

fn format_open_flags(flags: u64) -> String {
    if flags == 0 { return "O_RDONLY".into(); }
    let mut parts = Vec::new();
    let access = flags & 3;
    match access {
        0 => parts.push("O_RDONLY"),
        1 => parts.push("O_WRONLY"),
        2 => parts.push("O_RDWR"),
        _ => parts.push("O_???"),
    }
    if flags & 0x40 != 0 { parts.push("O_CREAT"); }
    if flags & 0x80 != 0 { parts.push("O_EXCL"); }
    if flags & 0x100 != 0 { parts.push("O_NOCTTY"); }
    if flags & 0x200 != 0 { parts.push("O_TRUNC"); }
    if flags & 0x400 != 0 { parts.push("O_APPEND"); }
    if flags & 0x800 != 0 { parts.push("O_NONBLOCK"); }
    if flags & 0x80000 != 0 { parts.push("O_CLOEXEC"); }
    if flags & 0x10000 != 0 { parts.push("O_DIRECTORY"); }
    if flags & 0x20000 != 0 { parts.push("O_NOFOLLOW"); }
    if flags & 0x200000 != 0 { parts.push("O_PATH"); }
    if flags & 0x010000 != 0 {} // already got O_DIRECTORY above
    parts.join("|")
}

fn format_clone_flags(flags: u64) -> String {
    let mut parts = Vec::new();
    if flags & 0x00000100 != 0 { parts.push("CLONE_VM"); }
    if flags & 0x00000200 != 0 { parts.push("CLONE_FS"); }
    if flags & 0x00000400 != 0 { parts.push("CLONE_FILES"); }
    if flags & 0x00000800 != 0 { parts.push("CLONE_SIGHAND"); }
    if flags & 0x00002000 != 0 { parts.push("CLONE_PTRACE"); }
    if flags & 0x00004000 != 0 { parts.push("CLONE_VFORK"); }
    if flags & 0x00008000 != 0 { parts.push("CLONE_PARENT"); }
    if flags & 0x00010000 != 0 { parts.push("CLONE_THREAD"); }
    if flags & 0x00020000 != 0 { parts.push("CLONE_NEWNS"); }
    if flags & 0x00040000 != 0 { parts.push("CLONE_SYSVSEM"); }
    if flags & 0x00080000 != 0 { parts.push("CLONE_SETTLS"); }
    if flags & 0x00100000 != 0 { parts.push("CLONE_PARENT_SETTID"); }
    if flags & 0x00200000 != 0 { parts.push("CLONE_CHILD_CLEARTID"); }
    if flags & 0x01000000 != 0 { parts.push("CLONE_CHILD_SETTID"); }
    let sig = flags & 0xFF;
    if sig != 0 {
        parts.push(&"child_signal");
    }
    if parts.is_empty() { format!("{:#x}", flags) } else { parts.join("|") }
}

fn format_futex_op(op: u64) -> &'static str {
    match op & 0x7F {
        0 => "FUTEX_WAIT", 1 => "FUTEX_WAKE", 2 => "FUTEX_FD",
        3 => "FUTEX_REQUEUE", 4 => "FUTEX_CMP_REQUEUE",
        5 => "FUTEX_WAKE_OP", 6 => "FUTEX_LOCK_PI",
        7 => "FUTEX_UNLOCK_PI", 8 => "FUTEX_TRYLOCK_PI",
        9 => "FUTEX_WAIT_BITSET",
        _ => "FUTEX_???",
    }
}

fn format_madvise(advice: u64) -> &'static str {
    match advice {
        0 => "MADV_NORMAL", 1 => "MADV_RANDOM", 2 => "MADV_SEQUENTIAL",
        3 => "MADV_WILLNEED", 4 => "MADV_DONTNEED", 8 => "MADV_FREE",
        9 => "MADV_REMOVE", 12 => "MADV_MERGEABLE", 13 => "MADV_UNMERGEABLE",
        14 => "MADV_HUGEPAGE", 15 => "MADV_NOHUGEPAGE",
        _ => "MADV_???",
    }
}

fn format_prctl_op(op: u64) -> &'static str {
    match op {
        1 => "PR_SET_PDEATHSIG", 2 => "PR_GET_PDEATHSIG",
        3 => "PR_GET_DUMPABLE", 4 => "PR_SET_DUMPABLE",
        15 => "PR_SET_NAME", 16 => "PR_GET_NAME",
        22 => "PR_SET_SECCOMP", 38 => "PR_SET_NO_NEW_PRIVS",
        _ => "PR_???",
    }
}

fn format_clock_id(id: u64) -> &'static str {
    match id {
        0 => "CLOCK_REALTIME", 1 => "CLOCK_MONOTONIC",
        2 => "CLOCK_PROCESS_CPUTIME_ID", 3 => "CLOCK_THREAD_CPUTIME_ID",
        4 => "CLOCK_MONOTONIC_RAW", 5 => "CLOCK_REALTIME_COARSE",
        6 => "CLOCK_MONOTONIC_COARSE", 7 => "CLOCK_BOOTTIME",
        _ => "CLOCK_???",
    }
}

fn format_access_mode(mode: u64) -> String {
    if mode == 0 { return "F_OK".into(); }
    let mut parts = Vec::new();
    if mode & 4 != 0 { parts.push("R_OK"); }
    if mode & 2 != 0 { parts.push("W_OK"); }
    if mode & 1 != 0 { parts.push("X_OK"); }
    if parts.is_empty() { format!("{:#x}", mode) } else { parts.join("|") }
}

fn format_rlimit_resource(res: u64) -> &'static str {
    match res {
        0 => "RLIMIT_CPU", 1 => "RLIMIT_FSIZE", 2 => "RLIMIT_DATA",
        3 => "RLIMIT_STACK", 4 => "RLIMIT_CORE", 5 => "RLIMIT_RSS",
        6 => "RLIMIT_NPROC", 7 => "RLIMIT_NOFILE", 8 => "RLIMIT_MEMLOCK",
        9 => "RLIMIT_AS", 10 => "RLIMIT_LOCKS",
        _ => "RLIMIT_???",
    }
}

fn format_epoll_op(op: u64) -> &'static str {
    match op {
        1 => "EPOLL_CTL_ADD", 2 => "EPOLL_CTL_DEL", 3 => "EPOLL_CTL_MOD",
        _ => "EPOLL_CTL_???",
    }
}

fn format_getrandom_flags(flags: u64) -> String {
    if flags == 0 { return "0".into(); }
    let mut parts = Vec::new();
    if flags & 1 != 0 { parts.push("GRND_NONBLOCK"); }
    if flags & 2 != 0 { parts.push("GRND_RANDOM"); }
    if flags & 4 != 0 { parts.push("GRND_INSECURE"); }
    if parts.is_empty() { format!("{:#x}", flags) } else { parts.join("|") }
}

// ═══════════════════════════════════════════════════════════════════════════
//  ARM64 (aarch64) syscall name table (Linux)
// ═══════════════════════════════════════════════════════════════════════════

/// AArch64 Linux syscall number → name (best-effort; unknown → `"sys_<n>"` style via callers).
pub fn syscall_name_arm64(nr: u64) -> &'static str {
    match nr {
        17 => "getcwd", 23 => "dup", 24 => "dup3", 25 => "fcntl",
        29 => "ioctl", 46 => "ftruncate", 48 => "faccessat",
        56 => "openat", 57 => "close", 62 => "lseek", 63 => "read",
        64 => "write", 65 => "readv", 66 => "writev",
        78 => "readlinkat", 79 => "newfstatat", 80 => "fstat",
        93 => "exit", 94 => "exit_group", 96 => "set_tid_address",
        98 => "futex", 99 => "set_robust_list", 113 => "clock_gettime",
        124 => "sched_yield", 131 => "tgkill", 134 => "rt_sigaction",
        135 => "rt_sigprocmask", 160 => "uname", 169 => "gettimeofday",
        172 => "getpid", 174 => "getuid", 175 => "geteuid",
        176 => "getgid", 177 => "getegid", 178 => "gettid",
        214 => "brk", 215 => "munmap", 222 => "mmap", 226 => "mprotect",
        233 => "madvise", 261 => "prlimit64", 278 => "getrandom",
        _ => "unknown",
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  x86-64 syscall name table
// ═══════════════════════════════════════════════════════════════════════════

/// x86-64 Linux syscall number → name.
pub fn syscall_name_64(nr: u64) -> &'static str {
    match nr {
        0 => "read", 1 => "write", 2 => "open", 3 => "close",
        4 => "stat", 5 => "fstat", 6 => "lstat", 7 => "poll",
        8 => "lseek", 9 => "mmap", 10 => "mprotect", 11 => "munmap",
        12 => "brk", 13 => "rt_sigaction", 14 => "rt_sigprocmask",
        15 => "rt_sigreturn", 16 => "ioctl", 17 => "pread64",
        18 => "pwrite64", 19 => "readv", 20 => "writev", 21 => "access",
        22 => "pipe", 24 => "sched_yield", 25 => "mremap",
        28 => "madvise", 32 => "dup", 33 => "dup2", 35 => "nanosleep",
        37 => "alarm", 38 => "setitimer", 39 => "getpid",
        41 => "socket", 42 => "connect", 43 => "accept",
        44 => "sendto", 45 => "recvfrom", 46 => "sendmsg",
        47 => "recvmsg", 48 => "shutdown", 49 => "bind",
        50 => "listen", 51 => "getsockname", 52 => "getpeername",
        53 => "socketpair", 54 => "setsockopt", 55 => "getsockopt",
        56 => "clone", 57 => "fork", 58 => "vfork", 59 => "execve",
        60 => "exit", 61 => "wait4", 62 => "kill", 63 => "uname",
        72 => "fcntl", 73 => "flock", 74 => "fsync", 75 => "fdatasync",
        76 => "truncate", 77 => "ftruncate", 78 => "getdents",
        79 => "getcwd", 80 => "chdir", 81 => "fchdir", 82 => "rename",
        83 => "mkdir", 84 => "rmdir", 85 => "creat", 86 => "link",
        87 => "unlink", 88 => "symlink", 89 => "readlink",
        90 => "chmod", 91 => "fchmod", 92 => "chown", 93 => "fchown",
        94 => "lchown", 95 => "umask", 96 => "gettimeofday",
        97 => "getrlimit", 98 => "getrusage", 99 => "sysinfo",
        100 => "times", 101 => "ptrace", 102 => "getuid",
        103 => "syslog", 104 => "getgid", 105 => "setuid",
        106 => "setgid", 107 => "geteuid", 108 => "getegid",
        109 => "setpgid", 110 => "getppid", 111 => "getpgrp",
        112 => "setsid", 113 => "setreuid", 114 => "setregid",
        115 => "getgroups", 116 => "setgroups", 117 => "getresuid",
        118 => "setresuid", 119 => "getresgid", 120 => "setresgid",
        121 => "getpgid", 122 => "setfsuid", 123 => "setfsgid",
        124 => "getsid", 125 => "capget", 126 => "capset",
        131 => "sigaltstack", 135 => "personality",
        137 => "statfs", 138 => "fstatfs", 155 => "pivot_root",
        157 => "prctl", 158 => "arch_prctl", 160 => "setrlimit",
        161 => "chroot", 162 => "sync",
        186 => "gettid", 200 => "tkill", 201 => "time",
        202 => "futex", 203 => "sched_setaffinity",
        204 => "sched_getaffinity", 213 => "epoll_create",
        217 => "getdents64", 218 => "set_tid_address",
        228 => "clock_gettime", 229 => "clock_getres",
        230 => "clock_nanosleep", 231 => "exit_group",
        232 => "epoll_wait", 233 => "epoll_ctl", 234 => "tgkill",
        257 => "openat", 258 => "mkdirat", 260 => "fchownat",
        261 => "futimesat", 262 => "newfstatat", 263 => "unlinkat",
        264 => "renameat", 265 => "linkat", 266 => "symlinkat",
        267 => "readlinkat", 268 => "fchmodat", 269 => "faccessat",
        270 => "pselect6", 271 => "ppoll", 272 => "unshare",
        273 => "set_robust_list", 274 => "get_robust_list",
        275 => "splice", 276 => "tee", 278 => "vmsplice",
        281 => "epoll_pwait", 284 => "eventfd", 288 => "accept4",
        289 => "signalfd4", 290 => "eventfd2", 291 => "epoll_create1",
        292 => "dup3", 293 => "pipe2", 296 => "timerfd_settime",
        302 => "prlimit64", 318 => "getrandom", 319 => "memfd_create",
        322 => "execveat", 332 => "statx", 334 => "rseq",
        435 => "clone3", 439 => "faccessat2",
        _ => "unknown",
    }
}

fn read_guest_string(memory: &Memory, addr: u64, max_len: usize) -> String {
    if addr == 0 { return "NULL".into(); }
    let mut buf = Vec::with_capacity(max_len);
    for i in 0..max_len as u64 {
        match memory.read_u8(addr + i) {
            Ok(0) | Err(_) => break,
            Ok(b) => buf.push(b),
        }
    }
    let s = String::from_utf8_lossy(&buf);
    let truncated = buf.len() == max_len;
    if truncated {
        format!("\"{}\"...", s)
    } else {
        format!("\"{}\"", s)
    }
}

fn format_at_fd(fd: u64) -> String {
    // AT_FDCWD is -100; guests often pass it zero-extended (0xFFFFFF9C) so both match.
    if fd as i64 == -100 || fd == 0xFFFFFF9C {
        "AT_FDCWD".into()
    } else {
        format!("{:#x}", fd)
    }
}

/// Format an x86-64 syscall call site like strace (`write(1<stdout>, 0x…, 0x16)`).
pub fn format_syscall_entry_64(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    memory: &Memory,
) -> String {
    let name = syscall_name_64(nr);
    match nr {
        0 => format!("read({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        1 => format!("write({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        2 => format!("open({}, {}, {:#o})", read_guest_string(memory, a0, 128), format_open_flags(a1), a2),
        3 => format!("close({})", format_fd(a0)),
        4 | 6 => format!("{}({}, {:#x})", name, read_guest_string(memory, a0, 128), a1),
        5 => format!("fstat({}, {:#x})", format_fd(a0), a1),
        8 => format!("lseek({}, {:#x}, {})", format_fd(a0), a1, format_lseek_whence(a2)),
        9 => format!("mmap({:#x}, {:#x}, {}, {}, {:#x}, {:#x})",
                      a0, a1, format_prot(a2), format_mmap_flags(a3), a4, a5),
        10 => format!("mprotect({:#x}, {:#x}, {})", a0, a1, format_prot(a2)),
        11 => format!("munmap({:#x}, {})", a0, a1),
        12 => format!("brk({})", if a0 == 0 { "NULL".to_string() } else { format!("{:#x}", a0) }),
        13 => format!("rt_sigaction({}, {:#x}, {:#x})", format_signal(a0), a1, a2),
        14 => format!("rt_sigprocmask({}, {:#x}, {:#x})", format_sigprocmask_how(a0), a1, a2),
        16 => format!("ioctl({}, {}, {:#x})", format_fd(a0), format_ioctl_cmd(a1), a2),
        17 => format!("pread64({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3),
        18 => format!("pwrite64({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3),
        19 => format!("readv({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        20 => format!("writev({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        21 => format!("access({}, {})", read_guest_string(memory, a0, 128), format_access_mode(a1)),
        22 => format!("pipe({:#x})", a0),
        25 => format!("mremap({:#x}, {}, {}, {:#x})", a0, a1, a2, a3),
        28 => format!("madvise({:#x}, {}, {})", a0, a1, format_madvise(a2)),
        32 => format!("dup({})", format_fd(a0)),
        33 => format!("dup2({}, {})", format_fd(a0), a1),
        35 => format!("nanosleep({:#x}, {:#x})", a0, a1),
        39 => "getpid()".into(),
        41 => format!("socket({}, {}, {:#x})", format_socket_domain(a0), format_socket_type(a1), a2),
        42 => format!("connect({}, {:#x}, {})", format_fd(a0), a1, a2),
        43 => format!("accept({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        44 => format!("sendto({}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3, a4, a5),
        45 => format!("recvfrom({}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3, a4, a5),
        48 => format!("shutdown({}, {:#x})", format_fd(a0), a1),
        49 => format!("bind({}, {:#x}, {})", format_fd(a0), a1, a2),
        50 => format!("listen({}, {:#x})", format_fd(a0), a1),
        56 => format!("clone({})", format_clone_flags(a0)),
        59 => format!("execve({}, {:#x}, {:#x})", read_guest_string(memory, a0, 128), a1, a2),
        60 => format!("exit({:#x})", a0),
        62 => format!("kill({:#x}, {})", a0, format_signal(a1)),
        63 => format!("uname({:#x})", a0),
        72 => format!("fcntl({}, {}, {:#x})", format_fd(a0), format_fcntl_cmd(a1), a2),
        76 => format!("truncate({}, {:#x})", read_guest_string(memory, a0, 128), a1),
        77 => format!("ftruncate({}, {:#x})", format_fd(a0), a1),
        78 => format!("getdents({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        79 => format!("getcwd({:#x}, {:#x})", a0, a1),
        80 => format!("chdir({})", read_guest_string(memory, a0, 128)),
        82 => format!("rename({}, {})", read_guest_string(memory, a0, 128), read_guest_string(memory, a1, 128)),
        83 => format!("mkdir({}, {:#o})", read_guest_string(memory, a0, 128), a1),
        84 => format!("rmdir({})", read_guest_string(memory, a0, 128)),
        85 => format!("creat({}, {:#o})", read_guest_string(memory, a0, 128), a1),
        86 => format!("link({}, {})", read_guest_string(memory, a0, 128), read_guest_string(memory, a1, 128)),
        87 => format!("unlink({})", read_guest_string(memory, a0, 128)),
        88 => format!("symlink({}, {})", read_guest_string(memory, a0, 128), read_guest_string(memory, a1, 128)),
        89 => format!("readlink({}, {:#x}, {:#x})", read_guest_string(memory, a0, 128), a1, a2),
        90 => format!("chmod({}, {:#o})", read_guest_string(memory, a0, 128), a1),
        95 => format!("umask({:#o})", a0),
        96 => format!("gettimeofday({:#x}, {:#x})", a0, a1),
        97 => format!("getrlimit({}, {:#x})", format_rlimit_resource(a0), a1),
        99 => format!("sysinfo({:#x})", a0),
        102 => "getuid()".into(),
        104 => "getgid()".into(),
        107 => "geteuid()".into(),
        108 => "getegid()".into(),
        110 => "getppid()".into(),
        131 => format!("sigaltstack({:#x}, {:#x})", a0, a1),
        137 => format!("statfs({}, {:#x})", read_guest_string(memory, a0, 128), a1),
        138 => format!("fstatfs({}, {:#x})", format_fd(a0), a1),
        157 => format!("prctl({}, {:#x})", format_prctl_op(a0), a1),
        158 => format!("arch_prctl({}, {:#x})", format_arch_prctl_code(a0), a1),
        160 => format!("setrlimit({}, {:#x})", format_rlimit_resource(a0), a1),
        161 => format!("chroot({})", read_guest_string(memory, a0, 128)),
        186 => "gettid()".into(),
        200 => format!("tkill({:#x}, {})", a0, format_signal(a1)),
        201 => format!("time({:#x})", a0),
        202 => format!("futex({:#x}, {}, {:#x})", a0, format_futex_op(a1), a2),
        213 => format!("epoll_create({:#x})", a0),
        217 => format!("getdents64({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        218 => format!("set_tid_address({:#x})", a0),
        228 => format!("clock_gettime({}, {:#x})", format_clock_id(a0), a1),
        229 => format!("clock_getres({}, {:#x})", format_clock_id(a0), a1),
        231 => format!("exit_group({:#x})", a0),
        232 => format!("epoll_wait({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3),
        233 => format!("epoll_ctl({}, {}, {}, {:#x})", format_fd(a0), format_epoll_op(a1), format_fd(a2), a3),
        234 => format!("tgkill({:#x}, {:#x}, {})", a0, a1, format_signal(a2)),
        257 => format!("openat({}, {}, {}, {:#o})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_open_flags(a2), a3),
        258 => format!("mkdirat({}, {}, {:#o})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2),
        262 => format!("newfstatat({}, {}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3),
        263 => format!("unlinkat({}, {}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2),
        264 => format!("renameat({}, {}, {}, {})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_at_fd(a2), read_guest_string(memory, a3, 128)),
        267 => format!("readlinkat({}, {}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3),
        269 => format!("faccessat({}, {}, {})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_access_mode(a2)),
        273 => format!("set_robust_list({:#x}, {:#x})", a0, a1),
        288 => format!("accept4({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, a3),
        291 => format!("epoll_create1({:#x})", a0),
        292 => format!("dup3({}, {}, {:#x})", format_fd(a0), a1, a2),
        293 => format!("pipe2({:#x}, {:#x})", a0, a1),
        302 => format!("prlimit64({}, {}, {:#x}, {:#x})", a0, format_rlimit_resource(a1), a2, a3),
        318 => format!("getrandom({:#x}, {:#x}, {})", a0, a1, format_getrandom_flags(a2)),
        319 => format!("memfd_create({}, {:#x})", read_guest_string(memory, a0, 128), a1),
        332 => format!("statx({}, {}, {:#x}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3, a4),
        435 => format!("clone3({:#x}, {:#x})", a0, a1),
        439 => format!("faccessat2({}, {}, {}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_access_mode(a2), a3),
        _ => format!("{}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
                      name, a0, a1, a2, a3, a4, a5),
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  i386 syscall name table
// ═══════════════════════════════════════════════════════════════════════════

/// i386 Linux syscall number → name.
pub fn syscall_name_32(nr: u64) -> &'static str {
    match nr {
        1 => "exit", 2 => "fork", 3 => "read", 4 => "write",
        5 => "open", 6 => "close", 10 => "unlink", 11 => "execve",
        12 => "chdir", 13 => "time", 15 => "chmod", 19 => "lseek",
        20 => "getpid", 24 => "getuid", 33 => "access", 36 => "sync",
        37 => "kill", 39 => "mkdir", 40 => "rmdir", 41 => "dup",
        42 => "pipe", 45 => "brk", 47 => "getgid", 49 => "geteuid",
        50 => "getegid", 54 => "ioctl", 55 => "fcntl", 60 => "umask",
        63 => "dup2", 64 => "getppid", 65 => "getpgrp", 66 => "setsid",
        78 => "gettimeofday", 85 => "readlink", 90 => "mmap",
        91 => "munmap", 96 => "getpriority", 102 => "socketcall",
        108 => "fstat", 114 => "wait4", 116 => "sysinfo",
        120 => "clone", 122 => "uname", 125 => "mprotect",
        140 => "_llseek", 142 => "_newselect", 145 => "readv",
        146 => "writev", 162 => "nanosleep", 168 => "poll",
        174 => "rt_sigaction", 175 => "rt_sigprocmask",
        180 => "pread64", 181 => "pwrite64",
        183 => "getcwd", 191 => "ugetrlimit", 192 => "mmap2",
        195 => "stat64", 196 => "lstat64", 197 => "fstat64",
        199 => "getuid32", 200 => "getgid32", 201 => "geteuid32",
        202 => "getegid32", 207 => "fchown32", 208 => "setresuid32",
        209 => "getresuid32", 210 => "setresgid32", 211 => "getresgid32",
        220 => "getdents64", 221 => "fcntl64", 224 => "gettid",
        240 => "futex", 241 => "sched_setaffinity",
        242 => "sched_getaffinity", 243 => "set_thread_area",
        252 => "exit_group", 258 => "set_tid_address",
        265 => "clock_gettime", 266 => "clock_getres",
        268 => "statfs64", 270 => "fadvise64_64",
        295 => "openat", 296 => "mkdirat", 298 => "fchownat",
        300 => "fstatat64", 301 => "unlinkat", 305 => "readlinkat",
        307 => "faccessat", 308 => "pselect6", 309 => "ppoll",
        310 => "unshare", 311 => "set_robust_list", 328 => "eventfd",
        340 => "prlimit64", 354 => "rseq", 355 => "getrandom",
        359 => "socket", 360 => "socketpair", 361 => "bind",
        362 => "connect", 363 => "listen", 364 => "accept4",
        365 => "getsockopt", 366 => "setsockopt", 367 => "getsockname",
        368 => "getpeername", 369 => "sendto", 370 => "sendmsg",
        371 => "recvfrom", 372 => "recvmsg", 373 => "shutdown",
        383 => "statx", 384 => "clock_gettime64", 386 => "rseq",
        439 => "faccessat2",
        _ => "unknown",
    }
}

/// Format an i386 syscall call site like strace.
pub fn format_syscall_entry_32(
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    memory: &Memory,
) -> String {
    let name = syscall_name_32(nr);
    match nr {
        1 => format!("exit({:#x})", a0),
        3 => format!("read({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        4 => format!("write({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        5 => format!("open({}, {}, {:#o})", read_guest_string(memory, a0, 128), format_open_flags(a1), a2),
        6 => format!("close({})", format_fd(a0)),
        10 => format!("unlink({})", read_guest_string(memory, a0, 128)),
        11 => format!("execve({}, {:#x}, {:#x})", read_guest_string(memory, a0, 128), a1, a2),
        12 => format!("chdir({})", read_guest_string(memory, a0, 128)),
        15 => format!("chmod({}, {:#o})", read_guest_string(memory, a0, 128), a1),
        19 => format!("lseek({}, {:#x}, {})", format_fd(a0), a1, format_lseek_whence(a2)),
        20 => "getpid()".into(),
        33 => format!("access({}, {})", read_guest_string(memory, a0, 128), format_access_mode(a1)),
        37 => format!("kill({:#x}, {})", a0, format_signal(a1)),
        39 => format!("mkdir({}, {:#o})", read_guest_string(memory, a0, 128), a1),
        40 => format!("rmdir({})", read_guest_string(memory, a0, 128)),
        41 => format!("dup({})", format_fd(a0)),
        42 => format!("pipe({:#x})", a0),
        45 => format!("brk({:#x})", a0),
        54 => format!("ioctl({}, {}, {:#x})", format_fd(a0), format_ioctl_cmd(a1), a2),
        55 => format!("fcntl({}, {}, {:#x})", format_fd(a0), format_fcntl_cmd(a1), a2),
        60 => format!("umask({:#o})", a0),
        63 => format!("dup2({}, {:#x})", format_fd(a0), a1),
        64 => "getppid()".into(),
        66 => "setsid()".into(),
        78 => format!("gettimeofday({:#x}, {:#x})", a0, a1),
        85 => format!("readlink({}, {:#x}, {})", read_guest_string(memory, a0, 128), a1, a2),
        90 => format!("mmap({:#x}, {:#x}, {}, {}, {:#x}, {:#x})",
                        a0, a1, format_prot(a2), format_mmap_flags(a3), a4, a5),
        91 => format!("munmap({:#x}, {:#x})", a0, a1),
        102 => {
            let call_name = match a0 {
                1 => "socket", 2 => "bind", 3 => "connect", 4 => "listen",
                5 => "accept", 6 => "getsockname", 7 => "getpeername",
                9 => "send", 10 => "recv", 11 => "sendto", 12 => "recvfrom",
                13 => "shutdown", 14 => "setsockopt", 15 => "getsockopt",
                _ => "?",
            };
            format!("socketcall({}, {:#x}) [{}]", a0, a1, call_name)
        }
        108 => format!("fstat({}, {:#x})", format_fd(a0), a1),
        116 => format!("sysinfo({:#x})", a0),
        120 => format!("clone({})", format_clone_flags(a0)),
        122 => format!("uname({:#x})", a0),
        125 => format!("mprotect({:#x}, {:#x}, {})", a0, a1, format_prot(a2)),
        145 => format!("readv({}, {:#x}, {})", format_fd(a0), a1, a2),
        146 => format!("writev({}, {:#x}, {})", format_fd(a0), a1, a2),
        162 => format!("nanosleep({:#x}, {:#x})", a0, a1),
        174 => format!("rt_sigaction({}, {:#x}, {:#x})", format_signal(a0), a1, a2),
        175 => format!("rt_sigprocmask({}, {:#x}, {:#x})", format_sigprocmask_how(a0), a1, a2),
        180 => format!("pread64({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, (a4 << 32) | a3),
        181 => format!("pwrite64({}, {:#x}, {:#x}, {:#x})", format_fd(a0), a1, a2, (a4 << 32) | a3),
        183 => format!("getcwd({:#x}, {:#x})", a0, a1),
        191 => format!("ugetrlimit({}, {:#x})", format_rlimit_resource(a0), a1),
        192 => format!("mmap2({:#x}, {:#x}, {}, {}, {:#x}, {:#x})",
                        a0, a1, format_prot(a2), format_mmap_flags(a3), a4, a5),
        195 | 196 => format!("{}({}, {:#x})", name, read_guest_string(memory, a0, 128), a1),
        197 => format!("fstat64({}, {:#x})", format_fd(a0), a1),
        199 => "getuid32()".into(),
        200 => "getgid32()".into(),
        201 => "geteuid32()".into(),
        202 => "getegid32()".into(),
        220 => format!("getdents64({}, {:#x}, {:#x})", format_fd(a0), a1, a2),
        221 => format!("fcntl64({}, {}, {:#x})", format_fd(a0), format_fcntl_cmd(a1), a2),
        224 => "gettid()".into(),
        240 => format!("futex({:#x}, {}, {})", a0, format_futex_op(a1), a2),
        243 => format!("set_thread_area({:#x})", a0),
        252 => format!("exit_group({:#x})", a0),
        258 => format!("set_tid_address({:#x})", a0),
        265 | 384 => format!("clock_gettime({}, {:#x})", format_clock_id(a0), a1),
        266 => format!("clock_getres({}, {:#x})", format_clock_id(a0), a1),
        295 => format!("openat({}, {}, {}, {:#o})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_open_flags(a2), a3),
        296 => format!("mkdirat({}, {}, {:#o})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2),
        300 => format!("fstatat64({}, {}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3),
        301 => format!("unlinkat({}, {}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2),
        305 => format!("readlinkat({}, {}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3),
        307 => format!("faccessat({}, {}, {})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_access_mode(a2)),
        311 => format!("set_robust_list({:#x}, {:#x})", a0, a1),
        340 => format!("prlimit64({}, {}, {:#x}, {:#x})", a0, format_rlimit_resource(a1), a2, a3),
        355 => format!("getrandom({:#x}, {:#x}, {})", a0, a1, format_getrandom_flags(a2)),
        383 => format!("statx({}, {}, {:#x}, {:#x}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), a2, a3, a4),
        439 => format!("faccessat2({}, {}, {}, {:#x})", format_at_fd(a0), read_guest_string(memory, a1, 128), format_access_mode(a2), a3),
        _ => format!("{}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
                      name, a0, a1, a2, a3, a4, a5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::linux::test_support::{
        set_args_32, set_args_64, set_args_arm64, setup_32, setup_64, setup_arm64, write_cstr,
        DATA_BASE, STACK_TOP,
    };
    use binb_x86::cpu::reg;

    #[test]
    fn exit_and_exit_group() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 60, 42, 0, 0, 0, 0, 0);
        assert!(matches!(
            handler.handle(&mut cpu, &mut mem).unwrap(),
            SyscallAction::Exit(42)
        ));
        assert_eq!(handler.exit_code, Some(42));

        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 231, 0, 0, 0, 0, 0, 0);
        assert!(matches!(
            handler.handle(&mut cpu, &mut mem).unwrap(),
            SyscallAction::Exit(0)
        ));
    }

    #[test]
    fn identity_getters() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        for nr in [39u64, 186, 102, 104, 107, 108, 111, 121, 124] {
            set_args_64(&mut cpu, nr, 0, 0, 0, 0, 0, 0);
            handler.handle(&mut cpu, &mut mem).unwrap();
            assert_eq!(cpu.gpr[reg::RAX], 1000, "nr {nr}");
        }
        set_args_64(&mut cpu, 110, 0, 0, 0, 0, 0, 0); // getppid
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 1);
        set_args_64(&mut cpu, 218, DATA_BASE, 0, 0, 0, 0, 0); // set_tid_address
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 1000);
    }

    #[test]
    fn futex_and_rseq() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        mem.write_u32(DATA_BASE, 0).unwrap();
        set_args_64(&mut cpu, 202, DATA_BASE, 0, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        set_args_64(&mut cpu, 334, DATA_BASE, 32, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 0);
    }

    #[test]
    fn i386_exit_identity_read_write() {
        let (mut cpu, mut mem, mut handler) = setup_32();
        set_args_32(&mut cpu, 1, 7, 0, 0, 0, 0, 0);
        assert!(matches!(
            handler.handle(&mut cpu, &mut mem).unwrap(),
            SyscallAction::Exit(7)
        ));

        let (mut cpu, mut mem, mut handler) = setup_32();
        for nr in [20u64, 199, 200] {
            set_args_32(&mut cpu, nr, 0, 0, 0, 0, 0, 0);
            handler.handle(&mut cpu, &mut mem).unwrap();
            assert_eq!(cpu.gpr[reg::RAX] & 0xFFFF_FFFF, 1000);
        }
        handler.stdin_data = b"x".to_vec();
        set_args_32(&mut cpu, 3, 0, DATA_BASE, 2, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX] & 0xFFFF_FFFF, 1);
        mem.write_u8(DATA_BASE, b'y').unwrap();
        set_args_32(&mut cpu, 4, 1, DATA_BASE, 1, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX] & 0xFFFF_FFFF, 1);
    }

    #[test]
    fn arm64_write_exit_brk_uname_openat() {
        let (mut cpu, mut mem, mut handler) = setup_arm64();
        write_cstr(&mut mem, DATA_BASE, "ok");
        set_args_arm64(&mut cpu, 64, 1, DATA_BASE, 2, 0, 0, 0);
        handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.x[0], 2);
        assert_eq!(&handler.stdout, b"ok");

        set_args_arm64(&mut cpu, 214, 0, 0, 0, 0, 0, 0);
        handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        assert!(cpu.x[0] >= 0x10000);

        set_args_arm64(&mut cpu, 160, DATA_BASE + 64, 0, 0, 0, 0, 0);
        handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.x[0], 0);

        handler.vfs.add_file("/a", b"1".to_vec());
        write_cstr(&mut mem, DATA_BASE, "/a");
        set_args_arm64(&mut cpu, 56, u64::MAX, DATA_BASE, 0, 0, 0, 0);
        handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        assert!(cpu.x[0] as i64 >= 0);

        set_args_arm64(&mut cpu, 93, 3, 0, 0, 0, 0, 0);
        assert!(matches!(
            handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap(),
            SyscallAction::Exit(3)
        ));
    }

    #[test]
    fn all_x86_64_dispatched_numbers_smoke() {
        const NRS: &[u64] = &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 24,
            25, 28, 32, 33, 35, 37, 38, 39, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54,
            55, 56, 57, 58, 59, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85,
            86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105,
            106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122,
            123, 124, 125, 126, 131, 135, 137, 138, 155, 157, 158, 160, 161, 162, 186, 200, 201,
            202, 203, 204, 213, 217, 218, 228, 229, 230, 232, 233, 234, 257, 258, 260, 261, 262,
            263, 264, 265, 266, 267, 268, 269, 270, 271, 272, 273, 274, 275, 276, 278, 281, 284,
            288, 289, 290, 291, 292, 293, 296, 302, 318, 319, 322, 332, 334, 435, 439,
        ];
        let (mut cpu, mut mem, mut handler) = setup_64();
        handler.vfs.add_file("/smoke", b"data".to_vec());
        write_cstr(&mut mem, DATA_BASE, "/smoke");
        handler.stdin_data = b"stdin".to_vec();
        for &nr in NRS {
            let (a0, a1, a2, a3, a4, a5) = match nr {
                0 => (0, DATA_BASE + 0x100, 4, 0, 0, 0),
                19 => (0, DATA_BASE + 0x100, 0, 0, 0, 0),
                1 | 18 | 20 => (1, DATA_BASE, 0, 0, 0, 0),
                2 | 4 | 6 | 21 | 80 | 85 | 89 => (DATA_BASE, DATA_BASE + 0x200, 0, 0, 0, 0),
                5 | 16 | 72 | 78 | 217 => (0, DATA_BASE, 256, 0, 0, 0),
                9 => (0, 4096, 3, 0x22, u64::MAX, 0),
                10 | 11 | 25 => (handler.next_mmap.saturating_sub(0x1000), 4096, 4096, 0, 0, 0),
                12 => (0, 0, 0, 0, 0, 0),
                22 | 293 => (DATA_BASE + 0x300, 0, 0, 0, 0, 0),
                32 | 33 | 292 => (1, 20, 0, 0, 0, 0),
                41 => (2, 1, 0, 0, 0, 0),
                63 | 99 | 137 | 138 | 96 | 97 | 98 | 201 | 228 | 229 | 79 | 158 | 202 | 284
                | 319 | 334 => (DATA_BASE, DATA_BASE + 0x100, 0, 0, 0, 0),
                117 | 119 => (DATA_BASE, DATA_BASE + 8, DATA_BASE + 16, 0, 0, 0),
                204 => (0, 8, DATA_BASE, 0, 0, 0),
                302 => (0, 0, 0, DATA_BASE, 0, 0),
                318 => (DATA_BASE, 8, 0, 0, 0, 0),
                332 => (u64::MAX, DATA_BASE, 0, 0, DATA_BASE + 0x200, 0),
                257 | 262 | 267 | 269 | 439 => {
                    (u64::MAX, DATA_BASE, DATA_BASE + 0x200, 64, DATA_BASE + 0x280, 0)
                }
                59 | 322 => (DATA_BASE, 0, 0, 0, 0, 0),
                435 => (DATA_BASE + 0x600, 88, 0, 0, 0, 0),
                _ => (0, DATA_BASE, 0, 0, 0, 0),
            };
            set_args_64(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
            let action = handler
                .handle(&mut cpu, &mut mem)
                .unwrap_or_else(|e| panic!("nr {nr}: {e}"));
            assert!(
                matches!(
                    action,
                    SyscallAction::Continue
                        | SyscallAction::NeedsStdin(_)
                        | SyscallAction::Blocked
                        | SyscallAction::Fork { .. }
                        | SyscallAction::SpawnThread { .. }
                        | SyscallAction::Execve { .. }
                        | SyscallAction::Wait { .. }
                ),
                "nr {nr} => {action:?}"
            );
        }
        for nr in [60u64, 231] {
            let (mut cpu, mut mem, mut handler) = setup_64();
            set_args_64(&mut cpu, nr, 9, 0, 0, 0, 0, 0);
            assert!(matches!(
                handler.handle(&mut cpu, &mut mem).unwrap(),
                SyscallAction::Exit(9)
            ));
        }
    }

    #[test]
    fn unknown_x86_64_returns_enosys() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 9999, 0, 0, 0, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX] as i64, -38);
    }

    #[test]
    fn all_arm64_dispatched_numbers_smoke() {
        const NRS: &[u64] = &[
            17, 23, 24, 25, 29, 46, 48, 56, 57, 62, 63, 64, 65, 66, 78, 79, 80, 96, 98, 99, 113,
            124, 131, 134, 135, 160, 169, 172, 174, 175, 176, 177, 178, 198, 199, 200, 201, 202,
            203, 204, 205, 206, 207, 208, 209, 210, 211, 214, 215, 222, 226, 233, 242, 261, 278,
        ];
        let (mut cpu, mut mem, mut handler) = setup_arm64();
        handler.vfs.add_file("/smoke", b"data".to_vec());
        write_cstr(&mut mem, DATA_BASE, "/smoke");
        handler.stdin_data = b"stdin".to_vec();
        for &nr in NRS {
            let (a0, a1, a2, a3, a4, a5) = match nr {
                17 => (DATA_BASE, 256, 0, 0, 0, 0),
                63 => (0, DATA_BASE + 0x100, 4, 0, 0, 0),
                64 | 66 => (1, DATA_BASE, 0, 0, 0, 0),
                65 => (0, DATA_BASE + 0x100, 0, 0, 0, 0),
                56 | 48 | 78 | 79 => (u64::MAX, DATA_BASE, DATA_BASE + 0x200, 64, 0, 0),
                222 => (0, 4096, 3, 0x22, u64::MAX, 0),
                214 => (0, 0, 0, 0, 0, 0),
                160 | 169 | 113 | 261 | 29 | 80 => (DATA_BASE, DATA_BASE + 0x100, 0, 0, 0, 0),
                278 => (DATA_BASE, 8, 0, 0, 0, 0),
                198 => (2, 1, 0, 0, 0, 0),
                96 => (DATA_BASE, 0, 0, 0, 0, 0),
                _ => (0, DATA_BASE, 0, 0, 0, 0),
            };
            set_args_arm64(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
            let action = handler
                .handle_arm64_cpu(&mut cpu, &mut mem)
                .unwrap_or_else(|e| panic!("arm64 nr {nr}: {e}"));
            assert!(
                matches!(
                    action,
                    SyscallAction::Continue
                        | SyscallAction::NeedsStdin(_)
                        | SyscallAction::Blocked
                        | SyscallAction::Fork { .. }
                        | SyscallAction::SpawnThread { .. }
                        | SyscallAction::Execve { .. }
                        | SyscallAction::Wait { .. }
                ),
                "arm64 nr {nr} => {action:?}"
            );
        }
        for nr in [93u64, 94] {
            let (mut cpu, mut mem, mut handler) = setup_arm64();
            set_args_arm64(&mut cpu, nr, 5, 0, 0, 0, 0, 0);
            assert!(matches!(
                handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap(),
                SyscallAction::Exit(5)
            ));
        }
    }

    #[test]
    fn rt_sigaction_and_deliver_fault_runs_handler() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        let handler_addr = DATA_BASE + 0x200;
        // struct sigaction at DATA_BASE: handler, flags=0, restorer=0, mask=0
        mem.write_u64(DATA_BASE, handler_addr).unwrap();
        mem.write_u64(DATA_BASE + 8, 0).unwrap();
        mem.write_u64(DATA_BASE + 16, 0).unwrap();
        mem.write_u64(DATA_BASE + 24, 0).unwrap();
        // rt_sigaction(SIGSEGV=11, act, NULL, 8)
        set_args_64(&mut cpu, 13, 11, DATA_BASE, 0, 8, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 0);

        cpu.rip = DATA_BASE;
        cpu.gpr[reg::RSP] = STACK_TOP;
        let r = handler.deliver_fault_x86(&mut cpu, &mut mem, 11).unwrap();
        assert_eq!(r, DeliverResult::Handled);
        assert_eq!(cpu.rip, handler_addr);
        assert_eq!(cpu.gpr[reg::RDI], 11);
    }

    #[test]
    fn futex_wake_unblocks_waiter_thread() {
        let mut table = ThreadTable::new_main(1000);
        let child = table.alloc_tid();
        table.threads.push(Thread::new(child, 1000));
        let idx = table.find_tid(child).unwrap();
        table.threads[idx].state = ThreadState::BlockedFutex {
            uaddr: 0x1000,
            val: 1,
        };
        table.futex_waiters.push(crate::process::thread::FutexWaiter {
            tid: child,
            uaddr: 0x1000,
        });
        assert_eq!(table.wake_futex(0x1000, 1), 1);
        assert!(table.threads[idx].is_runnable());
    }

    #[test]
    fn poll_stdout_writable() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        // one pollfd: fd=1, events=POLLOUT
        mem.write_u32(DATA_BASE, 1).unwrap();
        mem.write_u16(DATA_BASE + 4, 0x0004).unwrap(); // POLLOUT
        mem.write_u16(DATA_BASE + 6, 0).unwrap();
        set_args_64(&mut cpu, 7, DATA_BASE, 1, 0, 0, 0, 0); // poll, timeout 0
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 1);
        assert_eq!(mem.read_u16(DATA_BASE + 6).unwrap(), 0x0004);
    }

    #[test]
    fn epoll_create_ctl_wait_mvp() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 291, 0, 0, 0, 0, 0, 0); // epoll_create1
        handler.handle(&mut cpu, &mut mem).unwrap();
        let epfd = cpu.gpr[reg::RAX] as u32;
        assert!(epfd >= 0x9000);
        // epoll_event { events=EPOLLOUT, data=0x42 }
        mem.write_u32(DATA_BASE, 0x004).unwrap();
        mem.write_u64(DATA_BASE + 4, 0x42).unwrap();
        set_args_64(&mut cpu, 233, epfd as u64, 1, 1, DATA_BASE, 0, 0); // ctl ADD fd=1
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 0);
        set_args_64(&mut cpu, 232, epfd as u64, DATA_BASE + 0x100, 4, 0, 0, 0);
        handler.handle(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.gpr[reg::RAX], 1);
    }

    #[test]
    fn fork_action_allocates_child_pid() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 57, 0, 0, 0, 0, 0, 0);
        let action = handler.handle(&mut cpu, &mut mem).unwrap();
        match action {
            SyscallAction::Fork { child_pid } => {
                assert_eq!(child_pid, 1001);
                assert_eq!(cpu.gpr[reg::RAX], 1001);
            }
            other => panic!("expected Fork, got {other:?}"),
        }
    }

    #[test]
    fn wait4_returns_wait_action() {
        let (mut cpu, mut mem, mut handler) = setup_64();
        set_args_64(&mut cpu, 61, 0xFFFF_FFFF_FFFF_FFFF, DATA_BASE, 0, 0, 0, 0); // pid=-1
        let action = handler.handle(&mut cpu, &mut mem).unwrap();
        match action {
            SyscallAction::Wait {
                pid,
                options,
                status_ptr,
            } => {
                assert_eq!(pid, -1);
                assert_eq!(options, 0);
                assert_eq!(status_ptr, DATA_BASE);
            }
            other => panic!("expected Wait, got {other:?}"),
        }
    }

    #[test]
    fn clone_thread_returns_spawn_thread() {
        use super::thread::clone_flags::*;
        let (mut cpu, mut mem, mut handler) = setup_64();
        let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS;
        let stack = STACK_TOP - 0x1000;
        let tls = DATA_BASE + 0x400;
        // x86-64 clone(flags, stack, parent_tid, child_tid, tls)
        set_args_64(&mut cpu, 56, flags, stack, 0, 0, tls, 0);
        let before = handler.threads.threads.len();
        let action = handler.handle(&mut cpu, &mut mem).unwrap();
        match action {
            SyscallAction::SpawnThread {
                child_tid,
                child_stack,
                child_tls,
                ..
            } => {
                assert!(child_tid > 1000);
                assert_eq!(child_stack, stack);
                assert_eq!(child_tls, Some(tls));
                assert_eq!(cpu.gpr[reg::RAX], child_tid as u64);
                assert_eq!(handler.threads.threads.len(), before + 1);
            }
            other => panic!("expected SpawnThread, got {other:?}"),
        }
    }

    #[test]
    fn arm64_clone_uses_tls_and_child_tid_args() {
        use super::thread::clone_flags::*;
        let (mut cpu, mut mem, mut handler) = setup_arm64();
        let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
            | CLONE_SETTLS
            | CLONE_CHILD_SETTID;
        let stack = 0x7fff_0000u64;
        let parent_tid = DATA_BASE;
        let tls = DATA_BASE + 0x80;
        let child_tid_addr = DATA_BASE + 0x100;
        mem.write_u32(parent_tid, 0).unwrap();
        mem.write_u32(child_tid_addr, 0).unwrap();
        // aarch64: clone(flags, stack, parent_tid, tls, child_tid)
        set_args_arm64(&mut cpu, 220, flags, stack, parent_tid, tls, child_tid_addr, 0);
        let action = handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        match action {
            SyscallAction::SpawnThread {
                child_tid,
                child_stack,
                child_tls,
                ..
            } => {
                assert_eq!(child_stack, stack);
                assert_eq!(child_tls, Some(tls));
                assert_eq!(cpu.x[0], child_tid as u64);
                assert_eq!(mem.read_u32(child_tid_addr).unwrap(), child_tid);
            }
            other => panic!("expected SpawnThread, got {other:?}"),
        }
    }

    #[test]
    fn arm64_wait4_returns_wait_action() {
        let (mut cpu, mut mem, mut handler) = setup_arm64();
        set_args_arm64(&mut cpu, 260, 42, DATA_BASE, 1, 0, 0, 0); // WNOHANG
        let action = handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap();
        match action {
            SyscallAction::Wait {
                pid,
                options,
                status_ptr,
            } => {
                assert_eq!(pid, 42);
                assert_eq!(options, 1);
                assert_eq!(status_ptr, DATA_BASE);
            }
            other => panic!("expected Wait, got {other:?}"),
        }
    }

    #[test]
    fn fork_os_state_isolates_pid_and_threads() {
        let (_cpu, _mem, mut handler) = setup_64();
        handler.stdout.extend_from_slice(b"parent-out");
        handler.cwd = "/tmp".into();
        let child = handler.fork_os_state(4242);
        assert_eq!(child.pid, 4242);
        assert_eq!(child.threads.threads.len(), 1);
        assert_eq!(child.threads.current().tid, 4242);
        assert_eq!(child.cwd, "/tmp");
        assert_eq!(child.stdout, b"parent-out");
        // Parent unchanged.
        assert_eq!(handler.pid, 1000);
        assert_eq!(handler.threads.current().tid, 1000);
    }

    /// Numbers claimed `real`/`mvp` in `SYSCALLS.md` must not hit the generic ENOSYS arm.
    #[test]
    fn syscall_coverage_matrix_consistency() {
        // Keep in sync with crates/binb-linux/SYSCALLS.md (x86-64 real/mvp rows).
        const X64_MVP_REAL: &[u64] = &[
            0, 1, 2, 3, 7, 9, 12, 13, 14, 15, 23, 39, 56, 57, 58, 59, 60, 61, 63, 131, 186, 202,
            213, 218, 231, 232, 233, 270, 271, 273, 274, 281, 291, 322, 435,
        ];
        let (mut cpu, mut mem, mut handler) = setup_64();
        handler.vfs.add_file("/smoke", b"x".to_vec());
        write_cstr(&mut mem, DATA_BASE, "/smoke");
        handler.stdin_data = b"hi".to_vec();
        for &nr in X64_MVP_REAL {
            if nr == 60 || nr == 231 {
                continue; // exit — tested elsewhere
            }
            let (a0, a1, a2, a3, a4, a5) = match nr {
                0 => (0, DATA_BASE + 0x100, 2, 0, 0, 0),
                1 => (1, DATA_BASE, 1, 0, 0, 0),
                2 => (DATA_BASE, 0, 0, 0, 0, 0),
                7 | 271 => (DATA_BASE + 0x80, 0, 0, 0, 0, 0),
                9 => (0, 4096, 3, 0x22, u64::MAX, 0),
                13 | 14 => (10, 0, 0, 8, 0, 0),
                15 => (0, 0, 0, 0, 0, 0),
                59 | 322 => (DATA_BASE, 0, 0, 0, 0, 0),
                202 => (DATA_BASE, 1, 0, 0, 0, 0), // WAKE
                232 | 281 => (0x9000, DATA_BASE, 1, 0, 0, 0),
                233 => (0x9000, 1, 1, DATA_BASE, 0, 0),
                435 => (DATA_BASE + 0x600, 88, 0, 0, 0, 0),
                _ => (0, DATA_BASE, 0, 0, 0, 0),
            };
            set_args_64(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
            match handler.handle(&mut cpu, &mut mem) {
                Ok(action) => {
                    let ret = cpu.gpr[reg::RAX] as i64;
                    let hit_enosys = matches!(action, SyscallAction::Continue) && ret == -38;
                    assert!(
                        !hit_enosys,
                        "x86-64 nr {nr} claimed real/mvp in SYSCALLS.md but still returns ENOSYS"
                    );
                }
                Err(_) => {
                    // Implemented path faulted on bad args — still not the generic ENOSYS arm.
                }
            }
        }
    }
}
