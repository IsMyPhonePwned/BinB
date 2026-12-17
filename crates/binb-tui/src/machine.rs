//! Guest machine: arch backend, memory map, one-instruction step, Linux process model.

use binb_elf::{load_elf, setup_stack, ElfArch, ElfInfo, GuestFs};
use binb_linux::{
    format_syscall_entry_32, format_syscall_entry_64, format_syscall_entry_arm64,
    format_syscall_line_32, format_syscall_line_64, format_syscall_line_arm64, Abi, SyscallAction,
    SyscallHandler, ThreadState, VirtualFs, HEAP_BASE, HEAP_SIZE,
};
use binb_mem::{Memory, Perms};
use binb_trace::{AccessMark, TraceRecorder};
use binb_x86::cpu::{reg as x86reg, AF, CF, DF, OF, PF, SF, ZF};
use binb_x86::iced_x86::{FlowControl, Formatter, IntelFormatter};
use binb_x86::{decode_at, step as step_x86, Cpu as X86Cpu, Mode as X86Mode};

use crate::arch::Arch;
use crate::sched::{self, ParkedProc, ThreadCpu};

pub const CODE_BASE: u64 = 0x1000_0000;
pub const STACK_TOP: u64 = 0x7FFF_0000;
pub const STACK_SIZE: u64 = 0x10_000;
const MSG: &[u8] = b"Hello from shellcode!\n";
const MAX_REGS: usize = 32;

/// How to map and start a shellcode blob.
#[derive(Debug, Clone)]
pub struct MachineOptions {
    pub entry_offset: u64,
    /// Map the code image RWX (self-modifying / staged shellcode).
    pub rwx: bool,
    /// Extra padding mapped after the blob (bytes, page-aligned up).
    pub pad: u64,
    pub source: String,
}

impl Default for MachineOptions {
    fn default() -> Self {
        Self {
            entry_offset: 0,
            rwx: false,
            pad: 0x1000,
            source: "<demo>".into(),
        }
    }
}

/// Options when loading a Linux ELF into the TUI machine.
#[derive(Debug, Clone)]
pub struct ElfLoadOptions {
    pub source: String,
    pub args: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub sysroot: Option<String>,
}

impl Default for ElfLoadOptions {
    fn default() -> Self {
        Self {
            source: "<elf>".into(),
            args: vec![b"program".to_vec()],
            env: Vec::new(),
            sysroot: None,
        }
    }
}

struct VfsGuest<'a>(&'a VirtualFs);
impl GuestFs for VfsGuest<'_> {
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self.0.read_file(path)
    }
}

fn arch_from_elf(arch: ElfArch) -> Arch {
    match arch {
        ElfArch::X86_64 => Arch::X86_64,
        ElfArch::I386 => Arch::X86_32,
        ElfArch::Arm64 => Arch::Arm64,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    Running,
    Exited(u64),
    Signal(i32),
    /// Instruction budget exhausted (`run_until_stop` / tests).
    #[allow(dead_code)]
    Budget,
    /// Guest `read(0, …)` needs host input (`n` = requested max bytes).
    NeedsStdin(usize),
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub regs: [u64; MAX_REGS],
    pub n_regs: usize,
    pub flags: u64,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub icount: u64,
    pub text: String,
}

/// One decoded byte for coloured hex dumps.
#[derive(Debug, Clone, Copy)]
pub struct DumpByte {
    pub ok: bool,
    pub value: u8,
}

/// How a guest byte was touched in the timeless trace (for hex / stack tinting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemAccessTint {
    /// Written earlier in the trace (before the cursor entry).
    PriorWrite,
    /// Read by the instruction at the timeless cursor.
    Read,
    /// Written by the instruction at the timeless cursor.
    Write,
    /// Both read and written at the cursor (or prior write + current read).
    ReadWrite,
}

impl MemAccessTint {
    /// Merge two tints; cursor R/W wins over prior writes.
    pub fn merge(self, other: Self) -> Self {
        use MemAccessTint::*;
        match (self, other) {
            (ReadWrite, _) | (_, ReadWrite) => ReadWrite,
            (Read, Write) | (Write, Read) => ReadWrite,
            (PriorWrite, Read) | (Read, PriorWrite) => ReadWrite,
            (Write, _) | (_, Write) => Write,
            (Read, Read) => Read,
            (PriorWrite, PriorWrite) => PriorWrite,
        }
    }

    /// Convert a dense [`AccessMark`] byte from [`TraceRecorder::paint_access_window`].
    pub fn from_mark(mark: u8) -> Option<Self> {
        if mark == 0 {
            return None;
        }
        let read = mark & AccessMark::READ != 0;
        let write = mark & AccessMark::WRITE != 0;
        let prior = mark & AccessMark::PRIOR_WRITE != 0;
        Some(match (read, write, prior) {
            (true, true, _) | (true, false, true) => Self::ReadWrite,
            (true, false, false) => Self::Read,
            (false, true, _) => Self::Write,
            (false, false, true) => Self::PriorWrite,
            (false, false, false) => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    Next,
    Jump,
    Cond,
    Call,
    Ret,
    Interrupt,
    Other,
}

impl FlowKind {
    pub fn from_iced(fc: FlowControl) -> Self {
        match fc {
            FlowControl::Next => Self::Next,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Self::Jump,
            FlowControl::ConditionalBranch => Self::Cond,
            FlowControl::Call | FlowControl::IndirectCall => Self::Call,
            FlowControl::Return => Self::Ret,
            FlowControl::Interrupt => Self::Interrupt,
            _ => Self::Other,
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            Self::Next => "│",
            Self::Jump => "⟶",
            Self::Cond => "↛",
            Self::Call => "⤵",
            Self::Ret => "⤴",
            Self::Interrupt => "⚡",
            Self::Other => "·",
        }
    }

    pub fn col(self) -> char {
        match self {
            Self::Next => '|',
            Self::Jump => 'J',
            Self::Cond => '?',
            Self::Call => 'C',
            Self::Ret => 'R',
            Self::Interrupt => '!',
            Self::Other => '.',
        }
    }
}

/// One line of the disassembly window.
#[derive(Debug, Clone)]
pub struct DisasmLine {
    pub addr: u64,
    pub at_rip: bool,
    pub text: String,
    pub bytes: Vec<u8>,
    pub flow: FlowKind,
    pub branch_target: Option<u64>,
    pub is_branch_target: bool,
}

/// Annotated stack / memory word.
#[derive(Debug, Clone)]
pub struct MemWord {
    pub addr: u64,
    pub value: Option<u64>,
    pub label: String,
    pub note: String,
}

enum Backend {
    X86 {
        mode: X86Mode,
        cpu: X86Cpu,
        formatter: IntelFormatter,
    },
    Arm64 {
        cpu: binb_arm64::Cpu,
    },
}

/// CPU + memory checkpoint taken when timeless recording is enabled (for seek replay).
#[derive(Clone)]
struct TraceSnapshot {
    x86: Option<X86Cpu>,
    arm64: Option<binb_arm64::Cpu>,
    mem: Memory,
    stdin_pos: usize,
    halt: Halt,
}

pub struct Machine {
    pub arch: Arch,
    backend: Backend,
    pub mem: Memory,
    pub code_len: u64,
    /// Mapped size of the code image (blob + pad, page-aligned).
    pub code_mapped: u64,
    pub halt: Halt,
    pub log: Vec<LogEntry>,
    pub last: Snapshot,
    pub changed_regs: [bool; MAX_REGS],
    pub changed_flags: bool,
    pub last_insn: String,
    pub last_bytes: Vec<u8>,
    /// Recent retired instruction texts (newest last).
    pub insn_history: Vec<String>,
    /// Per-step register-churn scores for the Δregs sparkline (newest last).
    pub activity: Vec<u64>,
    /// Per-step guest data R/W scores for the Δmem sparkline (newest last).
    pub mem_activity: Vec<u64>,
    /// Original blob for reset / display.
    pub blob: Vec<u8>,
    pub options: MachineOptions,
    /// Linux process model (syscalls, VFS, stdout / brk / mmap).
    pub linux: SyscallHandler,
    /// Last completed syscall, strace-style (shown prominently in the TUI).
    pub last_syscall: Option<String>,
    /// Set when the guest image is a loaded ELF (enables the ELF view).
    pub elf: Option<ElfInfo>,
    /// True after [`Self::from_elf`] (drives reset / UI).
    is_elf_image: bool,
    /// Guest argv for ELF resets.
    elf_args: Vec<Vec<u8>>,
    /// Guest envp for ELF resets.
    elf_env: Vec<Vec<u8>>,
    /// Optional host sysroot mounted as guest `/` (dynamic ELF).
    pub sysroot: Option<String>,
    /// Timeless debugger ring buffer ([`binb_trace::TraceRecorder`]).
    pub trace: TraceRecorder,
    /// Checkpoint for seek-replay (taken when recording is first enabled).
    trace_snapshot: Option<TraceSnapshot>,
    /// Current local index while browsing the trace (`None` = live tip).
    pub trace_cursor: Option<usize>,
    /// Suppress log / trace side-effects while replaying for seek.
    trace_replaying: bool,
    /// CPU images for every thread in the active process (parallel to `linux.threads`).
    thread_cpus: Vec<ThreadCpu>,
    /// Forked processes that are not currently active.
    parked: Vec<ParkedProc>,
}

impl Machine {
    #[allow(dead_code)]
    pub fn new(arch: Arch, code: &[u8]) -> Self {
        Self::with_options(arch, code, MachineOptions::default())
    }

    pub fn with_options(arch: Arch, code: &[u8], options: MachineOptions) -> Self {
        let backend = match arch {
            Arch::X86_64 | Arch::X86_32 => {
                let mode = match arch {
                    Arch::X86_32 => X86Mode::Bits32,
                    _ => X86Mode::Bits64,
                };
                let mut formatter = IntelFormatter::new();
                formatter.options_mut().set_hex_prefix("0x");
                formatter.options_mut().set_hex_suffix("");
                formatter.options_mut().set_uppercase_hex(false);
                formatter.options_mut().set_space_after_operand_separator(true);
                Backend::X86 {
                    mode,
                    cpu: X86Cpu::new(mode),
                    formatter,
                }
            }
            Arch::Arm64 => Backend::Arm64 {
                cpu: binb_arm64::Cpu::new(binb_arm64::Mode::AArch64),
            },
        };

        let mut m = Self {
            arch,
            backend,
            mem: Memory::new(),
            code_len: code.len() as u64,
            code_mapped: 0,
            halt: Halt::Running,
            log: Vec::new(),
            last: Snapshot {
                regs: [0; MAX_REGS],
                n_regs: 0,
                flags: 0,
            },
            changed_regs: [false; MAX_REGS],
            changed_flags: false,
            last_insn: String::new(),
            last_bytes: Vec::new(),
            insn_history: Vec::new(),
            activity: Vec::new(),
            mem_activity: Vec::new(),
            blob: code.to_vec(),
            options,
            linux: fresh_linux(arch),
            last_syscall: None,
            elf: None,
            is_elf_image: false,
            elf_args: Vec::new(),
            elf_env: Vec::new(),
            sysroot: None,
            trace: TraceRecorder::new(64_000),
            trace_snapshot: None,
            trace_cursor: None,
            trace_replaying: false,
            thread_cpus: Vec::new(),
            parked: Vec::new(),
        };
        m.rebuild_from_blob();
        m
    }

    /// Load a Linux ELF (static or dynamic). Architecture is taken from the ELF header.
    pub fn from_elf(bytes: &[u8], opts: ElfLoadOptions) -> Result<Self, String> {
        let mut vfs = VirtualFs::new();
        if let Some(ref root) = opts.sysroot {
            vfs = VirtualFs::with_sysroot(root);
        }
        let mut probe = Memory::new();
        let info = load_elf(&mut probe, bytes, &VfsGuest(&vfs)).map_err(|e| e.to_string())?;
        let arch = arch_from_elf(info.arch);

        let backend = match arch {
            Arch::X86_64 | Arch::X86_32 => {
                let mode = match arch {
                    Arch::X86_32 => X86Mode::Bits32,
                    _ => X86Mode::Bits64,
                };
                let mut formatter = IntelFormatter::new();
                formatter.options_mut().set_hex_prefix("0x");
                formatter.options_mut().set_hex_suffix("");
                formatter.options_mut().set_uppercase_hex(false);
                formatter.options_mut().set_space_after_operand_separator(true);
                Backend::X86 {
                    mode,
                    cpu: X86Cpu::new(mode),
                    formatter,
                }
            }
            Arch::Arm64 => Backend::Arm64 {
                cpu: binb_arm64::Cpu::new(binb_arm64::Mode::AArch64),
            },
        };

        let mut m = Self {
            arch,
            backend,
            mem: Memory::new(),
            code_len: bytes.len() as u64,
            code_mapped: 0,
            halt: Halt::Running,
            log: Vec::new(),
            last: Snapshot {
                regs: [0; MAX_REGS],
                n_regs: 0,
                flags: 0,
            },
            changed_regs: [false; MAX_REGS],
            changed_flags: false,
            last_insn: String::new(),
            last_bytes: Vec::new(),
            insn_history: Vec::new(),
            activity: Vec::new(),
            mem_activity: Vec::new(),
            blob: bytes.to_vec(),
            options: MachineOptions {
                entry_offset: 0,
                rwx: false,
                pad: 0,
                source: opts.source,
            },
            linux: fresh_linux(arch),
            last_syscall: None,
            elf: None,
            is_elf_image: true,
            elf_args: opts.args,
            elf_env: opts.env,
            sysroot: opts.sysroot,
            trace: TraceRecorder::new(64_000),
            trace_snapshot: None,
            trace_cursor: None,
            trace_replaying: false,
            thread_cpus: Vec::new(),
            parked: Vec::new(),
        };
        m.rebuild_from_elf()?;
        Ok(m)
    }

    fn rebuild_from_elf(&mut self) -> Result<(), String> {
        let mut vfs = VirtualFs::new();
        if let Some(ref root) = self.sysroot {
            vfs = VirtualFs::with_sysroot(root);
        }
        let mut mem = Memory::new();
        let info = load_elf(&mut mem, &self.blob, &VfsGuest(&vfs)).map_err(|e| e.to_string())?;
        let arg_refs: Vec<&[u8]> = self.elf_args.iter().map(|a| a.as_slice()).collect();
        let env_refs: Vec<&[u8]> = self.elf_env.iter().map(|e| e.as_slice()).collect();
        let sp = setup_stack(&mut mem, &info, &arg_refs, &env_refs).map_err(|e| e.to_string())?;

        self.linux = fresh_linux(self.arch);
        self.linux.vfs = vfs;
        self.linux.brk_start = info.brk_start;
        self.linux.brk_addr = info.brk_start;
        if let Some(arg0) = self.elf_args.first() {
            self.linux.exe_path = String::from_utf8_lossy(arg0).into_owned();
        }

        match &mut self.backend {
            Backend::X86 { mode, cpu, .. } => {
                *cpu = X86Cpu::new(*mode);
                cpu.rip = info.entry;
                cpu.gpr[x86reg::RSP] = sp;
            }
            Backend::Arm64 { cpu } => {
                *cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
                cpu.pc = info.entry;
                cpu.set_sp(sp);
            }
        }

        let code_span = info
            .main_ranges
            .first()
            .map(|(s, e)| e.saturating_sub(*s))
            .unwrap_or(0);
        self.code_len = self.blob.len() as u64;
        self.code_mapped = code_span.max(0x1000);
        self.mem = mem;
        self.halt = Halt::Running;
        self.log.clear();
        self.last = self.snapshot();
        self.changed_regs = [false; MAX_REGS];
        self.changed_flags = false;
        self.last_insn.clear();
        self.last_bytes.clear();
        self.last_syscall = None;
        self.insn_history.clear();
        self.activity.clear();
        self.mem_activity.clear();
        let _ = self.mem.take_access_ops();

        let interp = info
            .interp_path
            .as_deref()
            .map(|p| format!(" interp={p}"))
            .unwrap_or_default();
        self.push_log(format!(
            "elf {} ({} bytes) arch={} entry={:#x} orig={:#x} brk={:#x} sp={:#x}{}",
            self.options.source,
            self.blob.len(),
            self.arch.name(),
            info.entry,
            info.original_entry,
            info.brk_start,
            sp,
            interp
        ));
        for (s, e) in &info.main_ranges {
            self.push_log(format!("map     main {s:#x}..{e:#x}"));
        }
        if let Some(ref path) = info.interp_path {
            for (s, e) in &info.interp_ranges {
                self.push_log(format!("map     {path} {s:#x}..{e:#x}"));
            }
        }
        self.elf = Some(info);
        self.reset_sched_state();
        Ok(())
    }

    fn rebuild_from_blob(&mut self) {
        let code = &self.blob;
        let entry = self.options.entry_offset.min(code.len().saturating_sub(1) as u64);
        let map_len = ((code.len() as u64 + self.options.pad + 0xFFF) & !0xFFF).max(0x1000);
        let perms = if self.options.rwx { Perms::RWX } else { Perms::RX };

        let mut mem = Memory::new();
        mem.map(CODE_BASE, map_len, perms);
        mem.poke(CODE_BASE, code).expect("map code");
        mem.map(STACK_TOP - STACK_SIZE, STACK_SIZE, Perms::RW);
        // Pre-map the brk arena so simple shellcode `brk` queries stay cheap.
        mem.map(HEAP_BASE, HEAP_SIZE, Perms::RW);

        self.linux = fresh_linux(self.arch);

        match &mut self.backend {
            Backend::X86 { mode, cpu, .. } => {
                *cpu = X86Cpu::new(*mode);
                cpu.rip = CODE_BASE + entry;
                cpu.gpr[x86reg::RSP] = STACK_TOP;
            }
            Backend::Arm64 { cpu } => {
                *cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
                cpu.pc = CODE_BASE + entry;
                cpu.set_sp(STACK_TOP);
            }
        }

        self.mem = mem;
        self.code_len = code.len() as u64;
        self.code_mapped = map_len;
        self.halt = Halt::Running;
        self.log.clear();
        self.last = self.snapshot();
        self.changed_regs = [false; MAX_REGS];
        self.changed_flags = false;
        self.last_insn.clear();
        self.last_bytes.clear();
        self.last_syscall = None;
        self.elf = None;
        self.insn_history.clear();
        self.activity.clear();
        self.mem_activity.clear();
        let _ = self.mem.take_access_ops();

        let pc_note = if entry != 0 {
            format!(" {}={:#x}", self.arch.pc_name().to_ascii_lowercase(), CODE_BASE + entry)
        } else {
            String::new()
        };
        self.push_log(format!(
            "blob {} ({} bytes, {}) @ {CODE_BASE:#x} map={map_len:#x} entry=+{entry:#x} {}{}",
            self.options.source,
            code.len(),
            if self.options.rwx { "RWX" } else { "RX" },
            self.arch.name(),
            pc_note,
        ));
        self.reset_sched_state();
    }

    fn reset_sched_state(&mut self) {
        self.parked.clear();
        self.thread_cpus.clear();
        self.thread_cpus.push(self.capture_cpu());
        // Keep ThreadTable in sync with a single main thread.
        if self.linux.threads.threads.is_empty() {
            self.linux.threads = binb_linux::ThreadTable::new_main(self.linux.pid);
        }
        self.linux.threads.current = 0;
    }

    fn capture_cpu(&self) -> ThreadCpu {
        match &self.backend {
            Backend::X86 { cpu, .. } => ThreadCpu::X86(cpu.clone()),
            Backend::Arm64 { cpu } => ThreadCpu::Arm64(cpu.clone()),
        }
    }

    fn store_current_cpu(&mut self) {
        let cpu = self.capture_cpu();
        let idx = self.linux.threads.current;
        if idx >= self.thread_cpus.len() {
            self.thread_cpus.resize_with(idx + 1, || cpu.clone());
        }
        self.thread_cpus[idx] = cpu;
    }

    fn load_cpu(&mut self, idx: usize) {
        if idx >= self.thread_cpus.len() {
            return;
        }
        match (&mut self.backend, &self.thread_cpus[idx]) {
            (Backend::X86 { cpu, .. }, ThreadCpu::X86(c)) => *cpu = c.clone(),
            (Backend::Arm64 { cpu }, ThreadCpu::Arm64(c)) => *cpu = c.clone(),
            _ => {}
        }
        self.linux.threads.current = idx;
    }

    fn set_active_syscall_return(&mut self, val: u64) {
        match &mut self.backend {
            Backend::X86 { cpu, .. } => cpu.gpr[x86reg::RAX] = val,
            Backend::Arm64 { cpu } => cpu.x[0] = val,
        }
    }

    /// Short label for the status bar: `pid:tid threads=N parked=M`.
    pub fn sched_label(&self) -> String {
        let tid = self.linux.current_tid();
        format!(
            "pid={} tid={} thr={} parked={}",
            self.linux.pid,
            tid,
            self.linux.threads.threads.len(),
            self.parked.len()
        )
    }

    /// Try to schedule another runnable thread in this process, else a parked process.
    fn schedule_next(&mut self) -> bool {
        self.store_current_cpu();
        if self.linux.threads.schedule_next() {
            self.load_cpu(self.linux.threads.current);
            return true;
        }
        if self.linux.threads.current().is_runnable() {
            return true;
        }
        // Activate a parked process that still has a runnable thread.
        for i in 0..self.parked.len() {
            if let Some(ti) = self.parked[i]
                .linux
                .threads
                .threads
                .iter()
                .position(|t| t.is_runnable())
            {
                self.activate_parked(i, ti);
                return true;
            }
        }
        false
    }

    fn activate_parked(&mut self, parked_idx: usize, thread_idx: usize) {
        self.store_current_cpu();
        let mut incoming = self.parked.remove(parked_idx);
        // Park the currently active process.
        let outgoing = ParkedProc {
            mem: std::mem::replace(&mut self.mem, Memory::new()),
            linux: std::mem::replace(&mut self.linux, fresh_linux(self.arch)),
            cpus: std::mem::take(&mut self.thread_cpus),
        };
        self.parked.push(outgoing);

        self.mem = std::mem::replace(&mut incoming.mem, Memory::new());
        self.linux = incoming.linux;
        self.thread_cpus = incoming.cpus;
        if thread_idx < self.thread_cpus.len() {
            self.load_cpu(thread_idx);
        } else if !self.thread_cpus.is_empty() {
            self.load_cpu(0);
        }
        self.push_log(format!(
            "sched   switch → pid={} tid={}",
            self.linux.pid,
            self.linux.current_tid()
        ));
    }

    fn handle_spawn_thread(
        &mut self,
        child_tid: u32,
        child_stack: u64,
        child_tls: Option<u64>,
    ) {
        self.store_current_cpu();
        let mut child = self.capture_cpu();
        child.set_return_0();
        if child_stack != 0 {
            child.set_stack(child_stack);
        }
        if let Some(tls) = child_tls {
            child.set_tls(tls);
        }
        if let Some(idx) = self.linux.threads.find_tid(child_tid) {
            while self.thread_cpus.len() <= idx {
                self.thread_cpus.push(self.capture_cpu());
            }
            self.thread_cpus[idx] = child;
        } else {
            self.thread_cpus.push(child);
        }
        self.push_log(format!(
            "sched   spawn tid={child_tid} stack={child_stack:#x} thr={}",
            self.thread_cpus.len()
        ));
    }

    fn handle_fork(&mut self, child_pid: u32) {
        self.store_current_cpu();
        let mut child_cpu = self.capture_cpu();
        child_cpu.set_return_0();
        let mut child_linux = self.linux.fork_os_state(child_pid);
        child_linux.threads = binb_linux::ThreadTable::new_main(child_pid);
        child_linux.threads.current_mut().signal = self.linux.threads.current().signal.clone();
        self.parked.push(ParkedProc {
            mem: self.mem.clone(),
            linux: child_linux,
            cpus: vec![child_cpu],
        });
        self.push_log(format!(
            "sched   fork child_pid={child_pid} parked={}",
            self.parked.len()
        ));
    }

    fn handle_wait(&mut self, want_pid: i64, options: u32, status_ptr: u64) {
        if let Some((idx, child_pid, code)) = sched::find_zombie_parked(&self.parked, want_pid) {
            if status_ptr != 0 {
                let status = ((code as u32) & 0xff) << 8;
                let _ = self.mem.write_u32(status_ptr, status);
            }
            let child = self.parked.remove(idx);
            self.linux.stdout.extend_from_slice(&child.linux.stdout);
            self.linux.stderr.extend_from_slice(&child.linux.stderr);
            self.set_active_syscall_return(child_pid as u64);
            self.push_log(format!("sched   wait reaped pid={child_pid} status={code}"));
            return;
        }

        if self.parked.is_empty() {
            self.set_active_syscall_return((-10i64) as u64); // ECHILD
            return;
        }
        if options & sched::WNOHANG != 0 {
            self.set_active_syscall_return(0);
            return;
        }

        self.linux.threads.current_mut().state = ThreadState::BlockedWait {
            want_pid: want_pid as i32,
            status_ptr,
            options,
        };
        self.push_log(format!("sched   wait block want_pid={want_pid}"));
        if !self.schedule_next() {
            self.halt = Halt::Exited(255);
            self.push_log("sched   deadlock (wait with no runnable child)");
        }
    }

    fn wake_and_complete_waiters(&mut self, child_pid: u32) {
        // Prefer completing wait on the currently active process.
        let pending = match self.linux.threads.current().state {
            ThreadState::BlockedWait {
                want_pid,
                status_ptr,
                options,
            } if want_pid < 0 || want_pid as u32 == child_pid => {
                Some((want_pid, status_ptr, options))
            }
            _ => None,
        };
        if let Some((want_pid, status_ptr, options)) = pending {
            self.linux.threads.current_mut().state = ThreadState::Runnable;
            self.handle_wait(want_pid as i64, options, status_ptr);
            return;
        }
        // Search parked parents for a waiter.
        for i in 0..self.parked.len() {
            for ti in 0..self.parked[i].linux.threads.threads.len() {
                if let ThreadState::BlockedWait {
                    want_pid,
                    status_ptr,
                    options,
                } = self.parked[i].linux.threads.threads[ti].state
                {
                    if want_pid < 0 || want_pid as u32 == child_pid {
                        self.activate_parked(i, ti);
                        self.linux.threads.current_mut().state = ThreadState::Runnable;
                        self.handle_wait(want_pid as i64, options, status_ptr);
                        return;
                    }
                }
            }
        }
    }

    fn complete_pending_wait(&mut self) {
        let pending = match self.linux.threads.current().state {
            ThreadState::BlockedWait {
                want_pid,
                status_ptr,
                options,
            } => Some((want_pid, status_ptr, options)),
            _ => None,
        };
        let Some((want_pid, status_ptr, options)) = pending else {
            return;
        };
        if sched::find_zombie_parked(&self.parked, want_pid as i64).is_some() {
            self.linux.threads.current_mut().state = ThreadState::Runnable;
            self.handle_wait(want_pid as i64, options, status_ptr);
        }
    }

    /// Reload the original blob/ELF and reset CPU / memory (TUI `R`).
    pub fn reset(&mut self) {
        let was_trace = self.trace.enabled;
        self.clear_trace_state();
        if self.is_elf_image {
            if let Err(e) = self.rebuild_from_elf() {
                self.push_log(format!("reset failed: {e}"));
                return;
            }
            self.push_log("reset: ELF reloaded, CPU/memory restored");
        } else {
            self.rebuild_from_blob();
            self.push_log("reset: blob reloaded, CPU/memory restored");
        }
        if was_trace {
            self.set_trace_recording(true);
        }
    }

    fn clear_trace_state(&mut self) {
        self.trace.clear();
        self.trace.enabled = false;
        self.trace_snapshot = None;
        self.trace_cursor = None;
        self.trace_replaying = false;
        self.mem.set_recording(false);
    }

    /// Enable or disable timeless recording. Enabling takes a CPU/memory checkpoint
    /// used later by [`Self::seek_trace_index`].
    pub fn set_trace_recording(&mut self, enabled: bool) {
        if enabled && self.trace_snapshot.is_none() {
            let (x86, arm64) = match &self.backend {
                Backend::X86 { cpu, .. } => (Some(cpu.clone()), None),
                Backend::Arm64 { cpu } => (None, Some(cpu.clone())),
            };
            self.trace_snapshot = Some(TraceSnapshot {
                x86,
                arm64,
                mem: self.mem.clone(),
                stdin_pos: self.linux.stdin_pos,
                halt: self.halt,
            });
            self.push_log(format!(
                "timeless ON — snapshot at ic={} (ring max {})",
                self.icount(),
                self.trace.max_entries
            ));
        }
        if !enabled {
            self.trace_snapshot = None;
            self.trace_cursor = None;
            self.push_log("timeless OFF");
        }
        self.trace.enabled = enabled;
        self.mem.set_recording(enabled);
    }

    /// Toggle timeless recording.
    pub fn toggle_trace_recording(&mut self) {
        self.set_trace_recording(!self.trace.enabled);
    }

    /// Replay from the timeless snapshot through `local_index` (inclusive).
    pub fn seek_trace_index(&mut self, local_index: usize) -> Result<(), String> {
        let snapshot = self
            .trace_snapshot
            .as_ref()
            .ok_or_else(|| "timeless seek needs an active recording snapshot".to_string())?
            .clone();
        if self.trace.is_empty() {
            return Ok(());
        }
        let steps = local_index.saturating_add(1);
        if steps > self.trace.len() {
            return Err(format!(
                "seek index {local_index} past trace len {}",
                self.trace.len()
            ));
        }

        match &mut self.backend {
            Backend::X86 { cpu, .. } => {
                *cpu = snapshot
                    .x86
                    .clone()
                    .ok_or_else(|| "snapshot missing x86 cpu".to_string())?;
            }
            Backend::Arm64 { cpu } => {
                *cpu = snapshot
                    .arm64
                    .clone()
                    .ok_or_else(|| "snapshot missing arm64 cpu".to_string())?;
            }
        }
        self.mem = snapshot.mem;
        self.halt = snapshot.halt;

        // CPU/mem come from the snapshot, but process/thread metadata (Zombie after a
        // prior exit, parked children, …) does not. Reset so replay can step again.
        self.parked.clear();
        self.linux.exit_code = None;
        for t in &mut self.linux.threads.threads {
            if matches!(
                t.state,
                ThreadState::Zombie
                    | ThreadState::BlockedWait { .. }
                    | ThreadState::BlockedFutex { .. }
                    | ThreadState::BlockedPoll
            ) {
                t.state = ThreadState::Runnable;
            }
        }
        self.linux.threads.current = 0;
        self.thread_cpus.clear();
        self.thread_cpus.push(self.capture_cpu());

        let was_enabled = self.trace.enabled;
        self.trace.enabled = false;
        self.mem.set_recording(false);
        self.trace_replaying = true;

        let stdout_len = self.linux.stdout.len();
        let stderr_len = self.linux.stderr.len();
        let log_len = self.log.len();
        let history_len = self.insn_history.len();
        let stdin_pos_before = self.linux.stdin_pos;
        self.linux.stdin_pos = snapshot.stdin_pos;
        // Rebuild sparklines for the seeked prefix so Δregs / mem scrub with ←/→.
        self.activity.clear();
        self.mem_activity.clear();
        let _ = self.mem.take_access_ops();

        for _ in 0..steps {
            match self.step_one() {
                Halt::Running => {}
                Halt::NeedsStdin(_) => break,
                other => {
                    // Reached a terminal halt (exit/signal/budget) mid-replay.
                    let _ = other;
                    break;
                }
            }
        }

        // Seeking into the middle of a run should leave the UI in a live state even
        // if replay briefly hit exit on a longer seek.
        if local_index + 1 < self.trace.len() {
            self.halt = Halt::Running;
        }

        self.linux.stdout.truncate(stdout_len);
        self.linux.stderr.truncate(stderr_len);
        self.log.truncate(log_len);
        self.insn_history.truncate(history_len);
        self.linux.stdin_pos = stdin_pos_before;
        self.trace_replaying = false;
        self.trace.enabled = was_enabled;
        self.mem.set_recording(was_enabled);
        self.trace_cursor = Some(local_index.min(self.trace.len().saturating_sub(1)));
        self.last = self.snapshot();
        self.changed_regs = [false; MAX_REGS];
        self.changed_flags = false;
        Ok(())
    }

    /// Step one entry backward in the timeless buffer (no-op if empty / at start).
    pub fn trace_step_back(&mut self) -> Result<(), String> {
        if self.trace.is_empty() {
            return Err("no timeless entries".into());
        }
        let cur = self
            .trace_cursor
            .unwrap_or_else(|| self.trace.len().saturating_sub(1));
        if cur == 0 {
            return self.seek_trace_index(0);
        }
        self.seek_trace_index(cur - 1)
    }

    /// Step one entry forward in the timeless buffer (or live-step at the tip).
    pub fn trace_step_forward(&mut self) -> Result<Halt, String> {
        if self.trace.is_empty() {
            return Ok(self.step_one());
        }
        let tip = self.trace.len().saturating_sub(1);
        let cur = self.trace_cursor.unwrap_or(tip);
        if cur < tip {
            self.seek_trace_index(cur + 1)?;
            Ok(self.halt)
        } else {
            Ok(self.step_one())
        }
    }

    fn collect_gpr32(&self) -> [u64; 32] {
        let snap = self.snapshot();
        let mut gpr = [0u64; 32];
        let n = snap.n_regs.min(32);
        gpr[..n].copy_from_slice(&snap.regs[..n]);
        gpr
    }

    fn record_trace_entry(&mut self, rip_before: u64, is_syscall: bool) {
        if !self.trace.enabled || self.trace_replaying {
            return;
        }
        let gpr = self.collect_gpr32();
        let flags = self.flags_word();
        let accesses = self.mem.drain_access_log();
        self.trace
            .record(rip_before, &gpr, flags, accesses, is_syscall);
        if !self.trace.is_empty() {
            self.trace_cursor = Some(self.trace.len() - 1);
        }
    }

    pub fn is_elf(&self) -> bool {
        self.is_elf_image
    }

    /// Preferred base for the “code” hex view (first PT_LOAD, else shellcode base).
    pub fn code_base(&self) -> u64 {
        self.elf
            .as_ref()
            .and_then(|e| e.main_ranges.first().map(|(s, _)| *s))
            .unwrap_or(CODE_BASE)
    }

    pub fn stack_top(&self) -> u64 {
        self.elf
            .as_ref()
            .map(|e| e.stack_top)
            .unwrap_or(STACK_TOP)
    }

    pub fn stack_size_bytes(&self) -> u64 {
        if self.elf.is_some() {
            8 * 1024 * 1024
        } else {
            STACK_SIZE
        }
    }

    pub fn default_shellcode(arch: Arch) -> Vec<u8> {
        let len = MSG.len() as u8;
        #[rustfmt::skip]
        let mut code = match arch {
            Arch::X86_64 => vec![
                0xEB, 0x1B,
                0x5E,
                0xBF, 1, 0, 0, 0,
                0xBA, len, 0, 0, 0,
                0xB8, 1, 0, 0, 0,
                0x0F, 0x05,
                0x31, 0xFF,
                0xB8, 60, 0, 0, 0,
                0x0F, 0x05,
                0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
            ],
            Arch::X86_32 => vec![
                0xEB, 0x1B,
                0x59,
                0xBB, 1, 0, 0, 0,
                0xBA, len, 0, 0, 0,
                0xB8, 4, 0, 0, 0,
                0xCD, 0x80,
                0x31, 0xDB,
                0xB8, 1, 0, 0, 0,
                0xCD, 0x80,
                0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
            ],
            Arch::Arm64 => {
                // mov x0,#1 ; adr x1,msg ; mov x2,#len ; mov x8,#64 ; svc #0
                // mov x0,#0 ; mov x8,#93 ; svc #0 ; msg follows at +0x20
                let mut c = vec![
                    0x20, 0x00, 0x80, 0xd2, // mov  x0, #1
                    0x00, 0x00, 0x00, 0x10, // adr  x1, #0 (patched)
                    0x42, 0x02, 0x80, 0xd2, // movz x2, #len (patched)
                    0x08, 0x08, 0x80, 0xd2, // mov  x8, #64
                    0x01, 0x00, 0x00, 0xd4, // svc  #0
                    0x00, 0x00, 0x80, 0xd2, // mov  x0, #0
                    0xa8, 0x0b, 0x80, 0xd2, // mov  x8, #93
                    0x01, 0x00, 0x00, 0xd4, // svc  #0
                ];
                // ADR at offset 4, PC=CODE+4, msg at CODE+0x20 → delta = 0x1c
                let delta: i32 = 0x1c;
                let immlo = (delta as u32) & 3;
                let immhi = ((delta as u32) >> 2) & 0x7_FFFF;
                let adr = 0x1000_0000u32 | (immlo << 29) | (immhi << 5) | 1;
                c[4..8].copy_from_slice(&adr.to_le_bytes());
                let movz2 = 0xD280_0000u32 | ((MSG.len() as u32) << 5) | 2;
                c[8..12].copy_from_slice(&movz2.to_le_bytes());
                c
            }
        };
        code.extend_from_slice(MSG);
        code
    }

    pub fn push_log(&mut self, text: impl Into<String>) {
        self.log.push(LogEntry {
            icount: self.icount(),
            text: text.into(),
        });
        if self.log.len() > 500 {
            self.log.drain(0..self.log.len() - 400);
        }
    }

    pub fn pc(&self) -> u64 {
        match &self.backend {
            Backend::X86 { cpu, .. } => cpu.rip,
            Backend::Arm64 { cpu } => cpu.pc,
        }
    }

    pub fn sp(&self) -> u64 {
        match &self.backend {
            Backend::X86 { cpu, .. } => cpu.sp(),
            Backend::Arm64 { cpu } => cpu.sp(),
        }
    }

    pub fn icount(&self) -> u64 {
        match &self.backend {
            Backend::X86 { cpu, .. } => cpu.icount,
            Backend::Arm64 { cpu } => cpu.icount,
        }
    }

    pub fn flags_word(&self) -> u64 {
        match &self.backend {
            Backend::X86 { cpu, .. } => cpu.rflags,
            Backend::Arm64 { cpu } => cpu.pstate,
        }
    }

    pub fn bitness(&self) -> u32 {
        self.arch.bitness()
    }

    pub fn ptr_size(&self) -> usize {
        self.arch.ptr_size()
    }

    pub fn snapshot_public(&self) -> Snapshot {
        self.snapshot()
    }

    fn snapshot(&self) -> Snapshot {
        let slots = self.reg_slots();
        let mut regs = [0u64; MAX_REGS];
        for i in 0..slots.len() {
            regs[i] = self.reg(i);
        }
        Snapshot {
            regs,
            n_regs: slots.len(),
            flags: self.flags_word(),
        }
    }

    /// Register slots shown in the TUI (name + backend index).
    pub fn reg_slots(&self) -> &'static [(&'static str, usize)] {
        match self.arch {
            Arch::X86_64 => &[
                ("rax", 0),
                ("rcx", 1),
                ("rdx", 2),
                ("rbx", 3),
                ("rsp", 4),
                ("rbp", 5),
                ("rsi", 6),
                ("rdi", 7),
                ("r8", 8),
                ("r9", 9),
                ("r10", 10),
                ("r11", 11),
                ("r12", 12),
                ("r13", 13),
                ("r14", 14),
                ("r15", 15),
            ],
            Arch::X86_32 => &[
                ("eax", 0),
                ("ecx", 1),
                ("edx", 2),
                ("ebx", 3),
                ("esp", 4),
                ("ebp", 5),
                ("esi", 6),
                ("edi", 7),
            ],
            // Curated AArch64 set (syscall args + callee-saved + link/frame/sp).
            Arch::Arm64 => &[
                ("x0", 0),
                ("x1", 1),
                ("x2", 2),
                ("x3", 3),
                ("x4", 4),
                ("x5", 5),
                ("x6", 6),
                ("x7", 7),
                ("x8", 8),
                ("x9", 9),
                ("x10", 10),
                ("x16", 16),
                ("x19", 19),
                ("x20", 20),
                ("fp", 29),
                ("lr", 30),
                ("sp", 31),
            ],
        }
    }

    pub fn reg_names(&self) -> Vec<&'static str> {
        self.reg_slots().iter().map(|(n, _)| *n).collect()
    }

    pub fn reg(&self, slot: usize) -> u64 {
        let Some(&(_, idx)) = self.reg_slots().get(slot) else {
            return 0;
        };
        match &self.backend {
            Backend::X86 { cpu, .. } => cpu.gpr.get(idx).copied().unwrap_or(0),
            Backend::Arm64 { cpu } => cpu.x.get(idx).copied().unwrap_or(0),
        }
    }

    /// Optional MXCSR (x86 only).
    pub fn mxcsr(&self) -> Option<u32> {
        match &self.backend {
            Backend::X86 { cpu, .. } => Some(cpu.mxcsr),
            Backend::Arm64 { .. } => None,
        }
    }

    /// First few XMM / V registers as 128-bit values (if the arch has them).
    pub fn vector_preview(&self, count: usize) -> Vec<(String, u128)> {
        match &self.backend {
            Backend::X86 { cpu, .. } => (0..count.min(4))
                .map(|i| (format!("xmm{i}"), cpu.xmm[i]))
                .collect(),
            Backend::Arm64 { cpu } => (0..count.min(4))
                .map(|i| (format!("v{i}"), cpu.v[i]))
                .collect(),
        }
    }

    pub fn flag_bits(&self) -> Vec<(&'static str, bool, bool)> {
        let cur = self.flags_word();
        let prev = self.last.flags;
        match self.arch {
            Arch::X86_64 | Arch::X86_32 => {
                const FLAGS: [(&str, u64); 7] = [
                    ("CF", CF),
                    ("PF", PF),
                    ("AF", AF),
                    ("ZF", ZF),
                    ("SF", SF),
                    ("DF", DF),
                    ("OF", OF),
                ];
                FLAGS
                    .iter()
                    .map(|(n, m)| {
                        let now = cur & m != 0;
                        let was = prev & m != 0;
                        (*n, now, now != was)
                    })
                    .collect()
            }
            Arch::Arm64 => {
                const FLAGS: [(&str, u64); 4] = [
                    ("N", binb_arm64::cpu::N),
                    ("Z", binb_arm64::cpu::Z),
                    ("C", binb_arm64::cpu::C),
                    ("V", binb_arm64::cpu::V),
                ];
                FLAGS
                    .iter()
                    .map(|(n, m)| {
                        let now = cur & m != 0;
                        let was = prev & m != 0;
                        (*n, now, now != was)
                    })
                    .collect()
            }
        }
    }

    /// Disassemble a window of instructions starting near PC.
    pub fn disasm_window(&mut self, before: usize, after: usize) -> Vec<DisasmLine> {
        let pc = self.pc();
        let code_lo = if let Some(info) = &self.elf {
            info.main_ranges
                .iter()
                .chain(info.interp_ranges.iter())
                .map(|(s, _)| *s)
                .min()
                .unwrap_or(pc.saturating_sub(96))
        } else {
            CODE_BASE
        };
        let code_hi = if let Some(info) = &self.elf {
            info.main_ranges
                .iter()
                .chain(info.interp_ranges.iter())
                .map(|(_, e)| *e)
                .max()
                .unwrap_or(pc.saturating_add(256))
        } else {
            CODE_BASE + self.code_mapped.max(self.code_len)
        };
        let mut start = pc.saturating_sub(96);
        if start < code_lo {
            start = code_lo;
        }
        let end = code_hi;

        let collected = match &mut self.backend {
            Backend::X86 {
                cpu, formatter, ..
            } => disasm_x86(cpu, &mut self.mem, formatter, start, end, before + after + 16),
            Backend::Arm64 { .. } => disasm_arm64(&self.mem, start, end, before + after + 16),
        };

        let targets: std::collections::HashSet<u64> =
            collected.iter().filter_map(|(_, _, _, _, t)| *t).collect();

        let pc_idx = collected.iter().position(|(a, _, _, _, _)| *a == pc).unwrap_or(0);
        let from = pc_idx.saturating_sub(before);
        let to = (pc_idx + after + 1).min(collected.len());
        collected[from..to]
            .iter()
            .map(|(a, t, b, f, br)| DisasmLine {
                addr: *a,
                at_rip: *a == pc,
                text: t.clone(),
                bytes: b.clone(),
                flow: *f,
                branch_target: *br,
                is_branch_target: targets.contains(a),
            })
            .collect()
    }

    /// Detail for the instruction currently at PC.
    pub fn insn_detail(&mut self) -> Option<(u64, String, Vec<u8>, FlowKind, Option<u64>, u32)> {
        let addr = self.pc();
        match &mut self.backend {
            Backend::X86 {
                cpu, formatter, ..
            } => {
                let insn = decode_at(cpu, &mut self.mem, addr).ok()?;
                let mut text = String::new();
                formatter.format(&insn, &mut text);
                let flow = FlowKind::from_iced(insn.flow_control());
                let branch = {
                    let t = insn.near_branch_target();
                    if t != 0 {
                        Some(t)
                    } else {
                        None
                    }
                };
                let mut bytes = vec![0u8; insn.len()];
                let _ = self.mem.peek(addr, &mut bytes);
                Some((addr, text, bytes, flow, branch, insn.len() as u32))
            }
            Backend::Arm64 { .. } => {
                let text = binb_arm64::disasm_at(&self.mem, addr);
                let raw = self.mem.read_u32(addr).ok()?;
                let (flow, branch) = arm64_flow(raw, addr);
                let bytes = raw.to_le_bytes().to_vec();
                Some((addr, text, bytes, flow, branch, 4))
            }
        }
    }

    /// Stack / pointer-sized words with labels relative to SP.
    pub fn stack_words(&self, count: usize, scroll_rows: usize) -> Vec<MemWord> {
        let ptr = self.ptr_size() as u64;
        let sp = self.sp();
        let spn = self.arch.sp_name();
        let start = sp
            .saturating_sub(ptr * 4)
            .saturating_add(ptr * scroll_rows as u64);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let addr = start.saturating_add(ptr * i as u64);
            let stack_top = self.stack_top();
            let stack_lo = stack_top.saturating_sub(self.stack_size_bytes());
            if addr + ptr > stack_top + ptr {
                break;
            }
            let value = if ptr == 8 {
                self.mem.read_u64(addr).ok()
            } else {
                self.mem.read_u32(addr).ok().map(u64::from)
            };
            let off = addr as i64 - sp as i64;
            let label = if off == 0 {
                format!("[{spn}]")
            } else if off > 0 {
                format!("[{spn}+{off:#x}]")
            } else {
                format!("[{spn}-{:#x}]", (-off) as u64)
            };
            let code_base = self.code_base();
            let note = match value {
                Some(v) if v >= code_base && v < code_base + self.code_mapped.max(self.code_len) => {
                    format!("→ code {v:#x}")
                }
                Some(v) if v >= stack_lo && v <= stack_top => {
                    format!("→ stack {v:#x}")
                }
                Some(v) if (0x20..0x7f).contains(&(v as u8)) && (v >> 8) == 0 => {
                    format!("'{}'", v as u8 as char)
                }
                Some(v) => {
                    let bytes = v.to_le_bytes();
                    let ascii: String = bytes[..ptr as usize]
                        .iter()
                        .map(|&b| {
                            let c = b as char;
                            if c.is_ascii_graphic() || c == ' ' {
                                c
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    if ascii.chars().any(|c| c != '.') {
                        format!("\"{ascii}\"")
                    } else if v == 0 {
                        "nil".into()
                    } else {
                        String::new()
                    }
                }
                None => "unmap".into(),
            };
            out.push(MemWord {
                addr,
                value,
                label,
                note,
            });
        }
        out
    }

    pub fn region_list(&self) -> Vec<(u64, u64, String)> {
        self.mem
            .regions()
            .into_iter()
            .map(|(s, l, p)| (s, l, p.to_string()))
            .collect()
    }

    /// Contiguous mapped segments `(start, length)` sorted by address.
    pub fn mapped_segments(&self) -> Vec<(u64, u64)> {
        self.mem.regions().into_iter().map(|(s, l, _)| (s, l)).collect()
    }

    /// Total number of mapped guest bytes (sum of segment lengths).
    pub fn mapped_byte_count(&self) -> usize {
        self.mapped_segments()
            .iter()
            .map(|(_, l)| *l as usize)
            .sum()
    }

    /// Map a flat offset into mapped memory → guest VA (skips unmapped holes).
    pub fn flat_to_addr(&self, flat: usize) -> Option<u64> {
        let mut rem = flat as u64;
        for (start, len) in self.mapped_segments() {
            if rem < len {
                return Some(start + rem);
            }
            rem -= len;
        }
        None
    }

    /// Guest VA → flat offset into mapped memory, if the address is mapped.
    pub fn addr_to_flat(&self, addr: u64) -> Option<usize> {
        let mut off = 0usize;
        for (start, len) in self.mapped_segments() {
            if addr >= start && addr < start + len {
                return Some(off + (addr - start) as usize);
            }
            off += len as usize;
        }
        None
    }

    /// Index of the mapped segment containing `addr`, if any.
    pub fn segment_index_of(&self, addr: u64) -> Option<usize> {
        self.mapped_segments()
            .iter()
            .position(|&(s, l)| addr >= s && addr < s + l)
    }

    /// Local index currently shown by the timeless cursor (tip if unset).
    pub fn trace_view_index(&self) -> Option<usize> {
        if self.trace.is_empty() {
            return None;
        }
        Some(
            self.trace_cursor
                .unwrap_or_else(|| self.trace.len().saturating_sub(1)),
        )
    }

    /// Memory accesses recorded for the instruction at the timeless cursor.
    pub fn current_trace_accesses(&self) -> &[binb_trace::MemAccess] {
        self.trace_view_index()
            .and_then(|i| self.trace.get(i))
            .map(|e| e.mem_accesses.as_slice())
            .unwrap_or(&[])
    }

    /// True when the timeless cursor is on the newest recorded entry (or empty).
    pub fn trace_at_tip(&self) -> bool {
        match self.trace_view_index() {
            None => true,
            Some(i) => i + 1 >= self.trace.len(),
        }
    }

    /// Dense access marks for `[start, start+len)` (see [`TraceRecorder::paint_access_window`]).
    pub fn trace_access_marks(&self, start: u64, len: usize) -> Vec<u8> {
        let mut marks = vec![0u8; len];
        if let Some(cursor) = self.trace_view_index() {
            self.trace
                .paint_access_window(start, len, cursor, &mut marks);
        }
        marks
    }

    /// Sparse tint map for `[start, end)` — thin wrapper over [`Self::trace_access_marks`].
    #[allow(dead_code)] // used by unit tests + future UI overlays
    pub fn trace_access_overlay(
        &self,
        start: u64,
        end: u64,
    ) -> std::collections::HashMap<u64, MemAccessTint> {
        use std::collections::HashMap;
        let mut map = HashMap::new();
        if end <= start {
            return map;
        }
        let len = (end - start) as usize;
        let marks = self.trace_access_marks(start, len);
        for (i, &m) in marks.iter().enumerate() {
            if let Some(tint) = MemAccessTint::from_mark(m) {
                map.insert(start + i as u64, tint);
            }
        }
        map
    }

    pub fn hex_dump_bytes(&self, base: u64, len: usize) -> Vec<(u64, Vec<DumpByte>)> {
        let mut lines = Vec::new();
        let mut offset = 0usize;
        while offset < len {
            let addr = base + offset as u64;
            let row = (len - offset).min(16);
            let mut bytes = Vec::with_capacity(row);
            for i in 0..row {
                let mut b = [0u8; 1];
                match self.mem.peek(addr + i as u64, &mut b) {
                    Ok(()) => bytes.push(DumpByte {
                        ok: true,
                        value: b[0],
                    }),
                    Err(_) => bytes.push(DumpByte { ok: false, value: 0 }),
                }
            }
            lines.push((addr, bytes));
            offset += row;
        }
        lines
    }

    pub fn code_progress(&self) -> f64 {
        if let Some(info) = &self.elf {
            if let Some(&(start, end)) = info.main_ranges.first() {
                let span = end.saturating_sub(start).max(1);
                let off = self.pc().saturating_sub(start);
                return (off as f64 / span as f64).clamp(0.0, 1.0);
            }
        }
        if self.code_len == 0 {
            return 0.0;
        }
        let off = self.pc().saturating_sub(CODE_BASE);
        (off as f64 / self.code_len as f64).clamp(0.0, 1.0)
    }

    pub fn stack_used(&self) -> u64 {
        let top = self.stack_top();
        let size = self.stack_size_bytes();
        top.saturating_sub(self.sp()).min(size)
    }

    fn record_step_stats(&mut self) {
        if !self.last_insn.is_empty() {
            self.insn_history.push(self.last_insn.clone());
            if self.insn_history.len() > 64 {
                self.insn_history.drain(0..self.insn_history.len() - 48);
            }
        }
        let reg_churn = self.changed_regs.iter().filter(|&&c| c).count() as u64
            + if self.changed_flags { 2 } else { 0 };
        // Guest data R/W weight from Memory (writes count double); exclude I-fetch.
        let mem_ops = self.mem.take_access_ops();
        self.activity.push(reg_churn.max(1).min(16));
        self.mem_activity.push(mem_ops.max(1).min(16));
        // Keep a fixed trailing window so long runs stay aligned with the sparklines.
        const ACTIVITY_CAP: usize = 256;
        if self.activity.len() > ACTIVITY_CAP {
            let drop = self.activity.len() - ACTIVITY_CAP;
            self.activity.drain(0..drop);
        }
        if self.mem_activity.len() > ACTIVITY_CAP {
            let drop = self.mem_activity.len() - ACTIVITY_CAP;
            self.mem_activity.drain(0..drop);
        }
    }

    fn capture_insn_at_pc(&mut self) {
        let pc = self.pc();
        match &mut self.backend {
            Backend::X86 {
                cpu, formatter, ..
            } => {
                if let Ok(insn) = decode_at(cpu, &mut self.mem, pc) {
                    let mut text = String::new();
                    formatter.format(&insn, &mut text);
                    self.last_insn = text;
                    self.last_bytes = vec![0u8; insn.len()];
                    let _ = self.mem.peek(pc, &mut self.last_bytes);
                } else {
                    self.last_insn = "<decode failed>".into();
                    self.last_bytes.clear();
                }
            }
            Backend::Arm64 { .. } => {
                self.last_insn = binb_arm64::disasm_at(&self.mem, pc);
                if let Ok(raw) = self.mem.read_u32(pc) {
                    self.last_bytes = raw.to_le_bytes().to_vec();
                } else {
                    self.last_bytes.clear();
                    self.last_insn = "<decode failed>".into();
                }
            }
        }
    }

    /// Retire one instruction (or handle a pending syscall event).
    pub fn step_one(&mut self) -> Halt {
        if self.halt != Halt::Running {
            return self.halt;
        }

        self.complete_pending_wait();
        if matches!(
            self.linux.threads.current().state,
            ThreadState::BlockedWait { .. }
                | ThreadState::BlockedFutex { .. }
                | ThreadState::BlockedPoll
                | ThreadState::Zombie
        ) {
            if !self.schedule_next() {
                self.halt = Halt::Exited(255);
                self.push_log("sched   deadlock");
                return self.halt;
            }
            // After a switch, fall through and step the newly selected thread.
        }

        let before = self.snapshot();
        let pc = self.pc();
        self.capture_insn_at_pc();
        // Drop incidental counts (decode / UI) so the sparkline only sees this step's R/W.
        let _ = self.mem.take_access_ops();
        let insn = self.last_insn.clone();

        enum StepOut {
            Ran,
            SyscallX86(binb_x86::Event),
            SyscallArm64(binb_arm64::Event),
            Fault { sig: i32, msg: String },
        }

        let out = match &mut self.backend {
            Backend::X86 { cpu, .. } => match step_x86(cpu, &mut self.mem) {
                Ok(None) => StepOut::Ran,
                Ok(Some(e)) => StepOut::SyscallX86(e),
                Err(e) => StepOut::Fault {
                    sig: e.signal(),
                    msg: format!("fault {e:?} at {pc:#x} → signal {}", e.signal()),
                },
            },
            Backend::Arm64 { cpu } => match binb_arm64::step(cpu, &mut self.mem) {
                Ok(None) => StepOut::Ran,
                Ok(Some(e)) => StepOut::SyscallArm64(e),
                Err(e) => StepOut::Fault {
                    sig: e.signal(),
                    msg: format!("fault {e:?} at {pc:#x} → signal {}", e.signal()),
                },
            },
        };

        match out {
            StepOut::Ran => {
                self.note_diff(&before);
                self.record_step_stats();
                self.record_trace_entry(pc, false);
                if !self.trace_replaying {
                    self.push_log(format!("{pc:#x}: {insn}"));
                }
                return Halt::Running;
            }
            StepOut::Fault { sig, msg } => {
                self.note_diff(&before);
                self.record_step_stats();
                // Try signal delivery before halting.
                let delivered = match &mut self.backend {
                    Backend::X86 { cpu, .. } => self
                        .linux
                        .deliver_fault_x86(cpu, &mut self.mem, sig)
                        .ok(),
                    Backend::Arm64 { cpu } => self
                        .linux
                        .deliver_fault_arm64(cpu, &mut self.mem, sig)
                        .ok(),
                };
                match delivered {
                    Some(binb_linux::DeliverResult::Handled) => {
                        self.push_log(format!("{msg} → delivered to handler"));
                        self.halt = Halt::Running;
                        return Halt::Running;
                    }
                    Some(binb_linux::DeliverResult::Ignored) => {
                        self.push_log(format!("{msg} → ignored"));
                        self.halt = Halt::Running;
                        return Halt::Running;
                    }
                    _ => {
                        self.push_log(msg);
                        self.halt = Halt::Signal(sig);
                        return self.halt;
                    }
                }
            }
            StepOut::SyscallX86(event) => {
                if !self.trace_replaying {
                    self.push_log(format!("{pc:#x}: {insn}  [{event:?}]"));
                }
                let bits32 = matches!(self.arch, Arch::X86_32);
                let (action, detail) = match &mut self.backend {
                    Backend::X86 { cpu, .. } => {
                        let nr = cpu.gpr[x86reg::RAX];
                        let a0 = cpu.gpr[if bits32 { x86reg::RBX } else { x86reg::RDI }];
                        let a1 = cpu.gpr[if bits32 { x86reg::RCX } else { x86reg::RSI }];
                        let a2 = cpu.gpr[if bits32 { x86reg::RDX } else { x86reg::RDX }];
                        let a3 = cpu.gpr[if bits32 { x86reg::RSI } else { x86reg::R10 }];
                        let a4 = cpu.gpr[if bits32 { x86reg::RDI } else { x86reg::R8 }];
                        let a5 = cpu.gpr[if bits32 { x86reg::RBP } else { x86reg::R9 }];
                        match self.linux.dispatch_x86(cpu, &mut self.mem, event) {
                            Ok(action) => {
                                let detail = match &action {
                                    SyscallAction::Continue => {
                                        let ret = cpu.gpr[x86reg::RAX];
                                        if bits32 {
                                            format_syscall_line_32(
                                                &self.mem, nr, a0, a1, a2, a3, a4, a5, ret,
                                            )
                                        } else {
                                            format_syscall_line_64(
                                                &self.mem, nr, a0, a1, a2, a3, a4, a5, ret,
                                            )
                                        }
                                    }
                                    SyscallAction::Exit(_) => {
                                        let entry = if bits32 {
                                            format_syscall_entry_32(
                                                nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                            )
                                        } else {
                                            format_syscall_entry_64(
                                                nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                            )
                                        };
                                        format!("{entry} = ?")
                                    }
                                    SyscallAction::NeedsStdin(n) => {
                                        let entry = if bits32 {
                                            format_syscall_entry_32(
                                                nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                            )
                                        } else {
                                            format_syscall_entry_64(
                                                nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                            )
                                        };
                                        format!("{entry}  [needs stdin {n} bytes]")
                                    }
                                    other => format!("syscall action {other:?}"),
                                };
                                (action, detail)
                            }
                            Err(e) => {
                                self.push_log(format!("syscall  memory error: {e}"));
                                self.halt = Halt::Signal(11);
                                self.note_diff(&before);
                                self.record_step_stats();
                                return self.halt;
                            }
                        }
                    }
                    _ => unreachable!(),
                };
                let record = !matches!(action, SyscallAction::NeedsStdin(_));
                self.apply_syscall_action(action, detail);
                if record {
                    self.record_trace_entry(pc, true);
                }
            }
            StepOut::SyscallArm64(event) => {
                let _ = event; // only Syscall today
                if !self.trace_replaying {
                    self.push_log(format!("{pc:#x}: {insn}  [svc]"));
                }
                let (action, detail) = match &mut self.backend {
                    Backend::Arm64 { cpu } => {
                        let nr = cpu.x[8];
                        let a0 = cpu.x[0];
                        let a1 = cpu.x[1];
                        let a2 = cpu.x[2];
                        let a3 = cpu.x[3];
                        let a4 = cpu.x[4];
                        let a5 = cpu.x[5];
                        match self.linux.handle_arm64_cpu(cpu, &mut self.mem) {
                            Ok(action) => {
                                let detail = match &action {
                                    SyscallAction::Continue => format_syscall_line_arm64(
                                        &self.mem, nr, a0, a1, a2, a3, a4, a5, cpu.x[0],
                                    ),
                                    SyscallAction::Exit(_) => {
                                        let entry = format_syscall_entry_arm64(
                                            nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                        );
                                        format!("{entry} = ?")
                                    }
                                    SyscallAction::NeedsStdin(n) => {
                                        let entry = format_syscall_entry_arm64(
                                            nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                        );
                                        format!("{entry}  [needs stdin {n} bytes]")
                                    }
                                    other => format!("syscall action {other:?}"),
                                };
                                (action, detail)
                            }
                            Err(e) => {
                                self.push_log(format!("syscall  memory error: {e}"));
                                self.halt = Halt::Signal(11);
                                self.note_diff(&before);
                                self.record_step_stats();
                                return self.halt;
                            }
                        }
                    }
                    _ => unreachable!(),
                };
                let record = !matches!(action, SyscallAction::NeedsStdin(_));
                self.apply_syscall_action(action, detail);
                if record {
                    self.record_trace_entry(pc, true);
                }
            }
        }

        self.note_diff(&before);
        self.record_step_stats();
        self.halt
    }

    fn note_diff(&mut self, before: &Snapshot) {
        let n = before.n_regs.max(self.reg_names().len()).min(MAX_REGS);
        for i in 0..n {
            self.changed_regs[i] = self.reg(i) != before.regs[i];
        }
        for i in n..MAX_REGS {
            self.changed_regs[i] = false;
        }
        self.changed_flags = self.flags_word() != before.flags;
        self.last = before.clone();
    }

    #[allow(dead_code)] // used by unit tests
    pub fn run_until_stop(&mut self, budget: u64) -> Halt {
        for _ in 0..budget {
            match self.step_one() {
                Halt::Running => {}
                other => return other,
            }
        }
        if self.halt == Halt::Running {
            self.halt = Halt::Budget;
            self.push_log(format!(
                "budget exhausted after {} instructions",
                self.icount()
            ));
        }
        self.halt
    }

    fn apply_syscall_action(&mut self, action: SyscallAction, detail: String) {
        self.last_syscall = Some(detail.clone());
        self.push_log(format!("syscall  {detail}"));
        for (start, end, label) in self.linux.take_pending_regions() {
            self.push_log(format!("map     {label} {start:#x}..{end:#x}"));
        }
        match action {
            SyscallAction::Continue | SyscallAction::Execve { .. } => {
                self.halt = Halt::Running;
            }
            SyscallAction::Blocked => {
                self.halt = Halt::Running;
                if !self.schedule_next() {
                    self.halt = Halt::Exited(255);
                    self.push_log("sched   deadlock (all threads blocked)");
                }
            }
            SyscallAction::SpawnThread {
                child_tid,
                child_stack,
                child_tls,
                ..
            } => {
                self.handle_spawn_thread(child_tid, child_stack, child_tls);
                self.halt = Halt::Running;
            }
            SyscallAction::Fork { child_pid } => {
                self.handle_fork(child_pid);
                self.halt = Halt::Running;
            }
            SyscallAction::Wait {
                pid,
                options,
                status_ptr,
            } => {
                // Default to running; handle_wait may set Exited on deadlock.
                self.halt = Halt::Running;
                self.handle_wait(pid, options, status_ptr);
            }
            SyscallAction::NeedsStdin(n) => {
                self.halt = Halt::NeedsStdin(n);
            }
            SyscallAction::Exit(code) => {
                let tid = self.linux.current_tid();
                let pid = self.linux.pid;
                if let Some(idx) = self.linux.threads.find_tid(tid) {
                    self.linux.threads.threads[idx].state = ThreadState::Zombie;
                }
                self.linux.exit_code = Some(code);
                let fully_dead = self
                    .linux
                    .threads
                    .threads
                    .iter()
                    .all(|t| matches!(t.state, ThreadState::Zombie));
                if fully_dead {
                    // If we are a child (there is a parked parent), park ourselves as zombie.
                    if !self.parked.is_empty() {
                        self.store_current_cpu();
                        // Swap with a parked runnable parent if possible; else just park.
                        let zombie = ParkedProc {
                            mem: std::mem::replace(&mut self.mem, Memory::new()),
                            linux: std::mem::replace(&mut self.linux, fresh_linux(self.arch)),
                            cpus: std::mem::take(&mut self.thread_cpus),
                        };
                        // Prefer activating a waiter / runnable parked proc.
                        let parent_idx = self.parked.iter().position(|p| {
                            p.linux.threads.threads.iter().any(|t| {
                                matches!(t.state, ThreadState::BlockedWait { .. })
                                    || t.is_runnable()
                            })
                        });
                        if let Some(i) = parent_idx {
                            let mut parent = self.parked.remove(i);
                            self.mem = std::mem::replace(&mut parent.mem, Memory::new());
                            self.linux = parent.linux;
                            self.thread_cpus = parent.cpus;
                            // Restore a runnable or waiting thread.
                            if let Some(ti) = self
                                .linux
                                .threads
                                .threads
                                .iter()
                                .position(|t| t.is_runnable())
                                .or_else(|| {
                                    self.linux.threads.threads.iter().position(|t| {
                                        matches!(t.state, ThreadState::BlockedWait { .. })
                                    })
                                })
                            {
                                self.load_cpu(ti);
                            }
                            self.parked.push(zombie);
                            self.wake_and_complete_waiters(pid);
                            self.halt = Halt::Running;
                            self.push_log(format!(
                                "sched   child pid={pid} exited → parent pid={}",
                                self.linux.pid
                            ));
                            return;
                        }
                        // No parent to switch to — push zombie and try schedule.
                        self.parked.push(zombie);
                    }
                    self.wake_and_complete_waiters(pid);
                }
                if self.schedule_next() {
                    self.halt = Halt::Running;
                } else {
                    self.halt = Halt::Exited(code as u64 & 0xFF);
                }
            }
        }
    }

    /// Preload guest stdin (e.g. `--stdin`). Clears any live stdin source.
    pub fn set_stdin(&mut self, data: impl Into<Vec<u8>>) {
        self.linux.stdin_data = data.into();
        self.linux.stdin_pos = 0;
        self.linux.stdin_source = None;
    }

    /// Append bytes to guest stdin and re-dispatch the pending `read`.
    ///
    /// Call when [`Halt::NeedsStdin`] — RIP is already past the syscall insn, so
    /// we re-run the handler with the original argument registers.
    pub fn feed_stdin(&mut self, data: &[u8]) -> Halt {
        self.linux.stdin_data.extend_from_slice(data);
        self.linux.stdin_source = None;
        self.halt = Halt::Running;
        self.retry_pending_syscall()
    }

    /// Signal EOF on guest stdin (Ctrl-D) and re-dispatch the pending `read`.
    pub fn feed_stdin_eof(&mut self) -> Halt {
        self.linux.stdin_source = Some(Box::new(|_| Vec::new()));
        self.halt = Halt::Running;
        self.retry_pending_syscall()
    }

    fn retry_pending_syscall(&mut self) -> Halt {
        let before = self.snapshot();
        let bits32 = matches!(self.arch, Arch::X86_32);
        let result = match &mut self.backend {
            Backend::X86 { cpu, .. } => {
                let nr = cpu.gpr[x86reg::RAX];
                let a0 = cpu.gpr[if bits32 { x86reg::RBX } else { x86reg::RDI }];
                let a1 = cpu.gpr[if bits32 { x86reg::RCX } else { x86reg::RSI }];
                let a2 = cpu.gpr[if bits32 { x86reg::RDX } else { x86reg::RDX }];
                let a3 = cpu.gpr[if bits32 { x86reg::RSI } else { x86reg::R10 }];
                let a4 = cpu.gpr[if bits32 { x86reg::RDI } else { x86reg::R8 }];
                let a5 = cpu.gpr[if bits32 { x86reg::RBP } else { x86reg::R9 }];
                match self.linux.handle(cpu, &mut self.mem) {
                    Ok(action) => {
                        let detail = match &action {
                            SyscallAction::Continue => {
                                let ret = cpu.gpr[x86reg::RAX];
                                if bits32 {
                                    format_syscall_line_32(
                                        &self.mem, nr, a0, a1, a2, a3, a4, a5, ret,
                                    )
                                } else {
                                    format_syscall_line_64(
                                        &self.mem, nr, a0, a1, a2, a3, a4, a5, ret,
                                    )
                                }
                            }
                            SyscallAction::NeedsStdin(n) => {
                                let entry = if bits32 {
                                    format_syscall_entry_32(
                                        nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                    )
                                } else {
                                    format_syscall_entry_64(
                                        nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                    )
                                };
                                format!("{entry}  [needs stdin {n} bytes]")
                            }
                            other => format!("syscall action {other:?}"),
                        };
                        Ok((action, detail))
                    }
                    Err(e) => Err(e),
                }
            }
            Backend::Arm64 { cpu } => {
                let nr = cpu.x[8];
                let a0 = cpu.x[0];
                let a1 = cpu.x[1];
                let a2 = cpu.x[2];
                let a3 = cpu.x[3];
                let a4 = cpu.x[4];
                let a5 = cpu.x[5];
                match self.linux.handle_arm64_cpu(cpu, &mut self.mem) {
                    Ok(action) => {
                        let detail = match &action {
                            SyscallAction::Continue => format_syscall_line_arm64(
                                &self.mem, nr, a0, a1, a2, a3, a4, a5, cpu.x[0],
                            ),
                            SyscallAction::NeedsStdin(n) => {
                                let entry = format_syscall_entry_arm64(
                                    nr, a0, a1, a2, a3, a4, a5, &self.mem,
                                );
                                format!("{entry}  [needs stdin {n} bytes]")
                            }
                            other => format!("syscall action {other:?}"),
                        };
                        Ok((action, detail))
                    }
                    Err(e) => Err(e),
                }
            }
        };

        match result {
            Ok((action, detail)) => {
                self.apply_syscall_action(action, detail);
                self.note_diff(&before);
                self.halt
            }
            Err(e) => {
                self.push_log(format!("syscall  memory error: {e}"));
                self.halt = Halt::Signal(11);
                self.note_diff(&before);
                self.halt
            }
        }
    }
}

fn fresh_linux(arch: Arch) -> SyscallHandler {
    let abi = match arch {
        Arch::X86_64 => Abi::X86_64,
        Arch::X86_32 => Abi::I386,
        Arch::Arm64 => Abi::Arm64,
    };
    // No stdin_source: `read(0, …)` returns NeedsStdin so the TUI can prompt.
    SyscallHandler::new(HEAP_BASE, abi)
}

fn disasm_x86(
    cpu: &mut X86Cpu,
    mem: &mut Memory,
    formatter: &mut IntelFormatter,
    start: u64,
    end: u64,
    limit: usize,
) -> Vec<(u64, String, Vec<u8>, FlowKind, Option<u64>)> {
    let mut collected = Vec::new();
    let mut addr = start;
    while addr < end && collected.len() < limit {
        match decode_at(cpu, mem, addr) {
            Ok(insn) => {
                let len = insn.len() as u64;
                let mut text = String::new();
                formatter.format(&insn, &mut text);
                let flow = FlowKind::from_iced(insn.flow_control());
                let branch = match flow {
                    FlowKind::Jump | FlowKind::Cond | FlowKind::Call => {
                        let t = insn.near_branch_target();
                        if t != 0 {
                            Some(t)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let mut bytes = vec![0u8; insn.len()];
                let _ = mem.peek(addr, &mut bytes);
                collected.push((addr, text, bytes, flow, branch));
                addr += len;
            }
            Err(_) => {
                collected.push((
                    addr,
                    format!("db ??  <decode @ {addr:#x}>"),
                    vec![],
                    FlowKind::Other,
                    None,
                ));
                break;
            }
        }
    }
    collected
}

fn disasm_arm64(
    mem: &Memory,
    start: u64,
    end: u64,
    limit: usize,
) -> Vec<(u64, String, Vec<u8>, FlowKind, Option<u64>)> {
    let mut collected = Vec::new();
    // Align start down to 4.
    let mut addr = start & !3;
    while addr < end && collected.len() < limit {
        match mem.read_u32(addr) {
            Ok(raw) => {
                let text = binb_arm64::disasm_at(mem, addr);
                let (flow, branch) = arm64_flow(raw, addr);
                collected.push((addr, text, raw.to_le_bytes().to_vec(), flow, branch));
                addr += 4;
            }
            Err(_) => {
                collected.push((
                    addr,
                    format!(".unmapped @ {addr:#x}"),
                    vec![],
                    FlowKind::Other,
                    None,
                ));
                break;
            }
        }
    }
    collected
}

fn arm64_flow(insn: u32, pc: u64) -> (FlowKind, Option<u64>) {
    // SVC
    if insn & 0xFFE0_001F == 0xD400_0001 {
        return (FlowKind::Interrupt, None);
    }
    // B / BL
    if (insn >> 26) & 0x1F == 0b00101 {
        let op = (insn >> 31) & 1;
        let imm26 = (insn & 0x03FF_FFFF) as u64;
        let offset = sign_extend(imm26 << 2, 28);
        let target = pc.wrapping_add(offset);
        return if op != 0 {
            (FlowKind::Call, Some(target))
        } else {
            (FlowKind::Jump, Some(target))
        };
    }
    // B.cond
    if (insn >> 25) & 0x7F == 0b0101010 && (insn & 0x10) == 0 {
        let imm19 = ((insn >> 5) & 0x7_FFFF) as u64;
        let offset = sign_extend(imm19 << 2, 21);
        return (FlowKind::Cond, Some(pc.wrapping_add(offset)));
    }
    // CBZ / CBNZ
    if (insn >> 25) & 0x3F == 0b011010 {
        let imm19 = ((insn >> 5) & 0x7_FFFF) as u64;
        let offset = sign_extend(imm19 << 2, 21);
        return (FlowKind::Cond, Some(pc.wrapping_add(offset)));
    }
    // BR / BLR / RET
    if (insn >> 25) & 0x7F == 0b1101011 {
        let opc = (insn >> 21) & 0xF;
        return match opc {
            0 => (FlowKind::Jump, None),
            1 => (FlowKind::Call, None),
            2 => (FlowKind::Ret, None),
            _ => (FlowKind::Other, None),
        };
    }
    (FlowKind::Next, None)
}

fn sign_extend(val: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    (((val << shift) as i64) >> shift) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use binb_x86::cpu::reg;

    #[test]
    fn demo_x86_exits_cleanly() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, MSG);
        assert_eq!(m.icount(), 10);
        let sc = m.last_syscall.as_deref().unwrap_or("");
        assert!(sc.contains("exit"), "last syscall was {sc}");
        assert!(
            m.log.iter().any(|e| {
                e.text.contains("write(") && e.text.contains("<stdout>") && e.text.contains("= 0x16")
            }),
            "expected strace write line in log: {:?}",
            m.log.iter().map(|e| &e.text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn demo_arm64_exits_cleanly() {
        let mut m = Machine::new(Arch::Arm64, &Machine::default_shellcode(Arch::Arm64));
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, MSG);
        let sc = m.last_syscall.as_deref().unwrap_or("");
        assert!(sc.contains("exit"), "last syscall was {sc}");
        assert!(
            m.log.iter().any(|e| {
                e.text.contains("write(") && e.text.contains("<stdout>") && e.text.contains("= 0x16")
            }),
            "expected strace write line in log: {:?}",
            m.log.iter().map(|e| &e.text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn reset_restores_blob() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        m.step_one();
        assert!(m.icount() > 0);
        m.reset();
        assert_eq!(m.icount(), 0);
        assert_eq!(m.pc(), CODE_BASE);
        assert_eq!(m.halt, Halt::Running);
    }

    #[test]
    fn elf_hello_x64_loads_and_runs() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../binb-exec/testdata/hello-x64"
        );
        let bytes = std::fs::read(path).expect("fixture");
        let mut m = Machine::from_elf(
            &bytes,
            ElfLoadOptions {
                source: "hello-x64".into(),
                args: vec![b"./hello-x64".to_vec()],
                env: Vec::new(),
                sysroot: None,
            },
        )
        .expect("from_elf");
        assert!(m.is_elf());
        assert!(m.elf.as_ref().unwrap().interp_path.is_none());
        assert_eq!(m.run_until_stop(200_000), Halt::Exited(0));
        let out = String::from_utf8_lossy(&m.linux.stdout);
        assert!(out.contains("Hello from C"), "{out:?}");
        m.reset();
        assert!(m.is_elf());
        assert_eq!(m.halt, Halt::Running);
        assert_eq!(m.pc(), m.elf.as_ref().unwrap().entry);
    }

    fn load_exec_fixture(name: &str) -> Machine {
        let path = format!(
            "{}/../binb-exec/testdata/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        Machine::from_elf(
            &bytes,
            ElfLoadOptions {
                source: name.into(),
                args: vec![format!("./{name}").into_bytes()],
                env: Vec::new(),
                sysroot: None,
            },
        )
        .unwrap_or_else(|e| panic!("from_elf {name}: {e}"))
    }

    fn run_observing_tui(name: &str, budget: u64) -> (Machine, String, usize, usize) {
        let mut m = load_exec_fixture(name);
        let mut max_parked = m.parked.len();
        let mut max_threads = m.linux.threads.threads.len();
        for _ in 0..budget {
            match m.step_one() {
                Halt::Running => {
                    max_parked = max_parked.max(m.parked.len());
                    max_threads = max_threads.max(m.linux.threads.threads.len());
                }
                Halt::Exited(0) => break,
                other => panic!("{name}: unexpected halt {other:?}"),
            }
        }
        assert_eq!(m.halt, Halt::Exited(0), "{name}");
        let out = String::from_utf8_lossy(&m.linux.stdout).into_owned();
        (m, out, max_parked, max_threads)
    }

    #[test]
    fn elf_fork_mem_both_arches_in_tui() {
        for name in ["fork_mem-x64", "fork_mem-arm64"] {
            let (m, out, max_parked, _) = run_observing_tui(name, 5_000_000);
            assert!(out.contains("PARENT-MEM"), "{name}: {out}");
            assert!(out.contains("CHILD-MEM"), "{name}: {out}");
            assert!(out.contains("fork-mem-ok"), "{name}: {out}");
            assert!(
                max_parked >= 1,
                "{name}: expected a parked child during run, max_parked={max_parked}"
            );
            assert!(m.parked.is_empty(), "{name}: wait should clear parked");
            assert!(m.mem.is_mapped(0x4a000000));
            let mut tag = [0u8; 16];
            m.mem.peek(0x4a000000, &mut tag).unwrap();
            assert!(
                tag.starts_with(b"PARENT-MEM"),
                "{name}: tag={}",
                String::from_utf8_lossy(&tag)
            );
            let mut fill = [0u8; 1];
            m.mem.peek(0x4a000000 + 16, &mut fill).unwrap();
            assert_eq!(fill[0], b'P', "{name}");
        }
    }

    #[test]
    fn elf_thread_mem_both_arches_in_tui() {
        for name in ["thread_mem-x64", "thread_mem-arm64"] {
            let (m, out, max_parked, max_threads) = run_observing_tui(name, 8_000_000);
            assert!(out.contains("THR0!!!!"), "{name}: {out}");
            assert!(out.contains("THR1!!!!"), "{name}: {out}");
            assert!(out.contains("THR2!!!!"), "{name}: {out}");
            assert!(out.contains("sum=e9b4702d"), "{name}: {out}");
            assert_eq!(max_parked, 0, "{name}: threads must not fork");
            assert!(
                max_threads >= 3,
                "{name}: expected ≥3 threads, max={max_threads}"
            );
            assert!(m.mem.is_mapped(0x4a000000));
            let mut t0 = [0u8; 8];
            let mut t1 = [0u8; 8];
            let mut t2 = [0u8; 8];
            let mut tail = [0u8; 16];
            m.mem.peek(0x4a000000, &mut t0).unwrap();
            m.mem.peek(0x4a000040, &mut t1).unwrap();
            m.mem.peek(0x4a000080, &mut t2).unwrap();
            m.mem.peek(0x4a000000 + 4096 - 16, &mut tail).unwrap();
            assert_eq!(&t0, b"THR0!!!!");
            assert_eq!(&t1, b"THR1!!!!");
            assert_eq!(&t2, b"THR2!!!!");
            assert_eq!(&tail, b"THREAD-ARENA-END");
        }
    }

    #[test]
    fn elf_fork_thread_mem_x64_in_tui() {
        let (m, out, max_parked, max_threads) =
            run_observing_tui("fork_thread_mem-x64", 12_000_000);
        assert!(out.contains("child-threads-done"), "{out}");
        assert!(out.contains("PARENT!!"), "{out}");
        assert!(out.contains("fork-thread-mem-ok"), "{out}");
        assert!(max_parked >= 1, "max_parked={max_parked}");
        assert!(max_threads >= 2, "max_threads={max_threads}");
        let mut tag = [0u8; 8];
        m.mem.peek(0x4a000000, &mut tag).unwrap();
        assert_eq!(&tag, b"PARENT!!");
    }

    #[test]
    fn mmap_syscall_maps_pages() {
        let mut opts = MachineOptions::default();
        opts.source = "mmap-test".into();
        let code = [
            0xb8, 9, 0, 0, 0, // mov eax, 9
            0x31, 0xff, // xor edi, edi
            0xbe, 0x00, 0x10, 0x00, 0x00, // mov esi, 0x1000
            0xba, 3, 0, 0, 0, // mov edx, PROT_READ|WRITE
            0x41, 0xba, 0x22, 0x00, 0x00, 0x00, // mov r10d, MAP_PRIVATE|ANON
            0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
            0x4d, 0x31, 0xc9, // xor r9, r9
            0x0f, 0x05, // syscall
            0xf4, // hlt
        ];
        let mut m = Machine::with_options(Arch::X86_64, &code, opts);
        while m.halt == Halt::Running && m.icount() < 40 {
            m.step_one();
        }
        let rax = match &m.backend {
            Backend::X86 { cpu, .. } => cpu.gpr[reg::RAX],
            _ => 0,
        };
        // Process model bumps anonymous mmap from 0x7f00_0000_0000.
        assert!(rax as i64 > 0, "mmap returned {rax:#x}");
        assert!(m.mem.peek(rax, &mut [0u8; 1]).is_ok());
    }

    /// echo64.hex — read → write → exit (x86-64).
    const ECHO64: &[u8] = &[
        0x48, 0x83, 0xec, 0x40, 0x31, 0xc0, 0x31, 0xff, 0x48, 0x89, 0xe6, 0xba, 0x40, 0x00, 0x00,
        0x00, 0x0f, 0x05, 0x48, 0x89, 0xc2, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00,
        0x00, 0x48, 0x89, 0xe6, 0x0f, 0x05, 0x31, 0xff, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05,
    ];

    /// echo_arm64.hex — read → write → exit (AArch64).
    const ECHO_ARM64: &[u8] = &[
        0xff, 0x03, 0x01, 0xd1, 0x00, 0x00, 0x80, 0xd2, 0xe1, 0x03, 0x00, 0x91, 0x02, 0x08, 0x80,
        0xd2, 0xe8, 0x07, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xe2, 0x03, 0x00, 0xaa, 0x20, 0x00,
        0x80, 0xd2, 0xe1, 0x03, 0x00, 0x91, 0x08, 0x08, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00,
        0x00, 0x80, 0xd2, 0xa8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
    ];

    #[test]
    fn echo64_prompts_then_echoes_fed_stdin() {
        let mut m = Machine::new(Arch::X86_64, ECHO64);
        assert_eq!(m.run_until_stop(100), Halt::NeedsStdin(64));
        assert_eq!(m.feed_stdin(b"ping\n"), Halt::Running);
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, b"ping\n");
    }

    #[test]
    fn echo64_preloaded_stdin() {
        let mut m = Machine::new(Arch::X86_64, ECHO64);
        m.set_stdin(b"ready\n".to_vec());
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, b"ready\n");
    }

    #[test]
    fn echo_arm64_prompts_then_echoes_fed_stdin() {
        let mut m = Machine::new(Arch::Arm64, ECHO_ARM64);
        assert_eq!(m.run_until_stop(100), Halt::NeedsStdin(64));
        assert_eq!(m.feed_stdin(b"arm\n"), Halt::Running);
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, b"arm\n");
    }

    #[test]
    fn echo_arm64_eof_writes_nothing() {
        let mut m = Machine::new(Arch::Arm64, ECHO_ARM64);
        assert_eq!(m.run_until_stop(100), Halt::NeedsStdin(64));
        assert_eq!(m.feed_stdin_eof(), Halt::Running);
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert!(m.linux.stdout.is_empty(), "{:?}", m.linux.stdout);
    }

    #[test]
    fn dynamic_musl_x64_hello_via_tui_machine() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../binb-exec/testdata");
        let elf = std::fs::read(format!("{root}/hello_dynamic-musl-x64")).expect("fixture");
        let sysroot = format!("{root}/sysroots/musl-x64-min");
        assert!(
            std::path::Path::new(&sysroot)
                .join("lib/ld-musl-x86_64.so.1")
                .is_file(),
            "missing sysroot {sysroot}"
        );
        let mut m = Machine::from_elf(
            &elf,
            ElfLoadOptions {
                source: "hello_dynamic-musl-x64".into(),
                args: vec![b"./hello_dynamic-musl-x64".to_vec()],
                env: Vec::new(),
                sysroot: Some(sysroot),
            },
        )
        .expect("from_elf");
        assert_eq!(
            m.elf.as_ref().and_then(|e| e.interp_path.as_deref()),
            Some("/lib/ld-musl-x86_64.so.1")
        );
        assert_eq!(m.run_until_stop(2_000_000), Halt::Exited(0));
        let out = String::from_utf8_lossy(&m.linux.stdout);
        assert!(out.contains("Hello from C"), "{out:?}");
    }

    #[test]
    fn dynamic_glibc_x64_hello_via_bundled_sysroot() {
        // elfbrowser sysroot-x64-local (ld.so + libc) vendored as glibc-x64-min.
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../binb-exec/testdata");
        let elf = std::fs::read(format!("{root}/hello_dynamic-x64")).expect("fixture");
        let sysroot = format!("{root}/sysroots/glibc-x64-min");
        assert!(
            std::path::Path::new(&sysroot)
                .join("lib64/ld-linux-x86-64.so.2")
                .is_file(),
            "missing glibc sysroot {sysroot}"
        );
        let mut m = Machine::from_elf(
            &elf,
            ElfLoadOptions {
                source: "hello_dynamic-x64".into(),
                args: vec![b"./hello_dynamic-x64".to_vec()],
                env: Vec::new(),
                sysroot: Some(sysroot.clone()),
            },
        )
        .expect("from_elf");
        assert_eq!(
            m.elf.as_ref().and_then(|e| e.interp_path.as_deref()),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(m.sysroot.as_deref(), Some(sysroot.as_str()));
        assert!(m.linux.vfs.has_sysroot());
        assert_eq!(m.linux.vfs.sysroot_path(), Some(sysroot.as_str()));
        // Loader resolves PT_INTERP through the VFS — should show up as accessed.
        let accessed = m.linux.vfs.list_accessed_paths();
        assert!(
            accessed.iter().any(|p| p.contains("ld-linux")),
            "expected interp access in VFS, got {accessed:?}"
        );
        let tree = m.linux.vfs.list_sysroot_entries(32);
        assert!(
            tree.iter().any(|(p, _, _)| p.contains("libc.so.6")),
            "sysroot tree missing libc: {tree:?}"
        );
        assert_eq!(m.run_until_stop(2_000_000), Halt::Exited(0));
        let out = String::from_utf8_lossy(&m.linux.stdout);
        assert!(
            out.contains("Hello") && out.contains("dynamic"),
            "stdout={out:?}"
        );
        // After run, libc should also have been opened via the VFS.
        let accessed = m.linux.vfs.list_accessed_paths();
        assert!(
            accessed.iter().any(|p| p.contains("libc")),
            "expected libc access after run, got {accessed:?}"
        );
        // Fd table list API used by the VFS panel.
        let _ = m.linux.fd_table.list();
    }

    #[test]
    fn timeless_records_and_seeks_memops() {
        let code = [
            0x48, 0x83, 0xec, 0x20, 0x48, 0xc7, 0x04, 0x24, 0x2a, 0x00, 0x00, 0x00, 0x48, 0xc7,
            0x44, 0x24, 0x08, 0x11, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x10, 0x63, 0x00,
            0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x18, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x04,
            0x24, 0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x24, 0x10, 0x48, 0x8b, 0x44,
            0x24, 0x18, 0x48, 0x83, 0xc4, 0x20, 0x31, 0xff, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f,
            0x05,
        ];
        let mut m = Machine::new(Arch::X86_64, &code);
        m.set_trace_recording(true);
        assert!(m.trace.enabled);
        assert!(m.trace_snapshot.is_some());

        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert!(m.trace.len() >= 10, "trace len {}", m.trace.len());

        // Stack stores should show up as writes in the ring.
        let hits = m.trace.search_by_data_addr(STACK_TOP - 0x20, 0x20, 32);
        assert!(
            !hits.is_empty(),
            "expected mem accesses near stack top; len={}",
            m.trace.len()
        );

        let mid = m.trace.len() / 2;
        m.seek_trace_index(mid).expect("seek");
        assert_eq!(m.trace_cursor, Some(mid));
        assert_eq!(m.halt, Halt::Running);
        // Entry stores post-instruction GPRs; RIP field is pre-instruction.
        let entry = m.trace.get(mid).unwrap();
        let rax = match &m.backend {
            Backend::X86 { cpu, .. } => cpu.gpr[reg::RAX],
            _ => 0,
        };
        assert_eq!(rax, entry.gpr[0], "seek should restore post-insn RAX");

        m.trace_step_back().expect("back");
        assert_eq!(m.trace_cursor, Some(mid - 1));

        // Overlay marks stack stores as writes (current or prior).
        let overlay = m.trace_access_overlay(STACK_TOP - 0x20, STACK_TOP);
        assert!(
            overlay
                .values()
                .any(|t| matches!(
                    t,
                    MemAccessTint::Write | MemAccessTint::PriorWrite | MemAccessTint::ReadWrite
                )),
            "expected write tints on stack bytes: {overlay:?}"
        );

        // Toggle off clears the snapshot.
        m.set_trace_recording(false);
        assert!(!m.trace.enabled);
        assert!(m.trace_snapshot.is_none());
    }

    #[test]
    fn timeless_overlay_distinguishes_read_and_write() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        m.set_trace_recording(true);
        // Manually inject two trace entries with known accesses.
        m.trace.record(
            0x1000,
            &[0u64; 32],
            0,
            vec![binb_trace::MemAccess {
                addr: 0x2000,
                size: 4,
                is_write: true,
                data: Some(1),
            }],
            false,
        );
        m.trace.record(
            0x1004,
            &[0u64; 32],
            0,
            vec![binb_trace::MemAccess {
                addr: 0x2000,
                size: 2,
                is_write: false,
                data: Some(1),
            }],
            false,
        );
        m.trace_cursor = Some(1);
        let overlay = m.trace_access_overlay(0x2000, 0x2010);
        assert_eq!(overlay.get(&0x2000), Some(&MemAccessTint::ReadWrite)); // prior W + current R
        assert_eq!(overlay.get(&0x2001), Some(&MemAccessTint::ReadWrite));
        assert_eq!(overlay.get(&0x2002), Some(&MemAccessTint::PriorWrite));
        assert_eq!(overlay.get(&0x2003), Some(&MemAccessTint::PriorWrite));
    }

    fn load_timeless_memops_elf(arch: Arch) -> Machine {
        let name = match arch {
            Arch::X86_64 => "timeless_memops-x64",
            Arch::Arm64 => "timeless_memops-arm64",
            Arch::X86_32 => panic!("no i386 timeless fixture"),
        };
        let path = format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        Machine::from_elf(
            &bytes,
            ElfLoadOptions {
                source: name.into(),
                args: vec![format!("./{name}").into_bytes()],
                env: Vec::new(),
                sysroot: None,
            },
        )
        .unwrap_or_else(|e| panic!("from_elf {name}: {e}"))
    }

    fn assert_timeless_elf_memops(arch: Arch) {
        let mut m = load_timeless_memops_elf(arch);
        assert!(m.is_elf());
        m.set_trace_recording(true);
        assert_eq!(m.run_until_stop(200_000), Halt::Exited(0));

        let out = String::from_utf8_lossy(&m.linux.stdout);
        assert!(
            out.contains("timeless-memops tag=tIMELESS!!"),
            "stdout={out:?}"
        );
        assert!(out.contains("sum=c5ced7e8dbaf926d"), "{out:?}");
        assert!(out.contains("hash=926a5e0901f29018"), "{out:?}");
        assert!(
            m.trace.len() > 100,
            "expected a meaty trace, got {}",
            m.trace.len()
        );

        // Stack stores from main's buf[N] should leave write marks near SP.
        let sp = m.sp();
        let window = 0x200u64;
        let lo = sp.saturating_sub(window);
        let hits = m.trace.search_by_data_addr(lo, window, 64);
        assert!(
            !hits.is_empty(),
            "expected stack mem accesses near sp={sp:#x}; trace={}",
            m.trace.len()
        );

        let mid = m.trace.len() / 2;
        m.seek_trace_index(mid).expect("seek");
        assert_eq!(m.trace_cursor, Some(mid));
        assert_eq!(m.halt, Halt::Running);

        let overlay = m.trace_access_overlay(lo, sp.saturating_add(0x40));
        assert!(
            overlay.values().any(|t| matches!(
                t,
                MemAccessTint::Write
                    | MemAccessTint::PriorWrite
                    | MemAccessTint::ReadWrite
                    | MemAccessTint::Read
            )),
            "expected R/W tints near stack for {arch:?}: hits={} overlay={}",
            hits.len(),
            overlay.len()
        );

        m.trace_step_back().expect("back");
        assert_eq!(m.trace_cursor, Some(mid - 1));
        m.trace_step_forward().expect("fwd");
        assert_eq!(m.trace_cursor, Some(mid));
    }

    #[test]
    fn timeless_elf_memops_x64() {
        assert_timeless_elf_memops(Arch::X86_64);
    }

    #[test]
    fn timeless_elf_memops_arm64() {
        assert_timeless_elf_memops(Arch::Arm64);
    }

    #[test]
    fn timeless_arm64_memops_records_syscalls() {
        let code = [
            0xff, 0x83, 0x00, 0xd1, 0x40, 0x05, 0x80, 0xd2, 0xe0, 0x03, 0x00, 0xf9, 0x20, 0x02,
            0x80, 0xd2, 0xe0, 0x07, 0x00, 0xf9, 0x60, 0x0c, 0x80, 0xd2, 0xe0, 0x0b, 0x00, 0xf9,
            0x60, 0x00, 0x80, 0xd2, 0xe0, 0x0f, 0x00, 0xf9, 0xe0, 0x03, 0x40, 0xf9, 0xe0, 0x07,
            0x40, 0xf9, 0xe0, 0x0b, 0x40, 0xf9, 0xe0, 0x0f, 0x40, 0xf9, 0xff, 0x83, 0x00, 0x91,
            0x00, 0x00, 0x80, 0xd2, 0xa8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
        ];
        let mut m = Machine::new(Arch::Arm64, &code);
        m.set_trace_recording(true);
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert!(m.trace.total_recorded > 0);
        assert!(
            m.trace
                .get(m.trace.len() - 1)
                .map(|e| e.is_syscall)
                .unwrap_or(false),
            "last entry should be exit svc"
        );
    }

    #[test]
    fn timeless_seek_restores_memory_bytes() {
        // sub rsp,8 ; mov qword [rsp], 0x1122334455667788 ; exit
        let code = [
            0x48, 0x83, 0xec, 0x08, // sub rsp, 8
            0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // movabs rax, imm
            0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
            0x31, 0xff, // xor edi, edi
            0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60
            0x0f, 0x05, // syscall
        ];
        let mut m = Machine::new(Arch::X86_64, &code);
        m.set_trace_recording(true);
        assert_eq!(m.run_until_stop(50), Halt::Exited(0));

        // Find the store instruction in the trace.
        let store_idx = m
            .trace
            .search_by_data_addr(STACK_TOP - 8, 8, 8)
            .into_iter()
            .find(|&i| {
                m.trace.get(i).is_some_and(|e| {
                    e.mem_accesses
                        .iter()
                        .any(|a| a.is_write && a.addr == STACK_TOP - 8)
                })
            })
            .expect("store should be recorded");

        // Before the store: memory should not yet hold the pattern.
        if store_idx > 0 {
            m.seek_trace_index(store_idx - 1).unwrap();
            let before = m.mem.read_u64(STACK_TOP - 8).unwrap_or(0);
            assert_ne!(
                before, 0x1122_3344_5566_7788,
                "pre-store memory should differ"
            );
        }

        m.seek_trace_index(store_idx).unwrap();
        assert_eq!(
            m.mem.read_u64(STACK_TOP - 8).unwrap(),
            0x1122_3344_5566_7788,
            "seek to store must restore written memory"
        );
        assert!(!m.trace_at_tip());
    }

    #[test]
    fn timeless_step_forward_back_boundaries() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        m.set_trace_recording(true);
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        let tip = m.trace.len() - 1;
        assert!(m.trace_at_tip());

        m.seek_trace_index(0).unwrap();
        assert_eq!(m.trace_cursor, Some(0));
        m.trace_step_back().unwrap(); // stay at 0
        assert_eq!(m.trace_cursor, Some(0));

        assert_eq!(m.trace_step_forward().unwrap(), Halt::Running);
        assert_eq!(m.trace_cursor, Some(1));

        m.seek_trace_index(tip).unwrap();
        assert!(m.trace_at_tip());
        // At tip after exit: forward live-step is a no-op halt.
        let h = m.trace_step_forward().unwrap();
        assert!(matches!(h, Halt::Exited(0)), "{h:?}");
    }

    #[test]
    fn timeless_marks_match_overlay_and_counts() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        m.set_trace_recording(true);
        m.trace.record(
            0x1000,
            &[0u64; 32],
            0,
            vec![binb_trace::MemAccess {
                addr: 0x3000,
                size: 4,
                is_write: true,
                data: Some(9),
            }],
            false,
        );
        m.trace.record(
            0x1004,
            &[0u64; 32],
            0,
            vec![binb_trace::MemAccess {
                addr: 0x3000,
                size: 2,
                is_write: false,
                data: Some(9),
            }],
            false,
        );
        m.trace_cursor = Some(1);
        let marks = m.trace_access_marks(0x3000, 4);
        assert_eq!(MemAccessTint::from_mark(marks[0]), Some(MemAccessTint::ReadWrite));
        assert_eq!(MemAccessTint::from_mark(marks[2]), Some(MemAccessTint::PriorWrite));
        let overlay = m.trace_access_overlay(0x3000, 0x3004);
        assert_eq!(overlay.len(), 4);
        assert_eq!(m.trace.access_counts(1), (1, 0));
    }

    #[test]
    fn dynamic_musl_arm64_hello_via_tui_machine() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../binb-exec/testdata");
        let elf = std::fs::read(format!("{root}/hello_dynamic-arm64")).expect("fixture");
        let sysroot = format!("{root}/sysroots/musl-arm64-min");
        assert!(
            std::path::Path::new(&sysroot)
                .join("lib/ld-musl-aarch64.so.1")
                .is_file(),
            "missing sysroot {sysroot}"
        );
        let mut m = Machine::from_elf(
            &elf,
            ElfLoadOptions {
                source: "hello_dynamic-arm64".into(),
                args: vec![b"./hello_dynamic-arm64".to_vec()],
                env: Vec::new(),
                sysroot: Some(sysroot),
            },
        )
        .expect("from_elf");
        assert_eq!(
            m.elf.as_ref().and_then(|e| e.interp_path.as_deref()),
            Some("/lib/ld-musl-aarch64.so.1")
        );
        assert_eq!(m.run_until_stop(2_000_000), Halt::Exited(0));
        let out = String::from_utf8_lossy(&m.linux.stdout);
        assert!(out.contains("Hello from C"), "{out:?}");
    }
}
