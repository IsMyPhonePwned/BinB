//! Guest machine: arch backend, memory map, one-instruction step, Linux stub.

use binb_linux::{Dispatch, SyscallStub};
use binb_mem::{Memory, Perms};
use binb_x86::cpu::{reg as x86reg, AF, CF, DF, OF, PF, SF, ZF};
use binb_x86::iced_x86::{FlowControl, Formatter, IntelFormatter};
use binb_x86::{decode_at, step as step_x86, Cpu as X86Cpu, Mode as X86Mode};

use crate::arch::Arch;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    Running,
    Exited(u64),
    Signal(i32),
    Budget,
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
    /// Per-step activity score for sparklines (0..=16-ish).
    pub activity: Vec<u64>,
    /// Original blob for reset / display.
    pub blob: Vec<u8>,
    pub options: MachineOptions,
    /// Linux syscall stub (shared stdout / brk heap).
    pub linux: SyscallStub,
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
            blob: code.to_vec(),
            options,
            linux: SyscallStub::new(),
        };
        m.rebuild_from_blob();
        m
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

        self.linux = SyscallStub::new();
        self.linux.map_heap(&mut mem);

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
        self.insn_history.clear();
        self.activity.clear();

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
    }

    /// Reload the original blob and reset CPU / memory (TUI `R`).
    pub fn reset(&mut self) {
        self.rebuild_from_blob();
        self.push_log("reset: blob reloaded, CPU/memory restored");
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

    fn push_log(&mut self, text: impl Into<String>) {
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
        let mut start = pc.saturating_sub(96);
        if start < CODE_BASE {
            start = CODE_BASE;
        }
        let end = CODE_BASE + self.code_mapped.max(self.code_len);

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
            if addr + ptr > STACK_TOP + ptr {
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
            let note = match value {
                Some(v) if v >= CODE_BASE && v < CODE_BASE + self.code_len => {
                    format!("→ code {v:#x}")
                }
                Some(v) if v >= STACK_TOP - STACK_SIZE && v <= STACK_TOP => {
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
        if self.code_len == 0 {
            return 0.0;
        }
        let off = self.pc().saturating_sub(CODE_BASE);
        (off as f64 / self.code_len as f64).clamp(0.0, 1.0)
    }

    pub fn stack_used(&self) -> u64 {
        STACK_TOP.saturating_sub(self.sp()).min(STACK_SIZE)
    }

    fn record_step_stats(&mut self) {
        if !self.last_insn.is_empty() {
            self.insn_history.push(self.last_insn.clone());
            if self.insn_history.len() > 64 {
                self.insn_history.drain(0..self.insn_history.len() - 48);
            }
        }
        let churn = self.changed_regs.iter().filter(|&&c| c).count() as u64
            + if self.changed_flags { 2 } else { 0 };
        self.activity.push(churn.max(1));
        if self.activity.len() > 120 {
            self.activity.drain(0..self.activity.len() - 96);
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

        let before = self.snapshot();
        let pc = self.pc();
        self.capture_insn_at_pc();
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
                self.push_log(format!("{pc:#x}: {insn}"));
                return Halt::Running;
            }
            StepOut::Fault { sig, msg } => {
                self.note_diff(&before);
                self.record_step_stats();
                self.push_log(msg);
                self.halt = Halt::Signal(sig);
                return self.halt;
            }
            StepOut::SyscallX86(event) => {
                self.push_log(format!("{pc:#x}: {insn} → {event:?}"));
                let d = match &mut self.backend {
                    Backend::X86 { cpu, .. } => self.linux.dispatch(cpu, &mut self.mem, event),
                    _ => unreachable!(),
                };
                match d {
                    Dispatch::Continue { note } => self.push_log(note),
                    Dispatch::Exit { code, note } => {
                        self.push_log(note);
                        self.halt = Halt::Exited(code);
                    }
                    Dispatch::Unsupported { note } => {
                        self.push_log(note);
                        self.halt = Halt::Signal(11);
                    }
                }
            }
            StepOut::SyscallArm64(event) => {
                self.push_log(format!("{pc:#x}: {insn} → {event:?}"));
                let d = match &mut self.backend {
                    Backend::Arm64 { cpu } => {
                        dispatch_arm64(&mut self.linux, cpu, &mut self.mem, event)
                    }
                    _ => unreachable!(),
                };
                match d {
                    Dispatch::Continue { note } => self.push_log(note),
                    Dispatch::Exit { code, note } => {
                        self.push_log(note);
                        self.halt = Halt::Exited(code);
                    }
                    Dispatch::Unsupported { note } => {
                        self.push_log(note);
                        self.halt = Halt::Signal(11);
                    }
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

/// AArch64 Linux syscall numbers used by the TUI stub.
mod aarch64_nr {
    pub const WRITE: u64 = 64;
    pub const EXIT: u64 = 93;
    pub const EXIT_GROUP: u64 = 94;
    pub const BRK: u64 = 214;
}

fn dispatch_arm64(
    linux: &mut SyscallStub,
    cpu: &mut binb_arm64::Cpu,
    mem: &mut Memory,
    event: binb_arm64::Event,
) -> Dispatch {
    match event {
        binb_arm64::Event::Syscall => {}
    }
    let nr = cpu.x[8];
    let a0 = cpu.x[0];
    let a1 = cpu.x[1];
    let a2 = cpu.x[2];
    match nr {
        aarch64_nr::WRITE => {
            let fd = a0;
            let buf = a1;
            let len = a2 as usize;
            match mem.read_vec(buf, len) {
                Ok(data) => {
                    if fd == 1 || fd == 2 {
                        linux.stdout.extend_from_slice(&data);
                    }
                    let n = data.len() as u64;
                    cpu.x[0] = n;
                    Dispatch::Continue {
                        note: format!("write({fd}, {buf:#x}, {len}) = {n}"),
                    }
                }
                Err(_) => {
                    cpu.x[0] = (-14i64) as u64; // EFAULT
                    Dispatch::Continue {
                        note: format!("write({fd}, {buf:#x}, {len}) → EFAULT"),
                    }
                }
            }
        }
        aarch64_nr::EXIT | aarch64_nr::EXIT_GROUP => {
            let code = a0 & 0xFF;
            Dispatch::Exit {
                code,
                note: format!("exit({code})"),
            }
        }
        aarch64_nr::BRK => {
            // Reuse the stub's brk arena without going through x86 Cpu.
            let req = a0;
            if req == 0 {
                cpu.x[0] = linux.brk;
                Dispatch::Continue {
                    note: format!("brk(0) = {:#x}", linux.brk),
                }
            } else if req >= linux.heap_base && req <= linux.heap_limit {
                linux.brk = req;
                cpu.x[0] = req;
                Dispatch::Continue {
                    note: format!("brk({req:#x}) = {req:#x}"),
                }
            } else {
                cpu.x[0] = (-12i64) as u64; // ENOMEM
                Dispatch::Continue {
                    note: format!("brk({req:#x}) → ENOMEM"),
                }
            }
        }
        _ => {
            cpu.x[0] = (-38i64) as u64; // ENOSYS
            Dispatch::Continue {
                note: format!("syscall {nr}(a0={a0:#x}, a1={a1:#x}, a2={a2:#x}) → ENOSYS"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use binb_linux::MMAP_BASE;
    use binb_x86::cpu::reg;

    #[test]
    fn demo_x86_exits_cleanly() {
        let mut m = Machine::new(Arch::X86_64, &Machine::default_shellcode(Arch::X86_64));
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, MSG);
        assert_eq!(m.icount(), 10);
    }

    #[test]
    fn demo_arm64_exits_cleanly() {
        let mut m = Machine::new(Arch::Arm64, &Machine::default_shellcode(Arch::Arm64));
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, MSG);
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
    fn mmap_syscall_maps_pages() {
        let mut opts = MachineOptions::default();
        opts.source = "mmap-test".into();
        let code = [
            0xb8, 9, 0, 0, 0, // mov eax, 9
            0x31, 0xff, // xor edi, edi
            0xbe, 0x00, 0x10, 0x00, 0x00, // mov esi, 0x1000
            0xba, 3, 0, 0, 0, // mov edx, 3
            0x41, 0xba, 0x22, 0x00, 0x00, 0x00, // mov r10d, MAP_PRIVATE|ANON
            0x0f, 0x05, // syscall
            0xf4, // hlt
        ];
        let mut m = Machine::with_options(Arch::X86_64, &code, opts);
        while m.halt == Halt::Running && m.icount() < 20 {
            m.step_one();
        }
        let rax = match &m.backend {
            Backend::X86 { cpu, .. } => cpu.gpr[reg::RAX],
            _ => 0,
        };
        assert!(rax == MMAP_BASE || m.halt == Halt::Signal(11));
        assert!(m.mem.peek(MMAP_BASE, &mut [0u8; 1]).is_ok());
    }
}
