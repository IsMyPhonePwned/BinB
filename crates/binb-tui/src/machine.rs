//! Guest machine: memory map, CPU, one-instruction step, Linux syscall stub.

use binb_linux::{Dispatch, SyscallStub};
use binb_mem::{Memory, Perms};
use binb_x86::cpu::{reg, AF, CF, DF, OF, PF, SF, ZF};
use binb_x86::iced_x86::{FlowControl, Formatter, Instruction, IntelFormatter};
use binb_x86::{decode_at, step, Cpu, Mode};

pub const CODE_BASE: u64 = 0x1000_0000;
pub const STACK_TOP: u64 = 0x7FFF_0000;
pub const STACK_SIZE: u64 = 0x10_000;
const MSG: &[u8] = b"Hello from shellcode!\n";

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
    pub gpr: [u64; 16],
    pub rflags: u64,
}

impl Snapshot {
    pub fn from_cpu(cpu: &Cpu) -> Self {
        Self {
            gpr: cpu.gpr,
            rflags: cpu.rflags,
        }
    }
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

    /// Fancy glyph for legends / inspector (may be double-width).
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

    /// Single-column ASCII marker for aligned disasm gutters.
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

pub struct Machine {
    pub mode: Mode,
    pub cpu: Cpu,
    pub mem: Memory,
    pub code_len: u64,
    /// Mapped size of the code image (blob + pad, page-aligned).
    pub code_mapped: u64,
    pub halt: Halt,
    pub log: Vec<LogEntry>,
    pub last: Snapshot,
    pub changed_gpr: [bool; 16],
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
    /// Linux syscall stub (read/write/open/close/brk/mmap/mprotect/exit).
    pub linux: SyscallStub,
    formatter: IntelFormatter,
}

impl Machine {
    #[allow(dead_code)]
    pub fn new(mode: Mode, code: &[u8]) -> Self {
        Self::with_options(mode, code, MachineOptions::default())
    }

    pub fn with_options(mode: Mode, code: &[u8], options: MachineOptions) -> Self {
        let mut formatter = IntelFormatter::new();
        formatter.options_mut().set_hex_prefix("0x");
        formatter.options_mut().set_hex_suffix("");
        formatter.options_mut().set_uppercase_hex(false);
        formatter.options_mut().set_space_after_operand_separator(true);

        let mut m = Self {
            mode,
            cpu: Cpu::new(mode),
            mem: Memory::new(),
            code_len: code.len() as u64,
            code_mapped: 0,
            halt: Halt::Running,
            log: Vec::new(),
            last: Snapshot::from_cpu(&Cpu::new(mode)),
            changed_gpr: [false; 16],
            changed_flags: false,
            last_insn: String::new(),
            last_bytes: Vec::new(),
            insn_history: Vec::new(),
            activity: Vec::new(),
            blob: code.to_vec(),
            options,
            linux: SyscallStub::new(),
            formatter,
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

        let mut cpu = Cpu::new(self.mode);
        cpu.rip = CODE_BASE + entry;
        cpu.gpr[reg::RSP] = STACK_TOP;

        self.linux = SyscallStub::new();
        self.linux.map_heap(&mut mem);

        self.mem = mem;
        self.cpu = cpu;
        self.code_len = code.len() as u64;
        self.code_mapped = map_len;
        self.halt = Halt::Running;
        self.log.clear();
        self.last = Snapshot::from_cpu(&self.cpu);
        self.changed_gpr = [false; 16];
        self.changed_flags = false;
        self.last_insn.clear();
        self.last_bytes.clear();
        self.insn_history.clear();
        self.activity.clear();

        self.push_log(format!(
            "blob {} ({} bytes, {}) @ {CODE_BASE:#x} map={map_len:#x} entry=+{entry:#x} {}-bit{}",
            self.options.source,
            code.len(),
            if self.options.rwx { "RWX" } else { "RX" },
            self.mode.bitness(),
            if entry != 0 { format!(" rip={:#x}", CODE_BASE + entry) } else { String::new() },
        ));
    }

    /// Reload the original blob and reset CPU / memory (TUI `R`).
    pub fn reset(&mut self) {
        self.rebuild_from_blob();
        self.push_log("reset: blob reloaded, CPU/memory restored");
    }

    #[allow(dead_code)]
    pub fn load_blob(&mut self, bytes: Vec<u8>, source: String) {
        self.blob = bytes;
        self.options.source = source;
        self.rebuild_from_blob();
    }

    pub fn default_shellcode(mode: Mode) -> Vec<u8> {
        let len = MSG.len() as u8;
        #[rustfmt::skip]
        let mut code = match mode {
            Mode::Bits64 => vec![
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
            Mode::Bits32 => vec![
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
        };
        code.extend_from_slice(MSG);
        code
    }

    fn push_log(&mut self, text: impl Into<String>) {
        self.log.push(LogEntry { icount: self.cpu.icount, text: text.into() });
        if self.log.len() > 500 {
            self.log.drain(0..self.log.len() - 400);
        }
    }

    pub fn format_insn(&mut self, insn: &Instruction) -> String {
        let mut text = String::new();
        self.formatter.format(insn, &mut text);
        text
    }

    /// Disassemble a window of instructions starting near `rip`.
    pub fn disasm_window(&mut self, before: usize, after: usize) -> Vec<DisasmLine> {
        let rip = self.cpu.rip;
        let mut start = rip.saturating_sub(96);
        if start < CODE_BASE {
            start = CODE_BASE;
        }

        let mut collected: Vec<(u64, String, Vec<u8>, FlowKind, Option<u64>)> = Vec::new();
        let mut addr = start;
        let end = CODE_BASE + self.code_mapped.max(self.code_len);
        while addr < end && collected.len() < before + after + 16 {
            match decode_at(&mut self.cpu, &mut self.mem, addr) {
                Ok(insn) => {
                    let len = insn.len() as u64;
                    let text = self.format_insn(&insn);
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
                    let _ = self.mem.peek(addr, &mut bytes);
                    collected.push((addr, text, bytes, flow, branch));
                    addr += len;
                }
                Err(_) => {
                    collected.push((addr, format!("db ??  <decode @ {addr:#x}>"), vec![], FlowKind::Other, None));
                    break;
                }
            }
        }

        let targets: std::collections::HashSet<u64> =
            collected.iter().filter_map(|(_, _, _, _, t)| *t).collect();

        let rip_idx = collected.iter().position(|(a, _, _, _, _)| *a == rip).unwrap_or(0);
        let from = rip_idx.saturating_sub(before);
        let to = (rip_idx + after + 1).min(collected.len());
        collected[from..to]
            .iter()
            .map(|(a, t, b, f, br)| DisasmLine {
                addr: *a,
                at_rip: *a == rip,
                text: t.clone(),
                bytes: b.clone(),
                flow: *f,
                branch_target: *br,
                is_branch_target: targets.contains(a),
            })
            .collect()
    }

    /// Detail for the instruction currently at RIP (or last executed).
    pub fn insn_detail(&mut self) -> Option<(u64, String, Vec<u8>, FlowKind, Option<u64>, u32)> {
        let addr = self.cpu.rip;
        let insn = decode_at(&mut self.cpu, &mut self.mem, addr).ok()?;
        let text = self.format_insn(&insn);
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

    /// Stack / pointer-sized words with labels relative to RSP.
    pub fn stack_words(&self, count: usize, scroll_rows: usize) -> Vec<MemWord> {
        let ptr = self.mode.ptr_size() as u64;
        let sp = self.cpu.sp();
        // Show some words above SP (already popped / deeper) and below (toward STACK_TOP).
        let start = sp
            .saturating_sub(ptr * 4)
            .saturating_add(ptr * scroll_rows as u64);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let addr = start.saturating_add(ptr * i as u64);
            if addr + ptr > STACK_TOP + ptr {
                break;
            }
            let value = match self.mode {
                Mode::Bits64 => self.mem.read_u64(addr).ok(),
                Mode::Bits32 => self.mem.read_u32(addr).ok().map(u64::from),
            };
            let off = addr as i64 - sp as i64;
            let label = if off == 0 {
                "[rsp]".into()
            } else if off > 0 {
                format!("[rsp+{off:#x}]")
            } else {
                format!("[rsp-{:#x}]", (-off) as u64)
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
            out.push(MemWord { addr, value, label, note });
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

    pub fn flag_bits(&self) -> Vec<(&'static str, bool, bool)> {
        let cur = self.cpu.rflags;
        let prev = self.last.rflags;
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

    pub fn gpr_names(&self) -> &'static [&'static str] {
        match self.mode {
            Mode::Bits64 => &[
                "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
                "r14", "r15",
            ],
            Mode::Bits32 => &["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
        }
    }

    /// Hex dump of `len` bytes at `base`, with per-byte values for colouring.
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
                    Ok(()) => bytes.push(DumpByte { ok: true, value: b[0] }),
                    Err(_) => bytes.push(DumpByte { ok: false, value: 0 }),
                }
            }
            lines.push((addr, bytes));
            offset += row;
        }
        lines
    }

    /// Fraction of the code image that RIP has reached (0.0..=1.0).
    pub fn code_progress(&self) -> f64 {
        if self.code_len == 0 {
            return 0.0;
        }
        let off = self.cpu.rip.saturating_sub(CODE_BASE);
        (off as f64 / self.code_len as f64).clamp(0.0, 1.0)
    }

    /// How deep the stack pointer has gone from STACK_TOP (bytes used).
    pub fn stack_used(&self) -> u64 {
        STACK_TOP.saturating_sub(self.cpu.sp()).min(STACK_SIZE)
    }

    fn record_step_stats(&mut self) {
        if !self.last_insn.is_empty() {
            self.insn_history.push(self.last_insn.clone());
            if self.insn_history.len() > 64 {
                self.insn_history.drain(0..self.insn_history.len() - 48);
            }
        }
        let churn = self.changed_gpr.iter().filter(|&&c| c).count() as u64
            + if self.changed_flags { 2 } else { 0 };
        self.activity.push(churn.max(1));
        if self.activity.len() > 120 {
            self.activity.drain(0..self.activity.len() - 96);
        }
    }

    /// Retire one instruction (or handle a pending syscall event).
    pub fn step_one(&mut self) -> Halt {
        if self.halt != Halt::Running {
            return self.halt;
        }

        let before = Snapshot::from_cpu(&self.cpu);
        let rip = self.cpu.rip;

        // Capture the instruction we are about to execute for the UI.
        if let Ok(insn) = decode_at(&mut self.cpu, &mut self.mem, rip) {
            self.last_insn = self.format_insn(&insn);
            self.last_bytes = vec![0u8; insn.len()];
            let _ = self.mem.peek(rip, &mut self.last_bytes);
        } else {
            self.last_insn = "<decode failed>".into();
            self.last_bytes.clear();
        }

        let event = match step(&mut self.cpu, &mut self.mem) {
            Ok(None) => {
                self.note_diff(&before);
                self.record_step_stats();
                self.push_log(format!("{rip:#x}: {}", self.last_insn));
                return Halt::Running;
            }
            Ok(Some(e)) => e,
            Err(e) => {
                self.note_diff(&before);
                self.record_step_stats();
                let sig = e.signal();
                self.push_log(format!("fault {e:?} at {rip:#x} → signal {sig}"));
                self.halt = Halt::Signal(sig);
                return self.halt;
            }
        };

        self.push_log(format!("{rip:#x}: {} → {event:?}", self.last_insn));
        match self.linux.dispatch(&mut self.cpu, &mut self.mem, event) {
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
        // Include syscall return / side-effects in the highlighted delta.
        self.note_diff(&before);
        self.record_step_stats();
        self.halt
    }

    fn note_diff(&mut self, before: &Snapshot) {
        for i in 0..16 {
            self.changed_gpr[i] = self.cpu.gpr[i] != before.gpr[i];
        }
        self.changed_flags = self.cpu.rflags != before.rflags;
        self.last = before.clone();
        // After noting, `last` holds the *previous* state so the UI can
        // highlight deltas relative to the step that just finished.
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
            self.push_log(format!("budget exhausted after {} instructions", self.cpu.icount));
        }
        self.halt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use binb_linux::MMAP_BASE;

    #[test]
    fn demo_exits_cleanly() {
        let mut m = Machine::new(Mode::Bits64, &Machine::default_shellcode(Mode::Bits64));
        assert_eq!(m.run_until_stop(100), Halt::Exited(0));
        assert_eq!(m.linux.stdout, MSG);
        assert_eq!(m.cpu.icount, 10);
    }

    #[test]
    fn reset_restores_blob() {
        let mut m = Machine::new(Mode::Bits64, &Machine::default_shellcode(Mode::Bits64));
        m.step_one();
        assert!(m.cpu.icount > 0);
        m.reset();
        assert_eq!(m.cpu.icount, 0);
        assert_eq!(m.cpu.rip, CODE_BASE);
        assert_eq!(m.halt, Halt::Running);
    }

    #[test]
    fn mmap_syscall_maps_pages() {
        // mov eax,9; xor edi,edi; mov esi,0x1000; mov edx,3; mov r10d,0x22; syscall; hlt
        // Simplified: just invoke handle via tiny program using our stub through step.
        let mut opts = MachineOptions::default();
        opts.source = "mmap-test".into();
        let code = [
            0xb8, 9, 0, 0, 0, // mov eax, 9
            0x31, 0xff, // xor edi, edi
            0xbe, 0x00, 0x10, 0x00, 0x00, // mov esi, 0x1000
            0xba, 3, 0, 0, 0, // mov edx, 3  PROT_READ|WRITE
            0x41, 0xba, 0x22, 0x00, 0x00, 0x00, // mov r10d, MAP_PRIVATE|ANON
            0x0f, 0x05, // syscall
            0xf4, // hlt
        ];
        let mut m = Machine::with_options(Mode::Bits64, &code, opts);
        while m.halt == Halt::Running && m.cpu.icount < 20 {
            m.step_one();
        }
        // After mmap, rax should be MMAP_BASE; hlt then signals.
        assert!(m.cpu.gpr[reg::RAX] == MMAP_BASE || m.halt == Halt::Signal(11));
        assert!(m.mem.peek(MMAP_BASE, &mut [0u8; 1]).is_ok());
    }
}
