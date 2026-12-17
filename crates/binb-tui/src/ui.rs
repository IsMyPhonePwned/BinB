//! Ratatui layout: disassembly, registers, flags, memory, gauges, sparklines.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, LineGauge, Paragraph, Sparkline, Tabs, Wrap};
use ratatui::Frame;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::machine::{DumpByte, FlowKind, Halt, Machine, MemAccessTint, CODE_BASE};

/// Pad / truncate to a fixed *terminal* column width (handles wide glyphs).
fn fit(s: &str, width: usize) -> String {
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if cols + w > width {
            break;
        }
        out.push(ch);
        cols += w;
    }
    while cols < width {
        out.push(' ');
        cols += 1;
    }
    debug_assert_eq!(UnicodeWidthStr::width(out.as_str()), width);
    out
}

/// Format up to `slots` bytes as fixed `xx ` cells (3 cols each), always `slots` wide.
fn format_hex_cells(bytes: &[u8], slots: usize) -> String {
    let mut s = String::with_capacity(slots * 3);
    for i in 0..slots {
        if i < bytes.len() {
            s.push_str(&format!("{:02x} ", bytes[i]));
        } else {
            s.push_str("   ");
        }
    }
    s
}

// ── palette ──────────────────────────────────────────────────────────────

const BG_PANEL: Color = Color::Rgb(18, 22, 30);
const BORDER: Color = Color::Rgb(55, 70, 95);
const BORDER_HOT: Color = Color::Rgb(90, 160, 255);
const ACCENT: Color = Color::Rgb(80, 200, 255);
const ACCENT2: Color = Color::Rgb(255, 180, 70);
const MUTED: Color = Color::Rgb(110, 120, 140);
const OK: Color = Color::Rgb(80, 220, 140);
const BAD: Color = Color::Rgb(255, 90, 110);
const WARN: Color = Color::Rgb(255, 200, 80);
const RIP_BG: Color = Color::Rgb(255, 220, 90);
const RIP_FG: Color = Color::Rgb(20, 20, 20);
const CHANGE_BG: Color = Color::Rgb(255, 120, 200);
const CHANGE_FG: Color = Color::Rgb(20, 10, 30);
/// Mem-access sparkline palette (quiet → hot), distinct from register-churn pink.
const MEM_SPARK: Color = Color::Rgb(70, 210, 170);
const MEM_SPARK_QUIET: Color = Color::Rgb(40, 100, 90);
const MEM_SPARK_LOW: Color = Color::Rgb(55, 160, 145);
const MEM_SPARK_MID: Color = Color::Rgb(90, 220, 175);
const MEM_SPARK_HIGH: Color = Color::Rgb(200, 230, 100);
const MEM_SPARK_HOT: Color = Color::Rgb(255, 170, 70);
const ZERO: Color = Color::Rgb(60, 68, 85);
const BYTE: Color = Color::Rgb(140, 200, 255);
const RSP_BG: Color = Color::Rgb(60, 140, 255);
const INSN_BG: Color = Color::Rgb(40, 55, 40);
// Timeless / QIRA-style memory access tints (elfbrowser mem-byte-read/write).
const MEM_READ_FG: Color = Color::Rgb(183, 164, 46);
const MEM_READ_BG: Color = Color::Rgb(55, 50, 18);
const MEM_WRITE_FG: Color = Color::Rgb(254, 240, 138);
const MEM_WRITE_BG: Color = Color::Rgb(72, 62, 22);
const MEM_RW_FG: Color = Color::Rgb(251, 146, 60);
const MEM_RW_BG: Color = Color::Rgb(80, 42, 22);
const MEM_PRIOR_W_FG: Color = Color::Rgb(170, 145, 55);
const MEM_PRIOR_W_BG: Color = Color::Rgb(38, 34, 16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemView {
    Code,
    Stack,
    Data,
    Maps,
    Elf,
    Vfs,
}

impl MemView {
    pub fn next(self) -> Self {
        match self {
            Self::Code => Self::Stack,
            Self::Stack => Self::Data,
            Self::Data => Self::Maps,
            Self::Maps => Self::Elf,
            Self::Elf => Self::Vfs,
            Self::Vfs => Self::Code,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Code => 0,
            Self::Stack => 1,
            Self::Data => 2,
            Self::Maps => 3,
            Self::Elf => 4,
            Self::Vfs => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Stack => "stack words",
            Self::Data => "all memory",
            Self::Maps => "maps",
            Self::Elf => "elf",
            Self::Vfs => "vfs",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Disasm,
    Mem,
    Log,
}

impl Focus {
    pub fn next(self) -> Self {
        match self {
            Self::Disasm => Self::Mem,
            Self::Mem => Self::Log,
            Self::Log => Self::Disasm,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Disasm => "disasm",
            Self::Mem => "memory",
            Self::Log => "log",
        }
    }
}

pub struct UiState {
    pub mem_view: MemView,
    pub log_scroll: usize,
    /// Byte/row scroll within the memory panel.
    pub mem_scroll: usize,
    /// Extra lines above/below RIP in the disasm pane.
    pub disasm_scroll: isize,
    pub focus: Focus,
    /// Frame counter for pulse / blink animations.
    pub tick: u64,
    /// When set, auto-step every N ticks.
    pub auto_step: bool,
    pub flash_until: u64,
    /// Line buffer while [`Halt::NeedsStdin`] prompts for guest input.
    pub stdin_line: String,
    /// When set, capturing a goto-address hex string (`G`).
    pub goto_line: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            mem_view: MemView::Stack,
            log_scroll: 0,
            mem_scroll: 0,
            disasm_scroll: 0,
            focus: Focus::Disasm,
            tick: 0,
            auto_step: false,
            flash_until: 0,
            stdin_line: String::new(),
            goto_line: None,
        }
    }
}

impl UiState {
    pub fn bump_flash(&mut self) {
        self.flash_until = self.tick.saturating_add(6);
    }

    fn pulsing(&self) -> bool {
        self.tick < self.flash_until && (self.tick % 2 == 0)
    }

    pub fn scroll_focused(&mut self, dir: i32) {
        match self.focus {
            Focus::Disasm => {
                self.disasm_scroll = (self.disasm_scroll + dir as isize).clamp(-40, 40);
            }
            Focus::Mem => {
                if dir < 0 {
                    self.mem_scroll = self.mem_scroll.saturating_add((-dir) as usize);
                } else {
                    self.mem_scroll = self.mem_scroll.saturating_sub(dir as usize);
                }
            }
            Focus::Log => {
                if dir > 0 {
                    self.log_scroll = self.log_scroll.saturating_add(dir as usize);
                } else {
                    self.log_scroll = self.log_scroll.saturating_sub((-dir) as usize);
                }
            }
        }
    }

    /// Scroll the hex/"all memory" view so `addr` is near the top (row-aligned).
    pub fn goto_addr(&mut self, machine: &Machine, addr: u64) -> bool {
        let Some(flat) = machine.addr_to_flat(addr) else {
            return false;
        };
        self.mem_view = MemView::Data;
        self.mem_scroll = flat / 16;
        self.focus = Focus::Mem;
        true
    }

    /// Jump hex view to the start of the previous/next mapped segment (`dir` = ±1).
    pub fn jump_segment(&mut self, machine: &Machine, dir: i32) {
        let segs = machine.mapped_segments();
        if segs.is_empty() {
            return;
        }
        let cur_addr = machine
            .flat_to_addr(self.mem_scroll.saturating_mul(16))
            .unwrap_or(segs[0].0);
        let idx = machine.segment_index_of(cur_addr).unwrap_or(0);
        let next = if dir >= 0 {
            (idx + 1) % segs.len()
        } else if idx == 0 {
            segs.len() - 1
        } else {
            idx - 1
        };
        let _ = self.goto_addr(machine, segs[next].0);
    }
}

fn panel(title: impl Into<String>, hot: bool) -> Block<'static> {
    let border = if hot { BORDER_HOT } else { BORDER };
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border))
        .style(Style::default().bg(BG_PANEL))
        .title(Span::styled(
            format!(" {} ", title.into()),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
}

pub fn draw(frame: &mut Frame, machine: &mut Machine, ui: &UiState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            // mem + Δregs stacked (+ timeline when timeless)
            Constraint::Length(3),
            Constraint::Min(14),
            Constraint::Length(6),
            Constraint::Length(1),
        ])
        .split(frame.area());

    draw_header(frame, root[0], machine, ui);
    draw_gauges(frame, root[1], machine);
    draw_main(frame, root[2], machine, ui);
    draw_bottom(frame, root[3], machine, ui);
    draw_footer(frame, root[4], machine, ui);
}

fn draw_header(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    let halt_span = match machine.halt {
        Halt::Running if ui.auto_step => Span::styled(
            " ⚡ AUTO ",
            Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD),
        ),
        Halt::Running => Span::styled(
            " ● RUN ",
            Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD),
        ),
        Halt::Exited(c) => Span::styled(
            format!(" ■ EXIT {c} "),
            Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Halt::Signal(s) => Span::styled(
            format!(" ✗ SIG {s} "),
            Style::default().fg(Color::White).bg(BAD).add_modifier(Modifier::BOLD),
        ),
        Halt::Budget => Span::styled(
            " ⏱ BUDGET ",
            Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD),
        ),
        Halt::NeedsStdin(n) => Span::styled(
            format!(" ◌ STDIN {n} "),
            Style::default().fg(Color::Black).bg(ACCENT2).add_modifier(Modifier::BOLD),
        ),
    };
    let timeless_span = if machine.trace.enabled || !machine.trace.is_empty() {
        let cur = machine.trace_view_index().unwrap_or(0);
        let n = machine.trace.len().max(1);
        let mode = if !machine.trace.enabled {
            "OFF"
        } else if machine.trace_at_tip() {
            "REC"
        } else {
            "SEEK"
        };
        let (fg, bg) = if mode == "SEEK" {
            (Color::Black, Color::Rgb(255, 200, 80))
        } else if mode == "REC" {
            (Color::Black, Color::Rgb(255, 180, 60))
        } else {
            (MUTED, Color::Rgb(40, 44, 55))
        };
        Span::styled(
            format!(" {mode} {cur}/{} ", n),
            Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(" t:timeless ", Style::default().fg(MUTED))
    };

    let rip = if machine.bitness() == 64 {
        format!("{:#018x}", machine.pc())
    } else {
        format!("{:#010x}", machine.pc() as u32)
    };

    let pulse = ui.pulsing();
    let insn_style = if pulse {
        Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD)
    };
    let insn = if machine.last_insn.is_empty() {
        "  press Space to step  ".to_string()
    } else {
        format!("  {}  ", machine.last_insn)
    };

    let bytes: String = machine
        .last_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");

    let blob_name = fit(&machine.options.source, 28);
    let line1 = Line::from(vec![
        Span::styled(
            " binb ",
            Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {} ", machine.arch.name()),
            Style::default().fg(ACCENT).bg(Color::Rgb(30, 40, 55)),
        ),
        if machine.is_elf() {
            Span::styled(
                " ELF ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT2)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw("")
        },
        Span::raw(" "),
        halt_span,
        Span::raw(" "),
        timeless_span,
        Span::raw("  "),
        Span::styled(format!("{} ", machine.arch.pc_name()), Style::default().fg(MUTED)),
        Span::styled(rip, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::raw("  "),
        Span::styled("retired ", Style::default().fg(MUTED)),
        Span::styled(
            format!("{}", machine.icount()),
            Style::default().fg(OK).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!(
                "blob {:>5}B map:{:#x}",
                machine.code_len, machine.code_mapped
            ),
            Style::default().fg(BYTE),
        ),
        Span::raw("  "),
        Span::styled(machine.sched_label(), Style::default().fg(MUTED)),
    ]);

    let line2 = Line::from(vec![
        Span::styled(" src ", Style::default().fg(MUTED)),
        Span::styled(blob_name, Style::default().fg(ACCENT2)),
        Span::styled("  last ", Style::default().fg(MUTED)),
        Span::styled(
            if bytes.is_empty() { "··".into() } else { fit(&bytes, 24) },
            Style::default().fg(BYTE),
        ),
        Span::raw(" "),
        Span::styled(insn, insn_style),
    ]);

    let syscall_text = machine
        .last_syscall
        .as_deref()
        .unwrap_or("— no syscall yet —");
    let line3 = Line::from(vec![
        Span::styled(
            " syscall ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT2)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            fit(syscall_text, area.width.saturating_sub(14) as usize),
            Style::default()
                .fg(if machine.last_syscall.is_some() {
                    Color::White
                } else {
                    MUTED
                })
                .add_modifier(if machine.last_syscall.is_some() {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        ),
    ]);

    frame.render_widget(
        Paragraph::new(vec![line1, line2, line3])
            .block(panel(
                "status",
                matches!(machine.halt, Halt::Running | Halt::NeedsStdin(_)),
            )),
        area,
    );
}

fn draw_gauges(frame: &mut Frame, area: Rect, machine: &Machine) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Percentage(25),
            Constraint::Percentage(35),
        ])
        .split(area);

    let code_pct = (machine.code_progress() * 100.0) as u16;
    frame.render_widget(
        LineGauge::default()
            .filled_style(Style::default().fg(ACCENT).bg(Color::Rgb(25, 35, 50)))
            .unfilled_style(Style::default().fg(Color::Rgb(35, 45, 60)))
            .label(Line::from(Span::styled(
                format!(" code {code_pct}% "),
                Style::default().fg(ACCENT),
            )))
            .ratio(machine.code_progress())
            .filled_symbol(symbols::line::THICK_HORIZONTAL)
            .unfilled_symbol(symbols::line::THICK_HORIZONTAL),
        cols[0],
    );

    let used = machine.stack_used();
    let stack_ratio = (used as f64 / machine.stack_size_bytes() as f64).clamp(0.0, 1.0);
    frame.render_widget(
        LineGauge::default()
            .filled_style(Style::default().fg(RSP_BG).bg(Color::Rgb(25, 35, 50)))
            .unfilled_style(Style::default().fg(Color::Rgb(35, 45, 60)))
            .label(Line::from(Span::styled(
                format!(" stack {used:#x} "),
                Style::default().fg(RSP_BG),
            )))
            .ratio(stack_ratio)
            .filled_symbol(symbols::line::THICK_HORIZONTAL)
            .unfilled_symbol(symbols::line::THICK_HORIZONTAL),
        cols[1],
    );

    // Right column: timeline (optional) → mem → Δregs (stacked).
    let timeless = machine.trace.enabled || !machine.trace.is_empty();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if timeless {
            vec![
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ]
        } else {
            vec![
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(0),
            ]
        })
        .split(cols[2]);
    if timeless {
        frame.render_widget(Paragraph::new(timeless_timeline_line(machine)), rows[0]);
        render_mem_spark(frame, rows[1], &machine.mem_activity);
        render_labeled_spark(frame, rows[2], "Δregs", CHANGE_BG, &machine.activity);
    } else {
        render_mem_spark(frame, rows[0], &machine.mem_activity);
        render_labeled_spark(frame, rows[1], "Δregs", CHANGE_BG, &machine.activity);
    }
}

fn render_labeled_spark(
    frame: &mut Frame,
    area: Rect,
    label: &'static str,
    color: Color,
    samples: &[u64],
) {
    let label_w = (label.chars().count() + 1) as u16;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(label_w.max(4)), Constraint::Min(3)])
        .split(area);
    let data = spark_tail(samples, cols[1].width.max(1) as usize);
    frame.render_widget(
        Paragraph::new(Span::styled(
            format!(" {label}"),
            Style::default().fg(color),
        )),
        cols[0],
    );
    frame.render_widget(
        Sparkline::default()
            .data(&data)
            .max(16)
            .style(Style::default().fg(color)),
        cols[1],
    );
}

/// Mem sparkline with per-sample colors (teal → lime → amber by intensity).
fn render_mem_spark(frame: &mut Frame, area: Rect, samples: &[u64]) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(4), Constraint::Min(3)])
        .split(area);
    let width = cols[1].width.max(1) as usize;
    let data = spark_tail(samples, width);
    frame.render_widget(
        Paragraph::new(Span::styled(" mem", Style::default().fg(MEM_SPARK))),
        cols[0],
    );

    let bars: Vec<Span<'static>> = data
        .iter()
        .map(|&v| {
            Span::styled(
                spark_glyph(v, 16).to_string(),
                Style::default().fg(mem_spark_color(v)),
            )
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(bars)), cols[1]);
}

fn mem_spark_color(v: u64) -> Color {
    match v {
        0..=1 => MEM_SPARK_QUIET,
        2..=4 => MEM_SPARK_LOW,
        5..=7 => MEM_SPARK_MID,
        8..=11 => MEM_SPARK_HIGH,
        _ => MEM_SPARK_HOT,
    }
}

fn spark_glyph(v: u64, max: u64) -> char {
    const GLYPHS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = max.max(1);
    let idx = ((v.min(max) as f64 / max as f64) * (GLYPHS.len() - 1) as f64).round() as usize;
    GLYPHS[idx.min(GLYPHS.len() - 1)]
}

/// Last `width` samples (or `[0]` if empty) so long runs stay in sync with the widget.
fn spark_tail(samples: &[u64], width: usize) -> Vec<u64> {
    let width = width.max(1);
    if samples.is_empty() {
        vec![0]
    } else {
        let start = samples.len().saturating_sub(width);
        samples[start..].to_vec()
    }
}

fn timeless_timeline_line(machine: &Machine) -> Line<'static> {
    let n = machine.trace.len();
    let cur = machine.trace_view_index().unwrap_or(0);
    let width = 14usize;
    let mut bar = String::with_capacity(width);
    if n == 0 {
        bar.push_str(&"·".repeat(width));
    } else {
        let pos = ((cur as f64 / (n.saturating_sub(1).max(1) as f64)) * (width.saturating_sub(1) as f64))
            .round() as usize;
        for i in 0..width {
            if i == pos {
                bar.push('◆');
            } else if i < pos {
                bar.push('━');
            } else {
                bar.push('─');
            }
        }
    }
    let (reads, writes) = machine.trace.access_counts(cur);
    let rip = machine
        .trace
        .get(cur)
        .map(|e| e.rip)
        .unwrap_or_else(|| machine.pc());
    let mode = if !machine.trace.enabled {
        "off"
    } else if machine.trace_at_tip() {
        "rec"
    } else {
        "seek"
    };
    Line::from(vec![
        Span::styled(format!(" {mode} "), Style::default().fg(Color::Black).bg(ACCENT2).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {bar} "), Style::default().fg(ACCENT2)),
        Span::styled(format!("{cur}/{n} "), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{:#x} ", rip), Style::default().fg(MUTED)),
        Span::styled(
            format!(" R {reads} "),
            Style::default().fg(MEM_READ_FG).bg(MEM_READ_BG),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" W {writes} "),
            Style::default()
                .fg(Color::Black)
                .bg(MEM_WRITE_FG)
                .add_modifier(Modifier::BOLD),
        ),
    ])
}

fn draw_main(frame: &mut Frame, area: Rect, machine: &mut Machine, ui: &UiState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(24), Constraint::Percentage(30)])
        .split(area);

    draw_disasm(frame, cols[0], machine, ui);
    draw_regs(frame, cols[1], machine, ui);
    draw_memory(frame, cols[2], machine, ui);
}

fn mnemonic_color(text: &str) -> Color {
    let m = text.split_whitespace().next().unwrap_or("");
    match m {
        "syscall" | "sysenter" | "int" | "hlt" | "ud2" => BAD,
        "call" | "ret" | "jmp" | "je" | "jne" | "jz" | "jnz" | "ja" | "jb" | "jl" | "jg" | "jle" | "jge"
        | "js" | "jns" | "jo" | "jno" | "jae" | "jbe" | "loop" | "jecxz" | "jrcxz" => ACCENT2,
        "mov" | "lea" | "push" | "pop" | "xchg" | "movzx" | "movsx" | "movsxd" => ACCENT,
        "xor" | "and" | "or" | "not" | "test" | "cmp" | "add" | "sub" | "inc" | "dec" | "imul" | "mul"
        | "div" | "idiv" | "shl" | "shr" | "sar" | "rol" | "ror" => OK,
        "nop" | "pause" => MUTED,
        _ if m.starts_with('j') => ACCENT2,
        _ if m.starts_with('p') || m.starts_with("xmm") || m.contains("xmm") => Color::Rgb(180, 140, 255),
        _ => Color::White,
    }
}

fn draw_disasm(frame: &mut Frame, area: Rect, machine: &mut Machine, ui: &UiState) {
    let focused = ui.focus == Focus::Disasm;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(5)])
        .split(area);

    // Header + list share the same fixed columns:
    // gutter(3) addr(11) hex(15*3=45) mnemonic…
    const HEX_SLOTS: usize = 15;
    let rows = chunks[0].height.saturating_sub(3) as usize; // border + header
    let before = ((rows / 3) as isize + ui.disasm_scroll).clamp(0, 40) as usize;
    let after = rows.saturating_sub(before + 1);
    let window = machine.disasm_window(before, after.max(1));
    let pulse = ui.pulsing();

    let mut lines: Vec<Line> = vec![Line::from(vec![
        Span::styled("TF> ", Style::default().fg(MUTED).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{:<11}", "address"), Style::default().fg(MUTED)),
        Span::styled(fit("bytes", HEX_SLOTS * 3), Style::default().fg(MUTED)),
        Span::styled(" instruction", Style::default().fg(MUTED)),
    ])];

    for line in window {
        let hex = format_hex_cells(&line.bytes, HEX_SLOTS);
        let mcolor = mnemonic_color(&line.text);
        let tgt = if line.is_branch_target { '*' } else { ' ' };
        let flow = line.flow.col();
        let rip_mark = if line.at_rip { '>' } else { ' ' };
        let gutter = format!("{tgt}{flow}{rip_mark}");
        let addr = format!("{:#010x}", line.addr);
        let branch_note = line
            .branch_target
            .map(|t| {
                let rel = t as i64 - line.addr as i64;
                if rel >= 0 {
                    format!(" -> {t:#x} (+{rel:#x})")
                } else {
                    format!(" -> {t:#x} (-{:#x})", (-rel) as u64)
                }
            })
            .unwrap_or_default();
        let insn = fit(&format!("{}{branch_note}", line.text), 48);

        if line.at_rip {
            let bg = if pulse { Color::Rgb(255, 240, 140) } else { RIP_BG };
            let style = Style::default().fg(RIP_FG).bg(bg).add_modifier(Modifier::BOLD);
            lines.push(Line::from(vec![
                Span::styled(format!("{gutter} "), style),
                Span::styled(format!("{addr} "), style),
                Span::styled(hex, style),
                Span::styled(insn, style),
            ]));
        } else {
            let flow_color = match line.flow {
                FlowKind::Jump | FlowKind::Cond => ACCENT2,
                FlowKind::Call => Color::Rgb(255, 140, 90),
                FlowKind::Ret => Color::Rgb(140, 200, 255),
                FlowKind::Interrupt => BAD,
                _ => MUTED,
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{tgt}"), Style::default().fg(if line.is_branch_target { ACCENT2 } else { MUTED })),
                Span::styled(format!("{flow}"), Style::default().fg(flow_color)),
                Span::styled(format!("{rip_mark} "), Style::default().fg(MUTED)),
                Span::styled(format!("{addr} "), Style::default().fg(MUTED)),
                Span::styled(hex, Style::default().fg(BYTE)),
                Span::styled(fit(&line.text, 28), Style::default().fg(mcolor)),
                Span::styled(fit(&branch_note, 20), Style::default().fg(ACCENT2)),
            ]));
        }
    }

    let title = if focused {
        format!("disasm [focus] scroll={:+}", ui.disasm_scroll)
    } else {
        "disassembly  [f]".into()
    };
    frame.render_widget(Paragraph::new(lines).block(panel(title, focused)), chunks[0]);

    let mut detail: Vec<Line> = Vec::new();
    if let Some((addr, text, bytes, flow, branch, len)) = machine.insn_detail() {
        detail.push(Line::from(vec![
            Span::styled(format!(" @{addr:#010x}"), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  len={len:<2}  "), Style::default().fg(MUTED)),
            Span::styled(
                format!("{} {}", flow.glyph(), fit(&text, 40)),
                Style::default().fg(mnemonic_color(&text)).add_modifier(Modifier::BOLD),
            ),
        ]));
        let mut byte_spans = vec![Span::styled(" bytes ", Style::default().fg(MUTED))];
        for (i, b) in bytes.iter().enumerate() {
            let bg = if i == 0 { Color::Rgb(40, 80, 60) } else { Color::Rgb(30, 40, 55) };
            byte_spans.push(Span::styled(
                format!("{i:>2}:{b:02x} "),
                Style::default().fg(BYTE).bg(bg),
            ));
        }
        detail.push(Line::from(byte_spans));
        detail.push(Line::from(vec![
            Span::styled(" raw   ", Style::default().fg(MUTED)),
            Span::styled(format_hex_cells(&bytes, HEX_SLOTS), Style::default().fg(ACCENT)),
            match branch {
                Some(t) => Span::styled(format!(" target {t:#010x}"), Style::default().fg(ACCENT2)),
                None => Span::styled(
                    format!(" next   {:#010x}", addr + len as u64),
                    Style::default().fg(MUTED),
                ),
            },
        ]));
        detail.push(Line::from(vec![
            Span::styled(" keys  ", Style::default().fg(MUTED)),
            Span::styled("*tgt ", Style::default().fg(ACCENT2)),
            Span::styled("J=jmp ", Style::default().fg(ACCENT2)),
            Span::styled("?=jcc ", Style::default().fg(WARN)),
            Span::styled("C=call ", Style::default().fg(Color::Rgb(255, 140, 90))),
            Span::styled("R=ret ", Style::default().fg(BYTE)),
            Span::styled(">=RIP", Style::default().fg(RIP_BG)),
        ]));
    } else {
        detail.push(Line::from(Span::styled(" no instruction at RIP", Style::default().fg(BAD))));
    }
    frame.render_widget(Paragraph::new(detail).block(panel("insn @ PC", focused)), chunks[1]);
}

fn bit_bar(val: u64, width: usize) -> String {
    // Compact nibbles: show high activity as ▁▂▃▄▅▆▇█ per nibble group.
    let nibbles = (0..16)
        .rev()
        .map(|i| ((val >> (i * 4)) & 0xf) as u8)
        .collect::<Vec<_>>();
    let step = (16usize).div_ceil(width.max(1));
    let mut s = String::new();
    for chunk in nibbles.chunks(step) {
        let avg = chunk.iter().map(|&n| n as u32).sum::<u32>() / chunk.len() as u32;
        let ch = match avg {
            0 => '·',
            1..=3 => '▂',
            4..=7 => '▄',
            8..=11 => '▆',
            _ => '█',
        };
        s.push(ch);
    }
    s
}

fn draw_regs(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    let names = machine.reg_names();
    let pulse = ui.pulsing();
    let mut lines: Vec<Line> = Vec::new();

    for (i, name) in names.iter().enumerate() {
        let val = machine.reg(i);
        let prev = machine.last.regs[i];
        let changed = machine.changed_regs[i];
        let bar = bit_bar(val, 8);

        let (name_style, val_style) = if changed && pulse {
            (
                Style::default().fg(CHANGE_FG).bg(CHANGE_BG).add_modifier(Modifier::BOLD),
                Style::default().fg(CHANGE_FG).bg(CHANGE_BG).add_modifier(Modifier::BOLD),
            )
        } else if changed {
            (
                Style::default().fg(CHANGE_BG).add_modifier(Modifier::BOLD),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            )
        } else if val == 0 {
            (Style::default().fg(MUTED), Style::default().fg(ZERO))
        } else {
            (Style::default().fg(ACCENT), Style::default().fg(Color::White))
        };

        let val_txt = if machine.bitness() == 64 {
            format!("{val:016x}")
        } else {
            format!("{:08x}", val as u32)
        };

        let mut spans = vec![
            Span::styled(format!("{name:>3} "), name_style),
            Span::styled(val_txt, val_style),
            Span::styled(format!(" {bar}"), Style::default().fg(if changed { CHANGE_BG } else { MUTED })),
        ];
        if changed {
            let delta = if machine.bitness() == 64 {
                format!(" <-{prev:x}")
            } else {
                format!(" <-{:x}", prev as u32)
            };
            spans.push(Span::styled(fit(&delta, 18), Style::default().fg(ACCENT2)));
        }
        lines.push(Line::from(spans));
    }

    // Flag LED row — fixed 4-column slots so the row never shifts.
    lines.push(Line::from(""));
    let mut flag_spans = vec![Span::styled("FLG ", Style::default().fg(MUTED))];
    for (name, on, changed) in machine.flag_bits() {
        let cell = format!("{name:<2}"); // CF/PF/… always 2 cols
        let (text, style) = if on && changed && pulse {
            (format!("[{cell}]"), Style::default().fg(RIP_FG).bg(WARN).add_modifier(Modifier::BOLD))
        } else if on && changed {
            (format!("[{cell}]"), Style::default().fg(WARN).add_modifier(Modifier::BOLD))
        } else if on {
            (format!("|{cell}|"), Style::default().fg(OK).add_modifier(Modifier::BOLD))
        } else {
            (format!(" {cell} "), Style::default().fg(ZERO))
        };
        flag_spans.push(Span::styled(format!("{text} "), style));
    }
    lines.push(Line::from(flag_spans));
    let mut flag_word = vec![
        Span::styled(format!("{} ", machine.arch.flags_name()), Style::default().fg(MUTED)),
        Span::styled(
            format!("{:08x}", machine.flags_word()),
            if machine.changed_flags {
                Style::default().fg(WARN).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            },
        ),
    ];
    if let Some(mxcsr) = machine.mxcsr() {
        flag_word.push(Span::styled("  mxcsr ", Style::default().fg(MUTED)));
        flag_word.push(Span::styled(format!("{mxcsr:08x}"), Style::default().fg(Color::White)));
    }
    lines.push(Line::from(flag_word));

    // Vector regs as mini colour strips — fixed 2 hex chars per byte, gutter after byte 7.
    for (label, v) in machine.vector_preview(4) {
        let bytes = v.to_le_bytes();
        let mut spans = vec![Span::styled(format!("{label:<4} "), Style::default().fg(MUTED))];
        for (bi, b) in bytes.iter().enumerate() {
            if bi == 8 {
                spans.push(Span::styled(" ", Style::default().fg(MUTED)));
            }
            let heat = (*b as u16 * 3 / 2).min(255) as u8;
            let fg = if *b == 0 {
                ZERO
            } else {
                Color::Rgb(80 + heat / 3, 140, 255u8.saturating_sub(heat / 4))
            };
            spans.push(Span::styled(format!("{b:02x}"), Style::default().fg(fg)));
        }
        lines.push(Line::from(spans));
    }

    frame.render_widget(
        Paragraph::new(lines).block(panel("registers", machine.changed_regs.iter().any(|&c| c) || machine.changed_flags)),
        area,
    );
}

fn draw_memory(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    let focused = ui.focus == Focus::Mem;
    let timeless = machine.trace.enabled || !machine.trace.is_empty();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(if timeless { 1 } else { 2 }),
            Constraint::Min(6),
            Constraint::Length(if timeless { 5 } else { 4 }),
        ])
        .split(area);

    let tabs = Tabs::new(vec![
        " code ", " stack ", " mem ", " maps ", " elf ", " vfs ",
    ])
        .select(ui.mem_view.index())
        .style(Style::default().fg(MUTED).bg(BG_PANEL))
        .highlight_style(Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD))
        .divider(Span::styled("│", Style::default().fg(BORDER)))
        .block(panel(
            format!(
                "{}memory [s] · {}{}",
                if focused { "▶ " } else { "" },
                ui.mem_view.label(),
                if focused { "  [focus]" } else { "" }
            ),
            focused,
        ));
    frame.render_widget(tabs, rows[0]);

    if timeless {
        frame.render_widget(Paragraph::new(timeless_hint_line(machine)), rows[1]);
    } else if matches!(ui.mem_view, MemView::Data) {
        frame.render_widget(Paragraph::new(all_mem_hint_line(machine, ui)), rows[1]);
    } else {
        frame.render_widget(Paragraph::new(region_strip(machine)), rows[1]);
    }

    let body_rows = rows[2].height.saturating_sub(2) as usize;
    let body_lines = match ui.mem_view {
        MemView::Stack => stack_view_lines(machine, ui, body_rows),
        MemView::Maps => maps_view_lines(machine),
        MemView::Elf => elf_view_lines(machine),
        MemView::Vfs => vfs_view_lines(machine, ui, body_rows),
        MemView::Code | MemView::Data => hex_view_lines(machine, ui, body_rows),
    };
    let mut legend = vec![
        Span::styled(
            format!(" ■{} ", machine.arch.pc_name()),
            Style::default().fg(RIP_FG).bg(RIP_BG),
        ),
        Span::styled(
            format!(" ■{} ", machine.arch.sp_name().to_ascii_uppercase()),
            Style::default().fg(Color::White).bg(RSP_BG),
        ),
    ];
    if timeless {
        legend.extend([
            Span::styled("  R  ", Style::default().fg(MEM_READ_FG).bg(MEM_READ_BG)),
            Span::raw(" "),
            Span::styled(
                "  W  ",
                Style::default()
                    .fg(Color::Black)
                    .bg(MEM_WRITE_FG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                " RW ",
                Style::default()
                    .fg(MEM_RW_FG)
                    .bg(MEM_RW_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(" ·w ", Style::default().fg(MEM_PRIOR_W_FG).bg(MEM_PRIOR_W_BG)),
            Span::styled("  access", Style::default().fg(MUTED)),
        ]);
    } else {
        legend.push(Span::styled(" ◆code  ↑↓ ", Style::default().fg(MUTED)));
    }

    frame.render_widget(
        Paragraph::new(body_lines).block(
            Block::default()
                .borders(Borders::LEFT | Borders::RIGHT | Borders::BOTTOM)
                .border_style(Style::default().fg(if focused { BORDER_HOT } else { BORDER }))
                .style(Style::default().bg(BG_PANEL))
                .title(Span::styled(
                    format!(" {}  scroll={} ", ui.mem_view.label(), ui.mem_scroll),
                    Style::default().fg(MUTED),
                ))
                .title_bottom(Line::from(legend)),
        ),
        rows[2],
    );

    frame.render_widget(
        Paragraph::new(memory_footer_lines(machine))
            .wrap(Wrap { trim: false })
            .block(panel(
                if timeless {
                    "timeless · stdout"
                } else {
                    "stdout · trail"
                },
                false,
            )),
        rows[3],
    );
}

fn timeless_hint_line(machine: &Machine) -> Line<'static> {
    let cur = machine.trace_view_index().unwrap_or(0);
    let entry = machine.trace.get(cur);
    let insn_rip = entry.map(|e| e.rip).unwrap_or(0);
    let sys = entry.map(|e| e.is_syscall).unwrap_or(false);
    let tip = machine.trace_at_tip();
    Line::from(vec![
        Span::styled(
            if tip { " live tip " } else { " scrubbing " },
            Style::default()
                .fg(Color::Black)
                .bg(if tip { OK } else { WARN })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" insn@{insn_rip:#x} "),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        if sys {
            Span::styled(" syscall ", Style::default().fg(Color::Black).bg(BAD))
        } else {
            Span::raw("")
        },
        Span::styled("  ← back  → fwd  t toggle  ", Style::default().fg(MUTED)),
        Span::styled("stack/bytes show R·W tints", Style::default().fg(ACCENT2)),
    ])
}

fn memory_footer_lines(machine: &Machine) -> Vec<Line<'static>> {
    let mut out_lines: Vec<Line> = Vec::new();
    let accesses = machine.current_trace_accesses();
    if !accesses.is_empty() {
        let mut parts: Vec<Span> = vec![
            Span::styled(" this insn ", Style::default().fg(Color::Black).bg(ACCENT2).add_modifier(Modifier::BOLD)),
            Span::raw(" "),
        ];
        for (i, acc) in accesses.iter().take(5).enumerate() {
            if i > 0 {
                parts.push(Span::styled("  │  ", Style::default().fg(BORDER)));
            }
            let (label, style) = if acc.is_write {
                (
                    " W ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(MEM_WRITE_FG)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                (" R ", Style::default().fg(MEM_READ_FG).bg(MEM_READ_BG))
            };
            parts.push(Span::styled(label, style));
            // Keep a clear gap between the tinted badge and the address.
            parts.push(Span::raw("  "));
            parts.push(Span::styled(
                format!("{:#x}", acc.addr),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ));
            parts.push(Span::styled(
                format!("+{}", acc.size),
                Style::default().fg(MUTED),
            ));
            if let Some(d) = acc.data {
                parts.push(Span::styled(format!("  = {d:#x}"), Style::default().fg(ACCENT2)));
            }
        }
        if accesses.len() > 5 {
            parts.push(Span::styled(
                format!("  +{} more", accesses.len() - 5),
                Style::default().fg(MUTED),
            ));
        }
        out_lines.push(Line::from(parts));
    } else if machine.trace.enabled || !machine.trace.is_empty() {
        out_lines.push(Line::from(Span::styled(
            " this insn · no memory accesses — step or scrub to a load/store",
            Style::default().fg(MUTED),
        )));
    }

    let out = String::from_utf8_lossy(&machine.linux.stdout);
    if out.is_empty() && out_lines.is_empty() {
        out_lines.push(Line::from(Span::styled(
            "∅ stdout empty",
            Style::default().fg(MUTED),
        )));
    } else {
        for l in out.lines().rev().take(2).collect::<Vec<_>>().into_iter().rev() {
            out_lines.push(Line::from(vec![
                Span::styled("out ", Style::default().fg(MUTED)),
                Span::styled(l.to_string(), Style::default().fg(OK)),
            ]));
        }
    }
    let recent: String = machine
        .insn_history
        .iter()
        .rev()
        .take(5)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.split_whitespace().next().unwrap_or("?"))
        .collect::<Vec<_>>()
        .join(" → ");
    if !recent.is_empty() {
        out_lines.push(Line::from(vec![
            Span::styled("trail ", Style::default().fg(MUTED)),
            Span::styled(recent, Style::default().fg(ACCENT2).bg(INSN_BG)),
        ]));
    }
    out_lines
}

fn format_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn open_flags_label(flags: u32) -> &'static str {
    match flags & 0o3 {
        0 => "RDONLY",
        1 => "WRONLY",
        2 => "RDWR",
        _ => "?",
    }
}

fn vfs_view_lines(machine: &Machine, ui: &UiState, rows: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let vfs = &machine.linux.vfs;
    let has_sysroot = vfs.has_sysroot();
    let mem_files = vfs.list_in_memory_files();
    let accessed = vfs.list_accessed_paths();
    let fds = machine.linux.fd_table.list();

    lines.push(Line::from(vec![
        Span::styled(
            " VFS ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT2)
                .add_modifier(Modifier::BOLD),
        ),
        if has_sysroot {
            Span::styled(
                " sysroot ",
                Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(" mem-only ", Style::default().fg(MUTED).bg(Color::Rgb(40, 44, 55)))
        },
        Span::styled(
            format!(
                "  mem={}  seen={}  fds={} ",
                mem_files.len(),
                accessed.len(),
                fds.len()
            ),
            Style::default().fg(MUTED),
        ),
    ]));

    match vfs.sysroot_path().or(machine.sysroot.as_deref()) {
        Some(root) => lines.push(Line::from(vec![
            Span::styled(" host ", Style::default().fg(MUTED)),
            Span::styled(fit(root, 56), Style::default().fg(OK)),
        ])),
        None => lines.push(Line::from(Span::styled(
            " host  (no --sysroot — use vfs.add_file / in-memory only)",
            Style::default().fg(MUTED),
        ))),
    }

    // Stdio + open guest fds.
    lines.push(Line::from(Span::styled(
        " ── open fds ──",
        Style::default().fg(MUTED),
    )));
    lines.push(Line::from(vec![
        Span::styled(format!("{:<5}", "fd"), Style::default().fg(MUTED)),
        Span::styled(format!("{:<8}", "mode"), Style::default().fg(MUTED)),
        Span::styled(format!("{:<10}", "pos/size"), Style::default().fg(MUTED)),
        Span::styled("path", Style::default().fg(MUTED)),
    ]));
    for (fd, path) in [(0u32, "<stdin>"), (1, "<stdout>"), (2, "<stderr>")] {
        lines.push(Line::from(vec![
            Span::styled(format!("{fd:<5}"), Style::default().fg(ACCENT)),
            Span::styled(format!("{:<8}", if fd == 0 { "RDONLY" } else { "WRONLY" }), Style::default().fg(MUTED)),
            Span::styled(format!("{:<10}", "—"), Style::default().fg(MUTED)),
            Span::styled(path.to_string(), Style::default().fg(BYTE)),
        ]));
    }
    let fd_skip = ui.mem_scroll.min(fds.len().saturating_sub(1));
    for (fd, entry) in fds.iter().skip(fd_skip).take(8) {
        let kind = if entry.pipe_read {
            "PIPE-R"
        } else if entry.pipe_write {
            "PIPE-W"
        } else {
            open_flags_label(entry.fd_flags.open_flags)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{fd:<5}"), Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{kind:<8}"), Style::default().fg(OK)),
            Span::styled(
                format!("{}/{}", entry.pos, entry.data.len()),
                Style::default().fg(BYTE),
            ),
            Span::raw("  "),
            Span::styled(fit(&entry.path, 40), Style::default().fg(Color::White)),
        ]));
    }
    if fds.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no extra fds — only stdio until openat)",
            Style::default().fg(MUTED),
        )));
    } else if fd_skip + 8 < fds.len() {
        lines.push(Line::from(Span::styled(
            format!("  … {} more (↑↓ scroll)", fds.len().saturating_sub(fd_skip + 8)),
            Style::default().fg(MUTED),
        )));
    }

    // Paths the guest has actually resolved.
    lines.push(Line::from(Span::styled(
        " ── accessed ──",
        Style::default().fg(MUTED),
    )));
    if accessed.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (none yet — step a dynamic ELF / openat to populate)",
            Style::default().fg(MUTED),
        )));
    } else {
        let skip = ui.mem_scroll.min(accessed.len().saturating_sub(1));
        for path in accessed.iter().skip(skip).take(6) {
            let size = vfs.file_size(path).unwrap_or(0);
            let dirty = vfs.is_modified(path);
            lines.push(Line::from(vec![
                Span::styled(
                    if dirty { " * " } else { "   " },
                    Style::default().fg(WARN),
                ),
                Span::styled(fit(path, 44), Style::default().fg(ACCENT2)),
                Span::styled(
                    format!("  {:>8}", format_bytes(size)),
                    Style::default().fg(BYTE),
                ),
            ]));
        }
    }

    // In-memory overlay.
    lines.push(Line::from(Span::styled(
        " ── in-memory ──",
        Style::default().fg(MUTED),
    )));
    if mem_files.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (empty overlay)",
            Style::default().fg(MUTED),
        )));
    } else {
        for (path, size) in mem_files.iter().take(8) {
            let dirty = vfs.is_modified(path);
            lines.push(Line::from(vec![
                Span::styled(
                    if dirty { " * " } else { "   " },
                    Style::default().fg(WARN),
                ),
                Span::styled(fit(path, 44), Style::default().fg(Color::White)),
                Span::styled(
                    format!("  {:>8}", format_bytes(*size)),
                    Style::default().fg(BYTE),
                ),
            ]));
        }
    }

    // Sysroot tree (capped).
    if has_sysroot {
        lines.push(Line::from(Span::styled(
            " ── sysroot tree ──",
            Style::default().fg(MUTED),
        )));
        let tree = vfs.list_sysroot_entries(48);
        let skip = ui.mem_scroll.min(tree.len().saturating_sub(1));
        let budget = rows.saturating_sub(lines.len()).max(4);
        for (path, size, is_dir) in tree.iter().skip(skip).take(budget) {
            let seen = accessed.iter().any(|a| a == path);
            lines.push(Line::from(vec![
                Span::styled(
                    if *is_dir { " dir " } else { " file" },
                    Style::default().fg(if *is_dir { MUTED } else { OK }),
                ),
                Span::styled(
                    fit(path, 42),
                    if seen {
                        Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    },
                ),
                if *is_dir {
                    Span::raw("")
                } else {
                    Span::styled(
                        format!("  {:>8}", format_bytes(*size)),
                        Style::default().fg(BYTE),
                    )
                },
                if seen {
                    Span::styled("  seen", Style::default().fg(ACCENT2))
                } else {
                    Span::raw("")
                },
            ]));
        }
        if tree.len() > skip + budget {
            lines.push(Line::from(Span::styled(
                format!(
                    "  … {} more (↑↓ scroll)",
                    tree.len().saturating_sub(skip + budget)
                ),
                Style::default().fg(MUTED),
            )));
        }
    }

    if lines.len() > rows && rows > 0 {
        lines.truncate(rows);
    }
    lines
}

fn elf_view_lines(machine: &Machine) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let Some(info) = &machine.elf else {
        lines.push(Line::from(Span::styled(
            " shellcode mode — load an ELF with --file to see segments / interp / auxv meta",
            Style::default().fg(MUTED),
        )));
        return lines;
    };

    let kind = if info.interp_path.is_some() {
        "dynamic"
    } else {
        "static"
    };
    lines.push(Line::from(vec![
        Span::styled(" ELF ", Style::default().fg(Color::Black).bg(ACCENT2).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {kind} "), Style::default().fg(ACCENT).bg(Color::Rgb(30, 40, 55))),
        Span::styled(
            format!(" {} ", machine.arch.name()),
            Style::default().fg(OK),
        ),
        Span::styled(
            fit(&machine.options.source, 40),
            Style::default().fg(Color::White),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" entry ", Style::default().fg(MUTED)),
        Span::styled(format!("{:#x}", info.entry), Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)),
        Span::styled("  AT_ENTRY ", Style::default().fg(MUTED)),
        Span::styled(format!("{:#x}", info.original_entry), Style::default().fg(ACCENT2)),
        Span::styled("  brk ", Style::default().fg(MUTED)),
        Span::styled(format!("{:#x}", info.brk_start), Style::default().fg(BYTE)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" phdr ", Style::default().fg(MUTED)),
        Span::styled(
            format!("{:#x} ×{} (entsize {})", info.phdr_addr, info.phdr_count, info.phdr_entry_size),
            Style::default().fg(Color::White),
        ),
        Span::styled("  stack ", Style::default().fg(MUTED)),
        Span::styled(format!("{:#x}", info.stack_top), Style::default().fg(RSP_BG)),
    ]));

    match &info.interp_path {
        Some(path) => {
            lines.push(Line::from(vec![
                Span::styled(" interp ", Style::default().fg(MUTED)),
                Span::styled(path.clone(), Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD)),
                Span::styled("  base ", Style::default().fg(MUTED)),
                Span::styled(format!("{:#x}", info.interp_base), Style::default().fg(BYTE)),
                Span::styled("  entry ", Style::default().fg(MUTED)),
                Span::styled(format!("{:#x}", info.interp_entry), Style::default().fg(OK)),
            ]));
        }
        None => {
            lines.push(Line::from(Span::styled(
                " interp  (none — statically linked)",
                Style::default().fg(MUTED),
            )));
        }
    }

    if let Some(root) = &machine.sysroot {
        lines.push(Line::from(vec![
            Span::styled(" sysroot ", Style::default().fg(MUTED)),
            Span::styled(root.clone(), Style::default().fg(OK)),
        ]));
    }

    lines.push(Line::from(Span::styled(
        " ── PT_LOAD (main) ──",
        Style::default().fg(MUTED),
    )));
    for (i, (s, e)) in info.main_ranges.iter().enumerate() {
        let here = machine.pc() >= *s && machine.pc() < *e;
        lines.push(Line::from(vec![
            Span::styled(format!("  [{i}] "), Style::default().fg(MUTED)),
            Span::styled(
                format!("{s:#018x}..{e:#018x}"),
                if here {
                    Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(ACCENT)
                },
            ),
            Span::styled(
                format!("  {:#x} B", e.saturating_sub(*s)),
                Style::default().fg(BYTE),
            ),
            if here {
                Span::styled("  ◀PC", Style::default().fg(RIP_FG).bg(RIP_BG))
            } else {
                Span::raw("")
            },
        ]));
    }
    if !info.interp_ranges.is_empty() {
        lines.push(Line::from(Span::styled(
            " ── PT_LOAD (interpreter) ──",
            Style::default().fg(MUTED),
        )));
        for (i, (s, e)) in info.interp_ranges.iter().enumerate() {
            let here = machine.pc() >= *s && machine.pc() < *e;
            lines.push(Line::from(vec![
                Span::styled(format!("  [{i}] "), Style::default().fg(MUTED)),
                Span::styled(
                    format!("{s:#018x}..{e:#018x}"),
                    if here {
                        Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(ACCENT2)
                    },
                ),
                Span::styled(
                    format!("  {:#x} B", e.saturating_sub(*s)),
                    Style::default().fg(BYTE),
                ),
            ]));
        }
    }
    lines
}

fn region_strip(machine: &Machine) -> Line<'static> {
    let mut spans = vec![Span::styled(" map ", Style::default().fg(MUTED))];
    let stack_lo = machine.stack_top().saturating_sub(machine.stack_size_bytes());
    for (start, len, perms) in machine.region_list() {
        let kind = if start == machine.code_base() || start == CODE_BASE {
            "CODE"
        } else if start == machine.linux.brk_start {
            "HEAP"
        } else if start >= stack_lo {
            "STACK"
        } else if machine
            .elf
            .as_ref()
            .map(|e| e.interp_ranges.iter().any(|&(s, _)| s == start))
            .unwrap_or(false)
        {
            "LDSO"
        } else {
            "MEM"
        };
        let rip_here = machine.pc() >= start && machine.pc() < start + len;
        let sp_here = machine.sp() >= start && machine.sp() < start + len;
        let mut label = format!(" {kind}:{perms} ");
        if rip_here {
            label.push_str("◀RIP ");
        }
        if sp_here {
            label.push_str("◀SP ");
        }
        let style = if rip_here {
            Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
        } else if sp_here {
            Style::default().fg(Color::White).bg(RSP_BG)
        } else if kind == "CODE" {
            Style::default().fg(OK).bg(Color::Rgb(25, 45, 35))
        } else {
            Style::default().fg(BYTE).bg(Color::Rgb(25, 35, 55))
        };
        spans.push(Span::styled(label, style));
        spans.push(Span::raw(" "));
    }
    Line::from(spans)
}

fn access_tint_style(tint: MemAccessTint) -> Style {
    match tint {
        MemAccessTint::Read => Style::default().fg(MEM_READ_FG).bg(MEM_READ_BG),
        MemAccessTint::Write => Style::default()
            .fg(MEM_WRITE_FG)
            .bg(MEM_WRITE_BG)
            .add_modifier(Modifier::BOLD),
        MemAccessTint::ReadWrite => Style::default()
            .fg(MEM_RW_FG)
            .bg(MEM_RW_BG)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        MemAccessTint::PriorWrite => Style::default().fg(MEM_PRIOR_W_FG).bg(MEM_PRIOR_W_BG),
    }
}

fn word_access_tint_marks(
    marks: &[u8],
    mark_base: u64,
    addr: u64,
    size: u64,
) -> Option<MemAccessTint> {
    let mut acc: Option<MemAccessTint> = None;
    for off in 0..size {
        let a = addr + off;
        if a < mark_base {
            continue;
        }
        let idx = (a - mark_base) as usize;
        if idx >= marks.len() {
            break;
        }
        if let Some(t) = MemAccessTint::from_mark(marks[idx]) {
            acc = Some(match acc {
                Some(prev) => prev.merge(t),
                None => t,
            });
        }
    }
    acc
}

fn stack_access_mark(at_sp: bool, access: Option<MemAccessTint>, points_code: bool) -> (&'static str, Style) {
    // Fixed 3-col badge (` R `, ` W `, …) so the address never butts against the letter.
    if at_sp {
        (
            " > ",
            Style::default()
                .fg(Color::White)
                .bg(RSP_BG)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        match access {
            Some(MemAccessTint::ReadWrite) => (
                "RW ",
                access_tint_style(MemAccessTint::ReadWrite),
            ),
            Some(MemAccessTint::Write) => (
                " W ",
                Style::default()
                    .fg(Color::Black)
                    .bg(MEM_WRITE_FG)
                    .add_modifier(Modifier::BOLD),
            ),
            Some(MemAccessTint::Read) => (" R ", access_tint_style(MemAccessTint::Read)),
            Some(MemAccessTint::PriorWrite) => (" · ", access_tint_style(MemAccessTint::PriorWrite)),
            None if points_code => (" * ", Style::default().fg(ACCENT2)),
            None => ("   ", Style::default()),
        }
    }
}

fn stack_view_lines(machine: &Machine, ui: &UiState, rows: usize) -> Vec<Line<'static>> {
    // Columns (fixed-width, ASCII markers):
    // ACC(3) gap(1) ADDR(10+1) VALUE(16|8+1) LABEL(14) NOTE
    let ptr = machine.ptr_size();
    let val_w = if ptr == 8 { 16 } else { 8 };
    let mut lines = vec![Line::from(vec![
        Span::styled("acc", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(format!("{:<11}", "address"), Style::default().fg(MUTED)),
        Span::styled(fit("value", val_w + 1), Style::default().fg(MUTED)),
        Span::styled(format!("{:<14}", "label"), Style::default().fg(MUTED)),
        Span::styled("note", Style::default().fg(MUTED)),
    ])];

    let words = machine.stack_words(rows.saturating_sub(1).max(3), ui.mem_scroll);
    let sp = machine.sp();
    let (mark_base, marks) = if words.is_empty() {
        (0u64, Vec::new())
    } else {
        let lo = words.iter().map(|w| w.addr).min().unwrap_or(0);
        let hi = words
            .iter()
            .map(|w| w.addr.saturating_add(ptr as u64))
            .max()
            .unwrap_or(lo);
        let len = (hi - lo) as usize;
        (lo, machine.trace_access_marks(lo, len))
    };
    for w in words {
        let at_sp = w.addr == sp;
        let hex = match w.value {
            Some(v) if ptr == 8 => format!("{v:016x}"),
            Some(v) => format!("{:08x}", v as u32),
            None => "?".repeat(val_w),
        };
        let code_base = machine.code_base();
        let points_code = w
            .value
            .is_some_and(|v| v >= code_base && v < code_base + machine.code_mapped.max(machine.code_len));
        let access = word_access_tint_marks(&marks, mark_base, w.addr, ptr as u64);
        let (mark, marker_style) = stack_access_mark(at_sp, access, points_code);
        let row_style = if at_sp {
            Style::default().fg(Color::White).bg(RSP_BG).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let addr_style = if at_sp {
            row_style
        } else {
            Style::default().fg(MUTED)
        };
        let val_style = if at_sp {
            row_style
        } else if let Some(tint) = access {
            access_tint_style(tint)
        } else if w.value == Some(0) {
            Style::default().fg(ZERO)
        } else if points_code {
            Style::default().fg(ACCENT2)
        } else {
            Style::default().fg(BYTE)
        };
        let label_style = if at_sp {
            row_style
        } else {
            Style::default().fg(ACCENT)
        };
        lines.push(Line::from(vec![
            Span::styled(mark, marker_style),
            Span::raw(" "),
            Span::styled(format!("{:#010x} ", w.addr), addr_style),
            Span::styled(format!("{hex} "), val_style),
            Span::styled(format!("{:<14}", w.label), label_style),
            Span::styled(
                fit(&w.note, 24),
                Style::default().fg(if points_code { ACCENT2 } else { MUTED }),
            ),
        ]));
    }
    lines
}

fn hex_cell_style(b: &DumpByte, in_rip: bool, at_sp: bool, access: Option<MemAccessTint>) -> Style {
    if !b.ok {
        return Style::default().fg(BAD);
    }
    if in_rip {
        Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
    } else if at_sp {
        Style::default().fg(Color::White).bg(RSP_BG)
    } else if let Some(tint) = access {
        access_tint_style(tint)
    } else if b.value == 0 {
        Style::default().fg(ZERO)
    } else if (b.value as char).is_ascii_graphic() {
        Style::default().fg(OK)
    } else {
        Style::default().fg(BYTE)
    }
}

fn all_mem_hint_line(machine: &Machine, ui: &UiState) -> Line<'static> {
    let segs = machine.mapped_segments();
    let total = machine.mapped_byte_count();
    let flat = ui.mem_scroll.saturating_mul(16).min(total.saturating_sub(1));
    let addr = machine.flat_to_addr(flat).unwrap_or(0);
    let seg_i = machine.segment_index_of(addr).map(|i| i + 1).unwrap_or(0);
    Line::from(vec![
        Span::styled(" mapped ", Style::default().fg(MUTED)),
        Span::styled(
            format!("{total:#x}B / {} segs", segs.len()),
            Style::default().fg(ACCENT),
        ),
        Span::styled("  @ ", Style::default().fg(MUTED)),
        Span::styled(format!("{addr:#x}"), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!("  [{seg_i}/{}]", segs.len().max(1)),
            Style::default().fg(BYTE),
        ),
        Span::styled("  · G goto  [ ] region  Home/End", Style::default().fg(MUTED)),
    ])
}

fn hex_row_line(
    machine: &Machine,
    addr: u64,
    bytes: &[DumpByte],
    marks: &[u8],
    mark_base: u64,
) -> Line<'static> {
    let rip = machine.pc();
    let rip_end = rip + machine.last_bytes.len().max(1) as u64;
    let sp = machine.sp();
    let ptr = machine.ptr_size() as u64;

    let mut spans = vec![
        Span::styled(format!("{addr:#010x}"), Style::default().fg(MUTED)),
        Span::raw("  "),
    ];
    let mut ascii = String::with_capacity(16);
    for i in 0..16 {
        if i == 8 {
            spans.push(Span::raw("  "));
        }
        if i < bytes.len() {
            let b = &bytes[i];
            let a = addr + i as u64;
            let in_rip = a >= rip && a < rip_end;
            let at_sp = a >= sp && a < sp + ptr;
            let mark_idx = (a.saturating_sub(mark_base)) as usize;
            let access = marks
                .get(mark_idx)
                .copied()
                .and_then(MemAccessTint::from_mark);
            let style = hex_cell_style(b, in_rip, at_sp, access);
            let cell = if b.ok {
                format!("{:02x} ", b.value)
            } else {
                "?? ".into()
            };
            spans.push(Span::styled(cell, style));
            if b.ok {
                let c = b.value as char;
                ascii.push(if c.is_ascii_graphic() || c == ' ' { c } else { '.' });
            } else {
                ascii.push('?');
            }
        } else {
            spans.push(Span::raw("   "));
            ascii.push(' ');
        }
    }
    let mut ascii_spans = vec![Span::styled("  |".to_string(), Style::default().fg(MUTED))];
    for (i, ch) in ascii.chars().enumerate() {
        let mark_idx = (addr + i as u64).saturating_sub(mark_base) as usize;
        let style = marks
            .get(mark_idx)
            .copied()
            .and_then(MemAccessTint::from_mark)
            .map(access_tint_style)
            .unwrap_or_else(|| Style::default().fg(MUTED));
        ascii_spans.push(Span::styled(ch.to_string(), style));
    }
    ascii_spans.push(Span::styled("|".to_string(), Style::default().fg(MUTED)));
    spans.extend(ascii_spans);
    Line::from(spans)
}

fn hex_view_lines(machine: &Machine, ui: &UiState, rows: usize) -> Vec<Line<'static>> {
    let row_bytes = 16usize;
    // Reserve one row for the column header.
    let body_rows = rows.saturating_sub(1).max(1);

    let mut header = vec![
        Span::styled(format!("{:<11}", "address"), Style::default().fg(MUTED)),
        Span::raw("  "),
    ];
    for i in 0..16u8 {
        if i == 8 {
            header.push(Span::styled("  ", Style::default().fg(MUTED)));
        }
        header.push(Span::styled(format!("{i:02x} "), Style::default().fg(MUTED)));
    }
    header.push(Span::styled("   ascii", Style::default().fg(MUTED)));
    let mut lines = vec![Line::from(header)];

    if matches!(ui.mem_view, MemView::Data) {
        // Walk *all* mapped segments via a flat byte index (skips VA holes).
        let segs = machine.mapped_segments();
        let total: usize = segs.iter().map(|(_, l)| *l as usize).sum();
        if total == 0 {
            lines.push(Line::from(Span::styled(
                " (no mapped regions)",
                Style::default().fg(MUTED),
            )));
            return lines;
        }
        let max_scroll = total.saturating_sub(1) / row_bytes;
        let scroll = ui.mem_scroll.min(max_scroll);
        let mut flat = scroll * row_bytes;
        let mut prev_end: Option<u64> = None;
        let mut emitted = 0usize;
        while emitted < body_rows && flat < total {
            let Some(addr) = machine.flat_to_addr(flat) else {
                break;
            };
            if let Some(end) = prev_end {
                if addr > end {
                    lines.push(Line::from(Span::styled(
                        format!("── gap {end:#x} .. {addr:#x} ──"),
                        Style::default().fg(MUTED),
                    )));
                    emitted += 1;
                    if emitted >= body_rows {
                        break;
                    }
                }
            }
            // Stay inside the current segment for this row.
            let row_len = segs
                .iter()
                .find(|&&(s, l)| addr >= s && addr < s + l)
                .map(|&(s, l)| ((s + l).saturating_sub(addr) as usize).min(16))
                .unwrap_or(16)
                .max(1);
            let dump = machine.hex_dump_bytes(addr, row_len);
            let (a, bytes) = dump.into_iter().next().unwrap_or((addr, Vec::new()));
            let marks = machine.trace_access_marks(a, bytes.len());
            lines.push(hex_row_line(machine, a, &bytes, &marks, a));
            prev_end = Some(a + bytes.len() as u64);
            flat = flat.saturating_add(16);
            emitted += 1;
        }
        return lines;
    }

    // Code view: contiguous mapped code image.
    let (base, total) = match ui.mem_view {
        MemView::Code => (machine.code_base(), machine.code_mapped.max(0x1000) as usize),
        _ => (machine.code_base(), 64),
    };
    let scroll_bytes = ui
        .mem_scroll
        .saturating_mul(row_bytes)
        .min(total.saturating_sub(row_bytes));
    let start = base.saturating_add(scroll_bytes as u64);
    let len = (body_rows * row_bytes).min(total.saturating_sub(scroll_bytes));
    let marks = machine.trace_access_marks(start, len);
    for (addr, bytes) in machine.hex_dump_bytes(start, len) {
        lines.push(hex_row_line(machine, addr, &bytes, &marks, start));
    }
    lines
}

fn maps_view_lines(machine: &Machine) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<18}", "start"), Style::default().fg(MUTED)),
        Span::styled(format!("{:<12}", "length"), Style::default().fg(MUTED)),
        Span::styled(format!("{:<6}", "perms"), Style::default().fg(MUTED)),
        Span::styled("notes", Style::default().fg(MUTED)),
    ])];
    let stack_lo = machine.stack_top().saturating_sub(machine.stack_size_bytes());
    for (start, len, perms) in machine.region_list() {
        let mut notes = Vec::new();
        if start == machine.code_base() || start == CODE_BASE {
            notes.push("code image");
        }
        if start >= stack_lo {
            notes.push("stack");
        }
        if machine.pc() >= start && machine.pc() < start + len {
            notes.push("<RIP");
        }
        if machine.sp() >= start && machine.sp() < start + len {
            notes.push("<SP");
        }
        lines.push(Line::from(vec![
            Span::styled(format!("{start:#018x}"), Style::default().fg(ACCENT)),
            Span::styled(format!(" {len:#010x} "), Style::default().fg(BYTE)),
            Span::styled(format!("{:<6}", fit(&perms, 5)), Style::default().fg(OK)),
            Span::styled(fit(&notes.join(", "), 28), Style::default().fg(ACCENT2)),
        ]));
    }
    if lines.len() == 1 {
        lines.push(Line::from(Span::styled(" (no mapped regions)", Style::default().fg(MUTED))));
    }
    lines
}

fn draw_bottom(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    let focused = ui.focus == Focus::Log;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(area);

    let h = cols[0].height.saturating_sub(2) as usize;
    let total = machine.log.len();
    let start = if total > h {
        total.saturating_sub(h + ui.log_scroll)
    } else {
        0
    };
    let end = (start + h).min(total);
    let lines: Vec<Line> = machine.log[start..end]
        .iter()
        .map(|e| {
            // Single-column ASCII icons keep the message column aligned.
            let is_syscall = e.text.starts_with("syscall  ");
            let (icon, color) = if e.text.contains("fault") || e.text.contains("SIGNAL") {
                ('!', BAD)
            } else if is_syscall {
                ('*', ACCENT2)
            } else if e.text.starts_with("map ") {
                ('#', ACCENT)
            } else if e.text.contains("loaded") || e.text.contains("blob ") {
                ('+', ACCENT)
            } else {
                ('.', MUTED)
            };
            let msg_style = if is_syscall {
                Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD)
            } else if e.text.contains("fault") || e.text.contains("SIGNAL") {
                Style::default().fg(BAD)
            } else {
                Style::default().fg(Color::Gray)
            };
            Line::from(vec![
                Span::styled(format!("{icon} "), Style::default().fg(color)),
                Span::styled(format!("{:>6} ", e.icount), Style::default().fg(MUTED)),
                Span::styled(e.text.clone(), msg_style),
            ])
        })
        .collect();
    let title = if focused {
        "▶ event log  [focus ↑↓]"
    } else {
        "event log"
    };
    frame.render_widget(Paragraph::new(lines).block(panel(title, focused)), cols[0]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(3)])
        .split(cols[1]);

    let sc_body = match &machine.last_syscall {
        Some(s) => vec![
            Line::from(Span::styled(
                s.clone(),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            )),
        ],
        None => vec![Line::from(Span::styled(
            "waiting for first syscall…",
            Style::default().fg(MUTED),
        ))],
    };
    frame.render_widget(
        Paragraph::new(sc_body)
            .wrap(Wrap { trim: false })
            .block(panel("last syscall", false)),
        right[0],
    );

    let used = machine.stack_used();
    let stack_sz = machine.stack_size_bytes();
    let ratio = (used as f64 / stack_sz as f64).clamp(0.0, 1.0);
    let g = Gauge::default()
        .block(panel("stack", false))
        .gauge_style(Style::default().fg(RSP_BG).bg(Color::Rgb(25, 35, 50)))
        .ratio(ratio)
        .label(Span::styled(
            format!("{used} / {stack_sz} B"),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .use_unicode(true);
    frame.render_widget(g, right[1]);
}

fn draw_footer(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    if let Some(buf) = ui.goto_line.as_ref() {
        let cursor = if ui.tick % 2 == 0 { "█" } else { " " };
        let prompt = Line::from(vec![
            Span::styled(
                " goto ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " address › ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{buf}{cursor}"),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  hex VA · Enter jump · Esc cancel",
                Style::default().fg(MUTED),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(prompt)
                .alignment(Alignment::Left)
                .style(Style::default().bg(Color::Rgb(18, 22, 32))),
            area,
        );
        return;
    }
    if let Halt::NeedsStdin(n) = machine.halt {
        let cursor = if ui.tick % 2 == 0 { "█" } else { " " };
        let prompt = Line::from(vec![
            Span::styled(
                " stdin ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT2)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" read(0,…,{n}) › "),
                Style::default().fg(ACCENT2).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{}{cursor}", ui.stdin_line),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  Enter send · Ctrl-D EOF · Esc quit",
                Style::default().fg(MUTED),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(prompt)
                .alignment(Alignment::Left)
                .style(Style::default().bg(Color::Rgb(18, 22, 32))),
            area,
        );
        return;
    }

    let auto = if ui.auto_step {
        Span::styled(
            " AUTO · Space pauses ",
            Style::default()
                .fg(Color::Black)
                .bg(WARN)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(" auto ", Style::default().fg(MUTED))
    };
    let focus = Span::styled(
        format!(" focus:{} ", ui.focus.label()),
        Style::default().fg(Color::Black).bg(BORDER_HOT).add_modifier(Modifier::BOLD),
    );
    let (space_label, a_label, r_label) = if ui.auto_step {
        ("pause", "pause", "run")
    } else {
        ("step", "auto", "run")
    };
    let help = Line::from(vec![
        Span::styled(" Space ", Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled(space_label, Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" a ", Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD)),
        Span::styled(a_label, Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" r ", Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD)),
        Span::styled(r_label, Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" s ", Style::default().fg(Color::Black).bg(RSP_BG).add_modifier(Modifier::BOLD)),
        Span::styled("mem", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" f ", Style::default().fg(Color::Black).bg(BORDER_HOT).add_modifier(Modifier::BOLD)),
        Span::styled("focus", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" ↑↓ ", Style::default().fg(Color::Black).bg(MUTED)),
        Span::styled("scroll", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" g ", Style::default().fg(Color::Black).bg(ACCENT2).add_modifier(Modifier::BOLD)),
        Span::styled("snap", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" G ", Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("addr", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" R ", Style::default().fg(Color::Black).bg(Color::Rgb(180, 100, 255)).add_modifier(Modifier::BOLD)),
        Span::styled("reset", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" t ", Style::default().fg(Color::Black).bg(Color::Rgb(255, 180, 60)).add_modifier(Modifier::BOLD)),
        Span::styled("timeless", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" ←→ ", Style::default().fg(Color::Black).bg(Color::Rgb(255, 180, 60))),
        Span::styled("seek", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" q ", Style::default().fg(Color::Black).bg(BAD).add_modifier(Modifier::BOLD)),
        Span::styled("quit", Style::default().fg(MUTED)),
        Span::raw("  "),
        focus,
        auto,
        Span::styled(
            match machine.halt {
                Halt::Running => " ready",
                Halt::Exited(_) => " done",
                Halt::Signal(_) => " faulted",
                Halt::Budget => " budget",
                Halt::NeedsStdin(_) => " stdin",
            },
            Style::default().fg(MUTED),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(help)
            .alignment(Alignment::Left)
            .style(Style::default().bg(Color::Rgb(12, 14, 20))),
        area,
    );
}
