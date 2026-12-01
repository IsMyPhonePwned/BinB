//! Ratatui layout: disassembly, registers, flags, memory, gauges, sparklines.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, LineGauge, Paragraph, Sparkline, Tabs, Wrap};
use ratatui::Frame;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::machine::{DumpByte, FlowKind, Halt, Machine, CODE_BASE, STACK_SIZE, STACK_TOP};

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
const ZERO: Color = Color::Rgb(60, 68, 85);
const BYTE: Color = Color::Rgb(140, 200, 255);
const RSP_BG: Color = Color::Rgb(60, 140, 255);
const INSN_BG: Color = Color::Rgb(40, 55, 40);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemView {
    Code,
    Stack,
    Data,
    Maps,
}

impl MemView {
    pub fn next(self) -> Self {
        match self {
            Self::Code => Self::Stack,
            Self::Stack => Self::Data,
            Self::Data => Self::Maps,
            Self::Maps => Self::Code,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Code => 0,
            Self::Stack => 1,
            Self::Data => 2,
            Self::Maps => 3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Stack => "stack words",
            Self::Data => "near RSP",
            Self::Maps => "maps",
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
            Constraint::Length(4),
            Constraint::Length(2),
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
        Span::raw(" "),
        halt_span,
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

    frame.render_widget(
        Paragraph::new(vec![line1, line2]).block(panel("status", matches!(machine.halt, Halt::Running))),
        area,
    );
}

fn draw_gauges(frame: &mut Frame, area: Rect, machine: &Machine) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(30), Constraint::Percentage(25)])
        .split(area);

    let code_pct = (machine.code_progress() * 100.0) as u16;
    let code = LineGauge::default()
        .filled_style(Style::default().fg(ACCENT).bg(Color::Rgb(25, 35, 50)))
        .unfilled_style(Style::default().fg(Color::Rgb(35, 45, 60)))
        .label(Line::from(Span::styled(
            format!(" code {code_pct}% "),
            Style::default().fg(ACCENT),
        )))
        .ratio(machine.code_progress())
        .filled_symbol(symbols::line::THICK_HORIZONTAL)
        .unfilled_symbol(symbols::line::THICK_HORIZONTAL);
    frame.render_widget(code, cols[0]);

    let used = machine.stack_used();
    let stack_ratio = (used as f64 / STACK_SIZE as f64).clamp(0.0, 1.0);
    let stack = LineGauge::default()
        .filled_style(Style::default().fg(RSP_BG).bg(Color::Rgb(25, 35, 50)))
        .unfilled_style(Style::default().fg(Color::Rgb(35, 45, 60)))
        .label(Line::from(Span::styled(
            format!(" stack {used:#x} "),
            Style::default().fg(RSP_BG),
        )))
        .ratio(stack_ratio)
        .filled_symbol(symbols::line::THICK_HORIZONTAL)
        .unfilled_symbol(symbols::line::THICK_HORIZONTAL);
    frame.render_widget(stack, cols[1]);

    let spark_data: Vec<u64> = if machine.activity.is_empty() {
        vec![0]
    } else {
        machine.activity.clone()
    };
    let spark = Sparkline::default()
        .data(&spark_data)
        .max(10)
        .style(Style::default().fg(CHANGE_BG));
    // Label via a tiny overlay paragraph on the left of the spark area is awkward;
    // put a bordered-looking prefix by splitting.
    let spark_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(10), Constraint::Min(4)])
        .split(cols[2]);
    frame.render_widget(
        Paragraph::new(Span::styled(" Δregs ", Style::default().fg(CHANGE_BG))),
        spark_cols[0],
    );
    frame.render_widget(spark, spark_cols[1]);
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
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(2), Constraint::Min(6), Constraint::Length(4)])
        .split(area);

    let tabs = Tabs::new(vec![" code ", " stack ", " bytes ", " maps "])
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

    // Region overview strip (code ▓ / stack ░ with RIP/SP markers).
    frame.render_widget(Paragraph::new(region_strip(machine)), rows[1]);

    let body_lines = match ui.mem_view {
        MemView::Stack => stack_view_lines(machine, ui, rows[2].height.saturating_sub(2) as usize),
        MemView::Maps => maps_view_lines(machine),
        MemView::Code | MemView::Data => hex_view_lines(machine, ui, rows[2].height.saturating_sub(2) as usize),
    };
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
                .title_bottom(Line::from(vec![
                    Span::styled(format!(" ■{} ", machine.arch.pc_name()), Style::default().fg(RIP_FG).bg(RIP_BG)),
                    Span::styled(format!(" ■{} ", machine.arch.sp_name().to_ascii_uppercase()), Style::default().fg(Color::White).bg(RSP_BG)),
                    Span::styled(" ◆code-ptr ", Style::default().fg(ACCENT2)),
                    Span::styled(" ↑↓ scroll ", Style::default().fg(MUTED)),
                ])),
        ),
        rows[2],
    );

    // stdout + trail
    let out = String::from_utf8_lossy(&machine.linux.stdout);
    let mut out_lines: Vec<Line> = Vec::new();
    if out.is_empty() {
        out_lines.push(Line::from(Span::styled("∅ stdout empty", Style::default().fg(MUTED))));
    } else {
        for l in out.lines().rev().take(2).collect::<Vec<_>>().into_iter().rev() {
            out_lines.push(Line::from(Span::styled(l.to_string(), Style::default().fg(OK))));
        }
    }
    let recent: String = machine
        .insn_history
        .iter()
        .rev()
        .take(6)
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
    frame.render_widget(
        Paragraph::new(out_lines)
            .wrap(Wrap { trim: false })
            .block(panel("stdout · trail", false)),
        rows[3],
    );
}

fn region_strip(machine: &Machine) -> Line<'static> {
    let mut spans = vec![Span::styled(" map ", Style::default().fg(MUTED))];
    for (start, len, perms) in machine.region_list() {
        let kind = if start == CODE_BASE {
            "CODE"
        } else if start == binb_linux::HEAP_BASE {
            "HEAP"
        } else if start >= STACK_TOP - STACK_SIZE {
            "STACK"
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

fn stack_view_lines(machine: &Machine, ui: &UiState, rows: usize) -> Vec<Line<'static>> {
    // Columns (ASCII-only markers so widths stay stable):
    // M(1) ADDR(10+1) VALUE(16|8) LABEL(14) NOTE
    let ptr = machine.ptr_size();
    let val_w = if ptr == 8 { 16 } else { 8 };
    let mut lines = vec![Line::from(vec![
        Span::styled(" ", Style::default().fg(MUTED)),
        Span::styled(format!("{:<11}", "address"), Style::default().fg(MUTED)),
        Span::styled(fit("value", val_w + 1), Style::default().fg(MUTED)),
        Span::styled(format!("{:<14}", "label"), Style::default().fg(MUTED)),
        Span::styled("note", Style::default().fg(MUTED)),
    ])];

    let words = machine.stack_words(rows.saturating_sub(1).max(3), ui.mem_scroll);
    let sp = machine.sp();
    for w in words {
        let at_sp = w.addr == sp;
        let hex = match w.value {
            Some(v) if ptr == 8 => format!("{v:016x}"),
            Some(v) => format!("{:08x}", v as u32),
            None => "?".repeat(val_w),
        };
        let points_code = w
            .value
            .is_some_and(|v| v >= CODE_BASE && v < CODE_BASE + machine.code_len);
        let marker = if at_sp {
            '>'
        } else if points_code {
            '*'
        } else {
            ' '
        };
        let row_style = if at_sp {
            Style::default().fg(Color::White).bg(RSP_BG).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let addr_style = if at_sp { row_style } else { Style::default().fg(MUTED) };
        let val_style = if at_sp {
            row_style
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
            Span::styled(format!("{marker}"), if at_sp { row_style } else if points_code { Style::default().fg(ACCENT2) } else { Style::default().fg(MUTED) }),
            Span::styled(format!("{:#010x} ", w.addr), addr_style),
            Span::styled(format!("{hex} "), val_style),
            Span::styled(format!("{:<14}", w.label), label_style),
            Span::styled(fit(&w.note, 24), Style::default().fg(if points_code { ACCENT2 } else { MUTED })),
        ]));
    }
    lines
}

fn hex_cell_style(b: &DumpByte, in_rip: bool, at_sp: bool) -> Style {
    if !b.ok {
        return Style::default().fg(BAD);
    }
    if in_rip {
        Style::default().fg(RIP_FG).bg(RIP_BG).add_modifier(Modifier::BOLD)
    } else if at_sp {
        Style::default().fg(Color::White).bg(RSP_BG)
    } else if b.value == 0 {
        Style::default().fg(ZERO)
    } else if (b.value as char).is_ascii_graphic() {
        Style::default().fg(OK)
    } else {
        Style::default().fg(BYTE)
    }
}

fn hex_view_lines(machine: &Machine, ui: &UiState, rows: usize) -> Vec<Line<'static>> {
    let row_bytes = 16usize;
    // Reserve one row for the column header.
    let body_rows = rows.saturating_sub(1).max(1);
    let visible = body_rows * row_bytes;
    let (base, total) = match ui.mem_view {
        // Full mapped code image (blob + pad), scrollable — not capped at 512.
        MemView::Code => (CODE_BASE, machine.code_mapped.max(0x1000) as usize),
        MemView::Data => {
            let sp = machine.sp().saturating_sub(64);
            (sp, 256usize)
        }
        _ => (CODE_BASE, 64),
    };
    let scroll_bytes = ui.mem_scroll.saturating_mul(row_bytes).min(total.saturating_sub(row_bytes));
    let start = base.saturating_add(scroll_bytes as u64);
    let len = visible.min(total.saturating_sub(scroll_bytes));

    let rip = machine.pc();
    let rip_end = rip + machine.last_bytes.len().max(1) as u64;
    let sp = machine.sp();
    let ptr = machine.ptr_size() as u64;

    // Header: address + 16 byte indices with mid gutter + ascii
    let mut header = vec![Span::styled(format!("{:<12}", "address"), Style::default().fg(MUTED))];
    for i in 0..16u8 {
        if i == 8 {
            header.push(Span::styled(" ", Style::default().fg(MUTED)));
        }
        header.push(Span::styled(format!("{i:02x} "), Style::default().fg(MUTED)));
    }
    header.push(Span::styled("  ascii", Style::default().fg(MUTED)));
    let mut lines = vec![Line::from(header)];

    for (addr, bytes) in machine.hex_dump_bytes(start, len) {
        let mut spans = vec![Span::styled(format!("{addr:#010x}  "), Style::default().fg(MUTED))];
        let mut ascii = String::with_capacity(16);
        for i in 0..16 {
            if i == 8 {
                spans.push(Span::raw(" "));
            }
            if i < bytes.len() {
                let b = &bytes[i];
                let a = addr + i as u64;
                let in_rip = a >= rip && a < rip_end;
                let at_sp = a >= sp && a < sp + ptr;
                let style = hex_cell_style(b, in_rip, at_sp);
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
        // ASCII is always exactly 16 columns.
        spans.push(Span::styled(format!(" |{ascii}|"), Style::default().fg(MUTED)));
        lines.push(Line::from(spans));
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
    for (start, len, perms) in machine.region_list() {
        let mut notes = Vec::new();
        if start == CODE_BASE {
            notes.push("code image");
        }
        if start >= STACK_TOP - STACK_SIZE {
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
            let (icon, color) = if e.text.contains("fault") || e.text.contains("SIGNAL") {
                ('!', BAD)
            } else if e.text.contains("syscall") || e.text.contains("write") || e.text.contains("exit") {
                ('*', ACCENT2)
            } else if e.text.contains("loaded") {
                ('+', ACCENT)
            } else {
                ('.', MUTED)
            };
            Line::from(vec![
                Span::styled(format!("{icon} "), Style::default().fg(color)),
                Span::styled(format!("{:>6} ", e.icount), Style::default().fg(MUTED)),
                Span::styled(e.text.clone(), Style::default().fg(Color::Gray)),
            ])
        })
        .collect();
    let title = if focused {
        "▶ event log  [focus ↑↓]"
    } else {
        "event log"
    };
    frame.render_widget(Paragraph::new(lines).block(panel(title, focused)), cols[0]);

    let used = machine.stack_used();
    let ratio = (used as f64 / STACK_SIZE as f64).clamp(0.0, 1.0);
    let g = Gauge::default()
        .block(panel("stack depth", false))
        .gauge_style(Style::default().fg(RSP_BG).bg(Color::Rgb(25, 35, 50)))
        .ratio(ratio)
        .label(Span::styled(
            format!("{used} / {STACK_SIZE} B"),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .use_unicode(true);
    frame.render_widget(g, cols[1]);
}

fn draw_footer(frame: &mut Frame, area: Rect, machine: &Machine, ui: &UiState) {
    let auto = if ui.auto_step {
        Span::styled(" AUTO ", Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(" auto ", Style::default().fg(MUTED))
    };
    let focus = Span::styled(
        format!(" focus:{} ", ui.focus.label()),
        Style::default().fg(Color::Black).bg(BORDER_HOT).add_modifier(Modifier::BOLD),
    );
    let help = Line::from(vec![
        Span::styled(" Space ", Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("step", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" a ", Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD)),
        Span::styled("auto", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" r ", Style::default().fg(Color::Black).bg(OK).add_modifier(Modifier::BOLD)),
        Span::styled("run", Style::default().fg(MUTED)),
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
        Span::styled("goto", Style::default().fg(MUTED)),
        Span::raw(" "),
        Span::styled(" R ", Style::default().fg(Color::Black).bg(Color::Rgb(180, 100, 255)).add_modifier(Modifier::BOLD)),
        Span::styled("reset", Style::default().fg(MUTED)),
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
