//! Terminal event loop.

use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::DefaultTerminal;

use crate::machine::{Halt, Machine};
use crate::ui::{self, UiState};

pub fn run_tui(mut machine: Machine, max_steps: u64) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut machine, max_steps);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, machine: &mut Machine, max_steps: u64) -> io::Result<()> {
    let mut ui = UiState::default();
    if machine.sysroot.is_some() || machine.linux.vfs.has_sysroot() {
        ui.mem_view = ui::MemView::Vfs;
    } else if machine.is_elf() {
        ui.mem_view = ui::MemView::Elf;
    }
    loop {
        terminal.draw(|f| ui::draw(f, machine, &ui))?;
        ui.tick = ui.tick.wrapping_add(1);

        // Auto-step cadence: every 3 ticks (~240ms at 80ms poll).
        if ui.auto_step && machine.halt == Halt::Running && ui.tick % 3 == 0 {
            machine.step_one();
            ui.bump_flash();
            if machine.halt != Halt::Running {
                ui.auto_step = false;
            }
        }

        // Short poll so AUTO / RUN stay responsive to pause keys.
        if !event::poll(Duration::from_millis(if ui.auto_step { 16 } else { 80 }))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        // Ignore key-up only; accept Press and Repeat (some terminals omit Press).
        if key.kind == KeyEventKind::Release {
            continue;
        }

        // Goto-address prompt (`G`) — capture hex VA until Enter / Esc.
        if ui.goto_line.is_some() {
            ui.auto_step = false;
            match key.code {
                KeyCode::Esc => {
                    ui.goto_line = None;
                }
                KeyCode::Enter => {
                    let raw = ui.goto_line.take().unwrap_or_default();
                    let trimmed = raw.trim();
                    let hex = trimmed
                        .strip_prefix("0x")
                        .or_else(|| trimmed.strip_prefix("0X"))
                        .unwrap_or(trimmed);
                    match u64::from_str_radix(hex, 16) {
                        Ok(addr) if ui.goto_addr(machine, addr) => {
                            machine.push_log(format!("goto {addr:#x}"));
                            ui.bump_flash();
                        }
                        Ok(addr) => {
                            machine.push_log(format!("goto: {addr:#x} unmapped"));
                        }
                        Err(_) => {
                            machine.push_log(format!("goto: bad address `{trimmed}`"));
                        }
                    }
                }
                KeyCode::Backspace => {
                    if let Some(buf) = ui.goto_line.as_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT)
                        && (c.is_ascii_hexdigit() || c == 'x' || c == 'X') =>
                {
                    if let Some(buf) = ui.goto_line.as_mut() {
                        buf.push(c);
                    }
                }
                _ => {}
            }
            continue;
        }

        // Guest stdin prompt mode — capture typing until Enter / Ctrl-D.
        if matches!(machine.halt, Halt::NeedsStdin(_)) {
            ui.auto_step = false;
            match key.code {
                KeyCode::Esc => break,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if ui.stdin_line.is_empty() {
                        machine.feed_stdin_eof();
                    } else {
                        let line = std::mem::take(&mut ui.stdin_line);
                        machine.feed_stdin(line.as_bytes());
                    }
                    ui.bump_flash();
                }
                KeyCode::Enter => {
                    let mut line = std::mem::take(&mut ui.stdin_line);
                    line.push('\n');
                    machine.feed_stdin(line.as_bytes());
                    ui.bump_flash();
                }
                KeyCode::Backspace => {
                    ui.stdin_line.pop();
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    ui.stdin_line.push(c);
                }
                _ => {}
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Char(' ') | KeyCode::Char('n') | KeyCode::Char('p') => {
                // While AUTO is running, Space / n / p pause instead of stepping.
                if ui.auto_step {
                    ui.auto_step = false;
                    machine.push_log("auto: paused");
                    ui.bump_flash();
                    continue;
                }
                // Mid-trace: seek forward. At tip: live step while Running.
                if !machine.trace_at_tip() || machine.halt == Halt::Running {
                    let _ = machine.trace_step_forward();
                    ui.bump_flash();
                }
            }
            KeyCode::Char('t') => {
                machine.toggle_trace_recording();
                ui.bump_flash();
            }
            KeyCode::Left => {
                if ui.auto_step {
                    ui.auto_step = false;
                }
                if let Err(e) = machine.trace_step_back() {
                    machine.push_log(format!("timeless: {e}"));
                }
                ui.bump_flash();
            }
            KeyCode::Right => {
                if ui.auto_step {
                    ui.auto_step = false;
                }
                match machine.trace_step_forward() {
                    Ok(_) => {}
                    Err(e) => machine.push_log(format!("timeless: {e}")),
                }
                ui.bump_flash();
            }
            KeyCode::Char('a') => {
                // Always allow turning AUTO off; only start when still runnable.
                if ui.auto_step {
                    ui.auto_step = false;
                    machine.push_log("auto: paused");
                } else if machine.halt == Halt::Running {
                    ui.auto_step = true;
                    machine.push_log("auto: on — Space / a / p to pause");
                }
                ui.bump_flash();
            }
            KeyCode::Char('r') => {
                if machine.halt == Halt::Running {
                    ui.auto_step = false;
                    run_interruptible(terminal, machine, &mut ui, max_steps)?;
                    ui.bump_flash();
                }
            }
            KeyCode::Char('R') => {
                ui.auto_step = false;
                ui.mem_scroll = 0;
                ui.disasm_scroll = 0;
                ui.log_scroll = 0;
                ui.stdin_line.clear();
                ui.goto_line = None;
                machine.reset();
                ui.bump_flash();
            }
            KeyCode::Char('s') => {
                ui.mem_view = ui.mem_view.next();
                ui.mem_scroll = 0;
            }
            KeyCode::Char('f') | KeyCode::Tab => {
                ui.focus = ui.focus.next();
            }
            KeyCode::Char('g') => {
                // Snap memory view to the interesting pointer.
                ui.mem_scroll = 0;
                ui.disasm_scroll = 0;
                ui.mem_view = match ui.mem_view {
                    ui::MemView::Code => ui::MemView::Code,
                    _ => ui::MemView::Stack,
                };
                ui.focus = ui::Focus::Mem;
            }
            KeyCode::Char('G') => {
                ui.goto_line = Some(String::new());
                ui.focus = ui::Focus::Mem;
            }
            KeyCode::Char('[') => {
                ui.jump_segment(machine, -1);
                ui.bump_flash();
            }
            KeyCode::Char(']') => {
                ui.jump_segment(machine, 1);
                ui.bump_flash();
            }
            KeyCode::Home => {
                ui.mem_view = ui::MemView::Data;
                ui.mem_scroll = 0;
                ui.focus = ui::Focus::Mem;
            }
            KeyCode::End => {
                let total = machine.mapped_byte_count();
                ui.mem_view = ui::MemView::Data;
                ui.mem_scroll = total.saturating_sub(1) / 16;
                ui.focus = ui::Focus::Mem;
            }
            KeyCode::PageUp => ui.scroll_focused(-8),
            KeyCode::PageDown => ui.scroll_focused(8),
            KeyCode::Up | KeyCode::Char('k') => ui.scroll_focused(1),
            KeyCode::Down | KeyCode::Char('j') => ui.scroll_focused(-1),
            _ => {}
        }
    }
    Ok(())
}

/// Run until halt/budget, but keep the UI alive and honor pause/quit keys.
fn run_interruptible(
    terminal: &mut DefaultTerminal,
    machine: &mut Machine,
    ui: &mut UiState,
    max_steps: u64,
) -> io::Result<()> {
    machine.push_log("run: Space / a / p pause · q abort");
    let start = machine.icount();
    let mut steps: u64 = 0;
    loop {
        if machine.halt != Halt::Running || steps >= max_steps {
            break;
        }
        machine.step_one();
        steps += 1;

        // Poll often enough to feel interruptible without redrawing every insn.
        if steps % 32 == 0 {
            while event::poll(Duration::ZERO)? {
                let Event::Key(key) = event::read()? else {
                    continue;
                };
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        machine.push_log(format!(
                            "run: aborted after {} insn",
                            machine.icount() - start
                        ));
                        return Ok(());
                    }
                    KeyCode::Char(' ')
                    | KeyCode::Char('n')
                    | KeyCode::Char('p')
                    | KeyCode::Char('a') => {
                        machine.push_log(format!(
                            "run: paused after {} insn",
                            machine.icount() - start
                        ));
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        if steps % 256 == 0 {
            terminal.draw(|f| ui::draw(f, machine, ui))?;
        }
    }
    if machine.halt == Halt::Running && steps >= max_steps {
        machine.push_log(format!("run: budget ({max_steps})"));
    }
    Ok(())
}

/// Print a line-oriented verbose trace to stdout (no TUI).
pub fn run_verbose(mut machine: Machine, max_steps: u64) {
    println!(
        "=== binb-tui verbose ({}, max {max_steps} steps) ===",
        machine.arch.name()
    );
    for _ in 0..max_steps {
        if machine.halt != Halt::Running {
            break;
        }
        let pc = machine.pc();
        let before = machine.snapshot_public();
        let halt = machine.step_one();

        let bytes: String = machine
            .last_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        println!(
            "[{:>6}] {pc:#x}: {:<18} {}",
            machine.icount(),
            bytes,
            machine.last_insn
        );

        let names = machine.reg_names();
        let mut diffs = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let now = machine.reg(i);
            if i < before.n_regs && now != before.regs[i] {
                if machine.bitness() == 64 {
                    diffs.push(format!("{name}: {:#x} → {:#x}", before.regs[i], now));
                } else {
                    diffs.push(format!(
                        "{name}: {:#x} → {:#x}",
                        before.regs[i] as u32, now as u32
                    ));
                }
            }
        }
        if machine.flags_word() != before.flags {
            let flags: String = machine
                .flag_bits()
                .iter()
                .filter(|(_, on, ch)| *on || *ch)
                .map(|(n, on, ch)| {
                    format!("{n}={}{}", if *on { 1 } else { 0 }, if *ch { "*" } else { "" })
                })
                .collect::<Vec<_>>()
                .join(" ");
            diffs.push(format!(
                "flags: {flags} ({}={:08x})",
                machine.arch.flags_name(),
                machine.flags_word()
            ));
        }
        if !diffs.is_empty() {
            println!("         Δ {}", diffs.join(", "));
        }

        if halt != Halt::Running {
            break;
        }
    }
    println!(
        "--- halt: {:?} after {} instructions ---",
        machine.halt,
        machine.icount()
    );
    if let Halt::NeedsStdin(n) = machine.halt {
        println!(
            "(guest read needs {n} stdin bytes — pass --stdin TEXT or use the interactive TUI)"
        );
    }
    if !machine.linux.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&machine.linux.stdout));
    }
}
