//! Terminal event loop.

use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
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

        if !event::poll(Duration::from_millis(80))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Char(' ') | KeyCode::Char('n') => {
                if machine.halt == Halt::Running {
                    machine.step_one();
                    ui.bump_flash();
                }
            }
            KeyCode::Char('a') => {
                if machine.halt == Halt::Running {
                    ui.auto_step = !ui.auto_step;
                }
            }
            KeyCode::Char('r') => {
                ui.auto_step = false;
                if machine.halt == Halt::Running {
                    machine.run_until_stop(max_steps);
                    ui.bump_flash();
                }
            }
            KeyCode::Char('R') => {
                ui.auto_step = false;
                ui.mem_scroll = 0;
                ui.disasm_scroll = 0;
                ui.log_scroll = 0;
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
            KeyCode::PageUp => ui.scroll_focused(-8),
            KeyCode::PageDown => ui.scroll_focused(8),
            KeyCode::Up | KeyCode::Char('k') => ui.scroll_focused(1),
            KeyCode::Down | KeyCode::Char('j') => ui.scroll_focused(-1),
            _ => {}
        }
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
    if !machine.linux.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&machine.linux.stdout));
    }
}
