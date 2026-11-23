//! Render the TUI to PNG / animated GIF via ratatui's `TestBackend`.

use std::io;
use std::path::Path;

use font8x8::UnicodeFonts;
use image::{ImageBuffer, Rgba, RgbaImage};
use ratatui::backend::TestBackend;
use ratatui::buffer::Cell;
use ratatui::style::Color;
use ratatui::Terminal;

use crate::machine::{Halt, Machine};
use crate::ui::{self, UiState};

const CELL_W: u32 = 8;
const CELL_H: u32 = 16; // double-height 8x8 for readability
const COLS: u16 = 140;
const ROWS: u16 = 42;

fn color_rgb(c: Color, is_fg: bool) -> [u8; 3] {
    match c {
        Color::Reset => {
            if is_fg {
                [220, 220, 230]
            } else {
                [12, 14, 20]
            }
        }
        Color::Black => [0, 0, 0],
        Color::Red => [220, 60, 60],
        Color::Green => [80, 200, 120],
        Color::Yellow => [240, 200, 80],
        Color::Blue => [80, 140, 240],
        Color::Magenta => [220, 100, 200],
        Color::Cyan => [80, 200, 220],
        Color::Gray | Color::DarkGray => [120, 130, 150],
        Color::LightRed => [255, 120, 120],
        Color::LightGreen => [140, 240, 160],
        Color::LightYellow => [255, 240, 140],
        Color::LightBlue => [120, 180, 255],
        Color::LightMagenta => [255, 140, 220],
        Color::LightCyan => [140, 240, 255],
        Color::White => [240, 240, 245],
        Color::Rgb(r, g, b) => [r, g, b],
        Color::Indexed(i) => indexed_rgb(i),
    }
}

fn indexed_rgb(i: u8) -> [u8; 3] {
    // Approximate xterm 256-color cube / grayscale.
    match i {
        0 => [0, 0, 0],
        1 => [205, 0, 0],
        2 => [0, 205, 0],
        3 => [205, 205, 0],
        4 => [0, 0, 238],
        5 => [205, 0, 205],
        6 => [0, 205, 205],
        7 => [229, 229, 229],
        8 => [127, 127, 127],
        9 => [255, 0, 0],
        10 => [0, 255, 0],
        11 => [255, 255, 0],
        12 => [92, 92, 255],
        13 => [255, 0, 255],
        14 => [0, 255, 255],
        15 => [255, 255, 255],
        16..=231 => {
            let n = i - 16;
            let r = n / 36;
            let g = (n % 36) / 6;
            let b = n % 6;
            let ramp = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
            [ramp(r), ramp(g), ramp(b)]
        }
        232..=255 => {
            let v = 8 + 10 * (i - 232);
            [v, v, v]
        }
    }
}

fn glyph_bitmap(ch: char) -> [u8; 8] {
    font8x8::BASIC_FONTS
        .get(ch)
        .or_else(|| font8x8::LATIN_FONTS.get(ch))
        .or_else(|| font8x8::BLOCK_FONTS.get(ch))
        .or_else(|| font8x8::BOX_FONTS.get(ch))
        .unwrap_or([0u8; 8])
}

fn paint_cell(img: &mut RgbaImage, x0: u32, y0: u32, cell: &Cell) {
    let fg = color_rgb(cell.fg, true);
    let bg = color_rgb(cell.bg, false);
    let sym = cell.symbol();
    let ch = sym.chars().next().unwrap_or(' ');
    let bitmap = glyph_bitmap(ch);

    for row in 0..8u32 {
        let bits = bitmap[row as usize];
        for col in 0..8u32 {
            let on = bits & (1 << col) != 0;
            let (r, g, b) = if on {
                (fg[0], fg[1], fg[2])
            } else {
                (bg[0], bg[1], bg[2])
            };
            // Scale 8x8 → 8x16 (each font row becomes two pixel rows).
            for dy in 0..2u32 {
                img.put_pixel(x0 + col, y0 + row * 2 + dy, Rgba([r, g, b, 255]));
            }
        }
    }
}

fn buffer_to_image(terminal: &Terminal<TestBackend>) -> RgbaImage {
    let buf = terminal.backend().buffer();
    let area = buf.area();
    let mut img = ImageBuffer::from_pixel(
        u32::from(area.width) * CELL_W,
        u32::from(area.height) * CELL_H,
        Rgba([12, 14, 20, 255]),
    );
    for y in 0..area.height {
        for x in 0..area.width {
            let cell = &buf[(x, y)];
            paint_cell(&mut img, u32::from(x) * CELL_W, u32::from(y) * CELL_H, cell);
        }
    }
    img
}

fn draw_frame(terminal: &mut Terminal<TestBackend>, machine: &mut Machine, ui: &UiState) {
    // TestBackend::draw never fails (`Infallible`).
    let _ = terminal.draw(|f| ui::draw(f, machine, ui));
}

fn gif_size() -> (u16, u16) {
    let w = (u32::from(COLS) * CELL_W) as u16;
    let h = (u32::from(ROWS) * CELL_H) as u16;
    (w, h)
}

/// Capture one PNG after stepping `pre_steps` instructions.
pub fn write_png(machine: &mut Machine, path: &Path, pre_steps: u64) -> io::Result<()> {
    let backend = TestBackend::new(COLS, ROWS);
    let mut terminal = Terminal::new(backend).map_err(io::Error::other)?;
    let mut ui = UiState::default();
    ui.mem_view = ui::MemView::Stack;

    for _ in 0..pre_steps {
        if machine.halt != Halt::Running {
            break;
        }
        machine.step_one();
        ui.bump_flash();
        ui.tick = ui.tick.wrapping_add(2);
    }
    draw_frame(&mut terminal, machine, &ui);
    let img = buffer_to_image(&terminal);
    img.save(path).map_err(io::Error::other)?;
    Ok(())
}

/// Capture an animated GIF while auto-stepping `frames` times.
pub fn write_gif(machine: &mut Machine, path: &Path, frames: u64, delay_cs: u16) -> io::Result<()> {
    let backend = TestBackend::new(COLS, ROWS);
    let mut terminal = Terminal::new(backend).map_err(io::Error::other)?;
    let mut ui = UiState::default();
    ui.mem_view = ui::MemView::Stack;

    let (gif_w, gif_h) = gif_size();
    let file = std::fs::File::create(path)?;
    let mut encoder = gif::Encoder::new(file, gif_w, gif_h, &[]).map_err(io::Error::other)?;
    encoder.set_repeat(gif::Repeat::Infinite).map_err(io::Error::other)?;

    let total = frames.max(1);
    for i in 0..total {
        draw_frame(&mut terminal, machine, &ui);
        let img = buffer_to_image(&terminal);
        let mut rgba = img.into_raw();
        let mut frame = gif::Frame::from_rgba_speed(gif_w, gif_h, &mut rgba, 10);
        frame.delay = delay_cs;
        encoder.write_frame(&frame).map_err(io::Error::other)?;

        if machine.halt != Halt::Running {
            // Hold the final frame a bit longer by duplicating once.
            if i + 1 < total {
                frame.delay = delay_cs.saturating_mul(3);
                encoder.write_frame(&frame).map_err(io::Error::other)?;
            }
            break;
        }
        machine.step_one();
        ui.bump_flash();
        ui.tick = ui.tick.wrapping_add(3);
    }
    Ok(())
}
