//! Interactive BinB stepper: ratatui TUI or `--verbose` text trace.

mod app;
mod load;
mod machine;
mod screenshot;
mod ui;

use std::path::PathBuf;

use clap::Parser;

use binb_x86::Mode;
use load::{load_hex_args, load_path, load_stdin, BlobFormat, LoadedBlob};
use machine::{Machine, MachineOptions};

#[derive(Parser, Debug)]
#[command(
    name = "binb-tui",
    about = "Step through x86 / x86-64 shellcode with registers, flags, and memory",
    after_help = "Examples:\n  \
        binb-tui\n  \
        binb-tui --file shellcode.bin\n  \
        binb-tui --file payload.hex --hex\n  \
        binb-tui --rwx --entry 0x10 --file stage.bin\n  \
        cat blob.bin | binb-tui --file -\n  \
        binb-tui --verbose -- 31c0 90 f4"
)]
struct Args {
    /// Emulate as 32-bit (i386) instead of x86-64.
    #[arg(long = "32")]
    bits32: bool,

    /// Print a step-by-step text trace instead of opening the TUI.
    #[arg(long, short = 'v')]
    verbose: bool,

    /// Max instructions for `--verbose` and the TUI `r` (run) key.
    #[arg(long, default_value_t = 100_000)]
    max_steps: u64,

    /// Load shellcode from a file (or `-` for stdin). Raw binary or hex text.
    #[arg(long, short = 'F', value_name = "PATH")]
    file: Option<PathBuf>,

    /// Force interpreting the file / stdin as hex text.
    #[arg(long)]
    hex: bool,

    /// Force interpreting the file / stdin as raw bytes.
    #[arg(long)]
    raw: bool,

    /// Entry offset into the blob (hex or decimal). Default 0.
    #[arg(long, default_value = "0", value_parser = parse_u64_arg)]
    entry: u64,

    /// Map the blob RWX so self-modifying / staged shellcode can write its image.
    #[arg(long)]
    rwx: bool,

    /// Extra padding bytes mapped after the blob (page-aligned up). Default 0x1000.
    #[arg(long, default_value = "0x1000", value_parser = parse_u64_arg)]
    pad: u64,

    /// Write a PNG of the TUI (no interactive session) after `--screenshot-steps`.
    #[arg(long, value_name = "PATH")]
    screenshot: Option<PathBuf>,

    /// Write an animated GIF of stepping the blob (no interactive session).
    #[arg(long, value_name = "PATH")]
    screenshot_gif: Option<PathBuf>,

    /// Instructions to retire before a still PNG (default 4).
    #[arg(long, default_value_t = 4)]
    screenshot_steps: u64,

    /// Frames to capture for `--screenshot-gif` (default 12).
    #[arg(long, default_value_t = 12)]
    screenshot_gif_frames: u64,

    /// Hex bytes of shellcode (spaces / `\\x` / comments optional). Default: hello+exit demo.
    #[arg(trailing_var_arg = true, allow_hyphen_values = false)]
    code: Vec<String>,
}

fn parse_u64_arg(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn load_blob(args: &Args) -> Result<LoadedBlob, String> {
    let format = if args.hex {
        BlobFormat::Hex
    } else if args.raw {
        BlobFormat::Raw
    } else {
        BlobFormat::Auto
    };

    if let Some(path) = &args.file {
        if path.as_os_str() == "-" {
            load_stdin(format)
        } else {
            load_path(path, format)
        }
    } else if !args.code.is_empty() {
        load_hex_args(&args.code)
    } else {
        let mode = if args.bits32 { Mode::Bits32 } else { Mode::Bits64 };
        Ok(LoadedBlob {
            bytes: Machine::default_shellcode(mode),
            source: "<demo>".into(),
            format: "demo",
        })
    }
}

fn main() {
    let args = Args::parse();
    if args.hex && args.raw {
        eprintln!("--hex and --raw are mutually exclusive");
        std::process::exit(2);
    }

    let mode = if args.bits32 { Mode::Bits32 } else { Mode::Bits64 };
    let loaded = load_blob(&args).unwrap_or_else(|e| {
        eprintln!("load error: {e}");
        std::process::exit(2);
    });

    if loaded.bytes.is_empty() {
        eprintln!("empty shellcode blob");
        std::process::exit(2);
    }
    if args.entry as usize >= loaded.bytes.len() {
        eprintln!(
            "entry {:#x} is past end of {}-byte blob",
            args.entry,
            loaded.bytes.len()
        );
        std::process::exit(2);
    }

    let options = MachineOptions {
        entry_offset: args.entry,
        rwx: args.rwx,
        pad: args.pad,
        source: format!("{} [{}]", loaded.source, loaded.format),
    };

    eprintln!(
        "binb-tui: {} — {} bytes, {}-bit, entry +{:#x}{}",
        options.source,
        loaded.bytes.len(),
        mode.bitness(),
        args.entry,
        if args.rwx { ", RWX" } else { "" }
    );

    if args.screenshot.is_some() || args.screenshot_gif.is_some() {
        if let Some(path) = &args.screenshot {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut machine = Machine::with_options(
                mode,
                &loaded.bytes,
                MachineOptions {
                    entry_offset: args.entry,
                    rwx: args.rwx,
                    pad: args.pad,
                    source: options.source.clone(),
                },
            );
            if let Err(e) = screenshot::write_png(&mut machine, path, args.screenshot_steps) {
                eprintln!("screenshot error: {e}");
                std::process::exit(1);
            }
            eprintln!("wrote {}", path.display());
        }
        if let Some(path) = &args.screenshot_gif {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut machine = Machine::with_options(mode, &loaded.bytes, options);
            if let Err(e) = screenshot::write_gif(&mut machine, path, args.screenshot_gif_frames, 35)
            {
                eprintln!("screenshot-gif error: {e}");
                std::process::exit(1);
            }
            eprintln!("wrote {}", path.display());
        }
        return;
    }

    let machine = Machine::with_options(mode, &loaded.bytes, options);
    if args.verbose {
        app::run_verbose(machine, args.max_steps);
    } else if let Err(e) = app::run_tui(machine, args.max_steps) {
        eprintln!("tui error: {e}");
        std::process::exit(1);
    }
}
