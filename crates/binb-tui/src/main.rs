//! Interactive BinB stepper: ratatui TUI or `--verbose` text trace.

mod app;
mod arch;
mod load;
mod machine;
mod sched;
mod screenshot;
mod ui;

use std::path::PathBuf;

use clap::Parser;

use arch::Arch;
use load::{is_elf, load_hex_args, load_path, load_stdin, BlobFormat, LoadedBlob};
use machine::{ElfLoadOptions, Machine, MachineOptions};

#[derive(Parser, Debug)]
#[command(
    name = "binb-tui",
    about = "Step through x86 / arm64 shellcode or Linux ELF binaries",
    after_help = "Examples:\n  \
        binb-tui\n  \
        binb-tui --arch arm64\n  \
        binb-tui --file shellcode.bin\n  \
        binb-tui --file crates/binb-exec/testdata/hello-x64\n  \
        binb-tui --sysroot /path/to/sysroot-x64 --file hello_dynamic\n  \
        binb-tui --file crates/binb-tui/examples/echo64.hex --stdin hello\n  \
        binb-tui --verbose -- 31c0 90 f4"
)]
struct Args {
    /// Guest architecture: x86-64 (default), i386, or arm64.
    /// Ignored for ELF files (taken from the ELF header).
    #[arg(long, default_value = "x86-64", value_name = "ARCH")]
    arch: String,

    /// Emulate as 32-bit (i386) instead of x86-64 (shorthand for `--arch i386`).
    #[arg(long = "32")]
    bits32: bool,

    /// Print a step-by-step text trace instead of opening the TUI.
    #[arg(long, short = 'v')]
    verbose: bool,

    /// Max instructions for `--verbose` and the TUI `r` (run) key.
    #[arg(long, default_value_t = 100_000)]
    max_steps: u64,

    /// Load shellcode or ELF from a file (or `-` for stdin).
    #[arg(long, short = 'F', value_name = "PATH")]
    file: Option<PathBuf>,

    /// Force interpreting the file / stdin as hex text (not ELF).
    #[arg(long)]
    hex: bool,

    /// Force interpreting the file / stdin as raw shellcode bytes (not ELF).
    #[arg(long)]
    raw: bool,

    /// Host directory mounted as guest `/` (needed for dynamic ELF / ld.so).
    #[arg(long, value_name = "DIR")]
    sysroot: Option<PathBuf>,

    /// Preload guest stdin (bytes as UTF-8 text). A trailing newline is appended
    /// if the value does not already end with one.
    #[arg(long, value_name = "TEXT")]
    stdin: Option<String>,

    /// Entry offset into a shellcode blob (hex or decimal). Ignored for ELF.
    #[arg(long, default_value = "0", value_parser = parse_u64_arg)]
    entry: u64,

    /// Map a shellcode blob RWX. Ignored for ELF.
    #[arg(long)]
    rwx: bool,

    /// Extra padding bytes mapped after a shellcode blob. Ignored for ELF.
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

    /// Hex shellcode bytes, or ELF guest argv when `--file` is an ELF.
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

fn load_blob(args: &Args, arch: Arch) -> Result<LoadedBlob, String> {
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
        Ok(LoadedBlob {
            bytes: Machine::default_shellcode(arch),
            source: "<demo>".into(),
            format: "demo",
        })
    }
}

fn resolve_arch(args: &Args) -> Result<Arch, String> {
    if args.bits32 {
        if args.arch != "x86-64" && args.arch != "x86_64" {
            let a: Arch = args.arch.parse()?;
            if a != Arch::X86_32 {
                return Err("--32 selects i386; omit --arch or use --arch i386".into());
            }
        }
        return Ok(Arch::X86_32);
    }
    args.arch.parse()
}

fn apply_stdin_arg(machine: &mut Machine, args: &Args) {
    if let Some(text) = &args.stdin {
        let mut data = text.as_bytes().to_vec();
        if !data.ends_with(b"\n") {
            data.push(b'\n');
        }
        machine.set_stdin(data);
    }
}

fn build_machine(args: &Args) -> Result<Machine, String> {
    let arch_hint = resolve_arch(args)?;
    let loaded = load_blob(args, arch_hint)?;

    if loaded.bytes.is_empty() {
        return Err("empty image".into());
    }

    let treat_as_elf = loaded.format == "elf"
        || (loaded.format == "raw" && is_elf(&loaded.bytes) && !args.hex && !args.raw);

    if treat_as_elf {
        let argv: Vec<Vec<u8>> = if args.code.is_empty() {
            vec![loaded.source.as_bytes().to_vec()]
        } else {
            args.code.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let opts = ElfLoadOptions {
            source: format!("{} [elf]", loaded.source),
            args: argv,
            env: Vec::new(),
            sysroot: args.sysroot.as_ref().map(|p| p.display().to_string()),
        };
        let machine = Machine::from_elf(&loaded.bytes, opts)?;
        eprintln!(
            "binb-tui: {} — ELF {} bytes, {}, entry {:#x}{}",
            machine.options.source,
            machine.blob.len(),
            machine.arch.name(),
            machine.elf.as_ref().map(|e| e.entry).unwrap_or(0),
            machine
                .elf
                .as_ref()
                .and_then(|e| e.interp_path.as_deref())
                .map(|p| format!(", interp {p}"))
                .unwrap_or_default()
        );
        Ok(machine)
    } else {
        if args.entry as usize >= loaded.bytes.len() {
            return Err(format!(
                "entry {:#x} is past end of {}-byte blob",
                args.entry,
                loaded.bytes.len()
            ));
        }
        let options = MachineOptions {
            entry_offset: args.entry,
            rwx: args.rwx,
            pad: args.pad,
            source: format!("{} [{}]", loaded.source, loaded.format),
        };
        eprintln!(
            "binb-tui: {} — {} bytes, {}, entry +{:#x}{}",
            options.source,
            loaded.bytes.len(),
            arch_hint.name(),
            args.entry,
            if args.rwx { ", RWX" } else { "" }
        );
        Ok(Machine::with_options(arch_hint, &loaded.bytes, options))
    }
}

fn main() {
    let args = Args::parse();
    if args.hex && args.raw {
        eprintln!("--hex and --raw are mutually exclusive");
        std::process::exit(2);
    }

    if args.screenshot.is_some() || args.screenshot_gif.is_some() {
        if let Some(path) = &args.screenshot {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut machine = build_machine(&args).unwrap_or_else(|e| {
                eprintln!("load error: {e}");
                std::process::exit(2);
            });
            apply_stdin_arg(&mut machine, &args);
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
            let mut machine = build_machine(&args).unwrap_or_else(|e| {
                eprintln!("load error: {e}");
                std::process::exit(2);
            });
            apply_stdin_arg(&mut machine, &args);
            if let Err(e) = screenshot::write_gif(&mut machine, path, args.screenshot_gif_frames, 35)
            {
                eprintln!("screenshot-gif error: {e}");
                std::process::exit(1);
            }
            eprintln!("wrote {}", path.display());
        }
        return;
    }

    let mut machine = build_machine(&args).unwrap_or_else(|e| {
        eprintln!("load error: {e}");
        std::process::exit(2);
    });
    apply_stdin_arg(&mut machine, &args);

    if args.verbose {
        app::run_verbose(machine, args.max_steps);
    } else if let Err(e) = app::run_tui(machine, args.max_steps) {
        eprintln!("tui error: {e}");
        std::process::exit(1);
    }
}
