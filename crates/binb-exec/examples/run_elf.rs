//! Run a Linux ELF (static or dynamic) under BinB.
//!
//! ```sh
//! cargo run -p binb-exec --example run_elf -- crates/binb-exec/testdata/hello-x64
//! cargo run -p binb-exec --example run_elf -- \
//!   --sysroot /path/to/sysroot-x64 \
//!   crates/binb-exec/testdata/hello_dynamic-x64
//!
//! # GDB RSP (like elfbrowser `--gdb`)
//! cargo run -p binb-exec --example run_elf -- --gdb 127.0.0.1:1234 \
//!   crates/binb-exec/testdata/hello-x64
//! ```

use std::env;
use std::path::PathBuf;
use std::process;

use binb_exec::{ExitReason, LoadOptions, Machine};

fn usage(argv0: &str) -> ! {
    eprintln!(
        "usage: {argv0} [--sysroot DIR] [--trace] [--max N] [--gdb ADDR] [--] ELF [ARG...]\n\
         \n\
         Static musl binaries need no sysroot.\n\
         Dynamic glibc binaries need a Linux sysroot containing ld.so + libc.\n\
         --gdb ADDR starts a GDB RSP server (e.g. 127.0.0.1:1234) instead of run."
    );
    process::exit(2);
}

fn main() {
    let _ = env_logger::builder().format_timestamp(None).try_init();

    let mut args: Vec<String> = env::args().collect();
    let argv0 = args.remove(0);

    let mut sysroot: Option<String> = None;
    let mut trace = false;
    let mut max_insns: Option<u64> = None;
    let mut gdb_addr: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => usage(&argv0),
            "--sysroot" => {
                i += 1;
                sysroot = Some(args.get(i).cloned().unwrap_or_else(|| usage(&argv0)));
            }
            "--trace" => trace = true,
            "--gdb" => {
                i += 1;
                gdb_addr = Some(args.get(i).cloned().unwrap_or_else(|| usage(&argv0)));
            }
            "--max" => {
                i += 1;
                let n = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage(&argv0));
                max_insns = Some(n);
            }
            "--" => {
                positional.extend(args[i + 1..].iter().cloned());
                break;
            }
            s if s.starts_with('-') => {
                eprintln!("unknown flag: {s}");
                usage(&argv0);
            }
            _ => {
                positional.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }

    if positional.is_empty() {
        usage(&argv0);
    }

    let elf_path = PathBuf::from(&positional[0]);
    let elf_bytes = std::fs::read(&elf_path).unwrap_or_else(|e| {
        eprintln!("cannot read {}: {e}", elf_path.display());
        process::exit(1);
    });

    let guest_argv: Vec<Vec<u8>> = positional.iter().map(|s| s.as_bytes().to_vec()).collect();

    // Keep glibc happy on older-looking CPUID / AT_HWCAP (matches elfbrowser).
    let mut env = vec![b"GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX,-AVX2,-AVX512F,-FMA,-FMA4,-XSAVE,-XSAVEC,-XSAVEOPT,-XSAVES".to_vec()];
    if let Ok(path) = env::var("PATH") {
        env.push(format!("PATH={path}").into_bytes());
    }

    let mut opts = LoadOptions {
        args: guest_argv,
        env,
        vfs: binb_linux::VirtualFs::new(),
        max_instructions: max_insns.unwrap_or(binb_exec::DEFAULT_MAX_INSTRUCTIONS),
        trace_syscalls: trace,
    };
    if let Some(root) = sysroot {
        opts = opts.with_sysroot(&root);
    }

    let mut machine = Machine::from_elf(&elf_bytes, opts).unwrap_or_else(|e| {
        eprintln!("load failed: {e}");
        process::exit(1);
    });

    eprintln!(
        "loaded {} arch={:?} entry={:#x} interp={:?}",
        elf_path.display(),
        machine.info().arch,
        machine.info().entry,
        machine.info().interp_path
    );

    if let Some(addr) = gdb_addr {
        if let Err(e) = binb_gdb::run_gdb_server(&mut machine, &addr) {
            eprintln!("gdb server: {e}");
            process::exit(1);
        }
        let out = String::from_utf8_lossy(&machine.stdout()).into_owned();
        print!("{out}");
        let err = String::from_utf8_lossy(&machine.stderr()).into_owned();
        eprint!("{err}");
        process::exit(machine.exit_code().unwrap_or(0));
    }

    let reason = machine.run().unwrap_or_else(|e| {
        eprintln!("run failed at pc={:#x}: {e}", machine.guest().pc());
        if !machine.stdout().is_empty() {
            eprint!("{}", String::from_utf8_lossy(&machine.stdout()));
        }
        process::exit(1);
    });

    let out = String::from_utf8_lossy(&machine.stdout()).into_owned();
    print!("{out}");
    let err = String::from_utf8_lossy(&machine.stderr()).into_owned();
    eprint!("{err}");

    match reason {
        ExitReason::Exit(code) => {
            eprintln!(
                "exit {code} after {} instructions",
                machine.guest().icount()
            );
            process::exit(code);
        }
        ExitReason::MaxInstructions => {
            eprintln!(
                "budget exhausted after {} instructions (pc={:#x})",
                machine.guest().icount(),
                machine.guest().pc()
            );
            process::exit(124);
        }
        ExitReason::NeedsStdin(n) => {
            eprintln!("needs stdin ({n} bytes)");
            process::exit(125);
        }
        ExitReason::Breakpoint => {
            eprintln!(
                "stopped on breakpoint at pc={:#x}",
                machine.guest().pc()
            );
            process::exit(126);
        }
        ExitReason::Running => unreachable!(),
    }
}
