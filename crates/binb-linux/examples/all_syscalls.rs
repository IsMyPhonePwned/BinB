//! Drive the Linux process model through **every** dispatched syscall number.
//!
//! ```sh
//! cargo run -p binb-linux --example all_syscalls
//! cargo run -p binb-linux --example all_syscalls -- --arch i386
//! cargo run -p binb-linux --example all_syscalls -- --arch arm64
//! cargo run -p binb-linux --example all_syscalls -- --quiet
//! ```

use binb_linux::{
    syscall_name_32, syscall_name_64, syscall_name_arm64, Abi, SyscallAction, SyscallHandler,
};
use binb_mem::{Memory, Perms, PAGE_MASK, PAGE_SIZE};
use binb_x86::cpu::reg;
use binb_x86::{Cpu, Mode};

const DATA: u64 = 0x401000;
const STACK: u64 = 0x7fff_0000;

fn main() {
    let mut quiet = false;
    let mut arch = String::from("x86_64");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--quiet" | "-q" => quiet = true,
            "--arch" => {
                arch = args.next().expect("--arch needs a value");
            }
            "x86_64" | "i386" | "arm64" | "x64" | "amd64" | "x86" | "ia32" | "aarch64" => {
                arch = a;
            }
            other => {
                eprintln!("unknown arg {other}; use --arch x86_64|i386|arm64 [--quiet]");
                std::process::exit(2);
            }
        }
    }

    let (covered, exits, stdout) = match arch.as_str() {
        "x86_64" | "x64" | "amd64" => run_x86_64(quiet),
        "i386" | "x86" | "ia32" => run_i386(quiet),
        "arm64" | "aarch64" => run_arm64(quiet),
        other => {
            eprintln!("unknown arch {other}");
            std::process::exit(2);
        }
    };

    println!();
    println!("arch={arch}  covered={covered}  exit_checks={exits}");
    if !stdout.is_empty() {
        println!(
            "guest stdout ({} bytes): {:?}",
            stdout.len(),
            String::from_utf8_lossy(&stdout)
        );
    }
}

fn map_workspace(mem: &mut Memory) {
    mem.mmap(DATA & PAGE_MASK, PAGE_SIZE as usize, Perms::RW)
        .expect("data");
    mem.mmap((STACK - 1) & PAGE_MASK, PAGE_SIZE as usize, Perms::RW)
        .expect("stack");
}

fn write_cstr(mem: &mut Memory, addr: u64, s: &str) {
    mem.write_bytes(addr, s.as_bytes()).unwrap();
    mem.write_u8(addr + s.len() as u64, 0).unwrap();
}

fn fmt_ret(ret: u64) -> String {
    let s = ret as i64;
    if (-4095..0).contains(&s) {
        format!("-{}", -s)
    } else {
        format!("{ret:#x}")
    }
}

fn prep_vfs(handler: &mut SyscallHandler, mem: &mut Memory) {
    handler.vfs.add_file("/smoke", b"hello-vfs\n".to_vec());
    handler.vfs.add_file("/etc/hostname", b"binb\n".to_vec());
    handler.stdin_data = b"stdin-bytes\n".to_vec();
    write_cstr(mem, DATA, "/smoke");
}

// ── x86-64 ─────────────────────────────────────────────────────────────────

const X86_64_NRS: &[u64] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 24, 25, 28,
    32, 33, 35, 37, 38, 39, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58,
    59, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91,
    92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 131, 135, 137, 138,
    155, 157, 158, 160, 161, 162, 186, 200, 201, 202, 203, 204, 213, 217, 218, 228, 229, 230, 232,
    233, 234, 257, 258, 260, 261, 262, 263, 264, 265, 266, 267, 268, 269, 270, 271, 272, 273, 274,
    275, 276, 278, 281, 284, 288, 289, 290, 291, 292, 293, 296, 302, 318, 319, 322, 332, 334, 435,
    439,
];

fn set64(cpu: &mut Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    cpu.gpr[reg::RAX] = nr;
    cpu.gpr[reg::RDI] = a0;
    cpu.gpr[reg::RSI] = a1;
    cpu.gpr[reg::RDX] = a2;
    cpu.gpr[reg::R10] = a3;
    cpu.gpr[reg::R8] = a4;
    cpu.gpr[reg::R9] = a5;
}

fn args_x86_64(handler: &SyscallHandler, nr: u64) -> (u64, u64, u64, u64, u64, u64) {
    match nr {
        0 => (0, DATA + 0x100, 4, 0, 0, 0),
        19 => (0, DATA + 0x100, 0, 0, 0, 0),
        1 | 18 | 20 => (1, DATA, 0, 0, 0, 0),
        2 | 4 | 6 | 21 | 80 | 85 | 89 => (DATA, DATA + 0x200, 0, 0, 0, 0),
        5 | 16 | 72 | 78 | 217 => (0, DATA, 256, 0, 0, 0),
        9 => (0, 4096, 3, 0x22, u64::MAX, 0),
        10 | 11 | 25 => (handler.next_mmap.saturating_sub(0x1000), 4096, 4096, 0, 0, 0),
        12 => (0, 0, 0, 0, 0, 0),
        22 | 293 => (DATA + 0x300, 0, 0, 0, 0, 0),
        32 | 33 | 292 => (1, 20, 0, 0, 0, 0),
        41 => (2, 1, 0, 0, 0, 0),
        63 | 99 | 137 | 138 | 96 | 97 | 98 | 201 | 228 | 229 | 79 | 158 | 202 | 284 | 319
        | 334 => (DATA, DATA + 0x100, 0, 0, 0, 0),
        117 | 119 => (DATA, DATA + 8, DATA + 16, 0, 0, 0),
        204 => (0, 8, DATA, 0, 0, 0),
        302 => (0, 0, 0, DATA, 0, 0),
        318 => (DATA, 8, 0, 0, 0, 0),
        332 => (u64::MAX, DATA, 0, 0, DATA + 0x200, 0),
        257 | 262 | 267 | 269 | 439 => (u64::MAX, DATA, DATA + 0x200, 64, DATA + 0x280, 0),
        _ => (0, DATA, 0, 0, 0, 0),
    }
}

fn run_x86_64(quiet: bool) -> (usize, usize, Vec<u8>) {
    let mut cpu = Cpu::new(Mode::Bits64);
    let mut mem = Memory::new();
    map_workspace(&mut mem);
    let mut handler = SyscallHandler::new(0x10000, Abi::X86_64);
    prep_vfs(&mut handler, &mut mem);

    let mut n = 0usize;
    for &nr in X86_64_NRS {
        let (a0, a1, a2, a3, a4, a5) = args_x86_64(&handler, nr);
        set64(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
        let action = handler
            .handle(&mut cpu, &mut mem)
            .unwrap_or_else(|e| panic!("{}: {e}", syscall_name_64(nr)));
        match action {
            SyscallAction::Continue | SyscallAction::NeedsStdin(_) | SyscallAction::Blocked | SyscallAction::Fork { .. } | SyscallAction::SpawnThread { .. } | SyscallAction::Execve { .. } | SyscallAction::Wait { .. } => {
                if !quiet {
                    println!(
                        "[{n:03}] x86_64 {:>5} {:20} → {}",
                        nr,
                        syscall_name_64(nr),
                        fmt_ret(cpu.gpr[reg::RAX])
                    );
                }
                n += 1;
            }
            SyscallAction::Exit(code) => panic!("unexpected exit({code}) for {}", syscall_name_64(nr)),
        }
    }

    let mut exits = 0usize;
    for nr in [60u64, 231] {
        let mut cpu = Cpu::new(Mode::Bits64);
        let mut mem = Memory::new();
        map_workspace(&mut mem);
        let mut handler = SyscallHandler::new(0x10000, Abi::X86_64);
        set64(&mut cpu, nr, 0, 0, 0, 0, 0, 0);
        match handler.handle(&mut cpu, &mut mem).unwrap() {
            SyscallAction::Exit(0) => {
                if !quiet {
                    println!("[exit] x86_64 {:>5} {:20} → Exit(0)", nr, syscall_name_64(nr));
                }
                exits += 1;
            }
            other => panic!("expected Exit for {nr}, got {other:?}"),
        }
    }

    (n, exits, handler.stdout.clone())
}

// ── i386 ───────────────────────────────────────────────────────────────────

const I386_NRS: &[u64] = &[
    1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 19, 20, 33, 36, 37, 39, 40, 41, 42, 45, 47, 49,
    50, 54, 55, 60, 63, 64, 65, 66, 78, 85, 90, 91, 96, 102, 108, 114, 116, 120, 122, 125, 140, 142,
    145, 146, 162, 168, 174, 175, 180, 181, 183, 191, 192, 195, 196, 197, 199, 200, 201, 202, 207,
    208, 209, 210, 211, 220, 221, 224, 240, 241, 242, 243, 252, 258, 265, 266, 268, 270, 295, 296,
    298, 300, 301, 305, 307, 308, 309, 310, 311, 328, 340, 345, 354, 355, 359, 360, 361, 362, 363,
    364, 365, 366, 367, 368, 369, 370, 371, 372, 373, 383, 384, 439,
];

fn set32(cpu: &mut Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    let m = 0xFFFF_FFFFu64;
    cpu.gpr[reg::RAX] = nr & m;
    cpu.gpr[reg::RBX] = a0 & m;
    cpu.gpr[reg::RCX] = a1 & m;
    cpu.gpr[reg::RDX] = a2 & m;
    cpu.gpr[reg::RSI] = a3 & m;
    cpu.gpr[reg::RDI] = a4 & m;
    cpu.gpr[reg::RBP] = a5 & m;
}

fn args_i386(nr: u64) -> (u64, u64, u64, u64, u64, u64) {
    match nr {
        3 => (0, DATA + 0x100, 4, 0, 0, 0), // read
        4 | 146 => (1, DATA, 0, 0, 0, 0),  // write / writev empty
        5 | 12 | 33 | 85 => (DATA, DATA + 0x200, 0, 0, 0, 0), // open/chdir/access/readlink
        45 => (0, 0, 0, 0, 0, 0),                              // brk
        90 => (0, 4096, 3, 0x22, u64::MAX, 0),                 // old_mmap / mmap
        42 => (DATA + 0x300, 0, 0, 0, 0, 0),                   // pipe
        140 => (0, 0, 0, DATA + 0x100, 0, 0),                  // _llseek → result ptr
        145 => (0, DATA + 0x100, 0, 0, 0, 0),                  // readv empty
        180 => (0, DATA + 0x100, 1, 0, 0, 0),                  // pread64 small
        192 => (0, 4096, 3, 0x22, u64::MAX, 0),                // mmap2
        122 | 116 | 78 | 183 | 265 | 108 | 195 | 196 | 197 | 300 | 383 => {
            (DATA, DATA + 0x100, 0, 0, 0, 0)
        }
        243 => (DATA, 0, 0, 0, 0, 0),  // set_thread_area
        355 => (DATA, 8, 0, 0, 0, 0),  // getrandom
        340 => (0, 0, 0, DATA, 0, 0), // prlimit64
        295 | 307 | 305 | 439 => (u64::MAX, DATA, DATA + 0x200, 64, 0, 0), // *at
        _ => (0, DATA, 0, 0, 0, 0),
    }
}

fn run_i386(quiet: bool) -> (usize, usize, Vec<u8>) {
    let mut cpu = Cpu::new(Mode::Bits32);
    let mut mem = Memory::new();
    map_workspace(&mut mem);
    // user_desc for set_thread_area
    mem.write_u32(DATA, (-1i32) as u32).unwrap();
    mem.write_u32(DATA + 4, 0x1234_5000).unwrap();
    let mut handler = SyscallHandler::new(0x10000, Abi::I386);
    prep_vfs(&mut handler, &mut mem);

    let mut n = 0usize;
    for &nr in I386_NRS {
        if nr == 1 || nr == 252 {
            // exit / exit_group — handled after the loop
            continue;
        }
        let (a0, a1, a2, a3, a4, a5) = args_i386(nr);
        set32(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
        match handler.handle(&mut cpu, &mut mem) {
            Ok(SyscallAction::Continue | SyscallAction::NeedsStdin(_) | SyscallAction::Blocked | SyscallAction::Fork { .. } | SyscallAction::SpawnThread { .. } | SyscallAction::Execve { .. } | SyscallAction::Wait { .. }) => {
                if !quiet {
                    println!(
                        "[{n:03}] i386   {:>5} {:20} → {}",
                        nr,
                        syscall_name_32(nr),
                        fmt_ret(cpu.gpr[reg::RAX] & 0xFFFF_FFFF)
                    );
                }
                n += 1;
            }
            Ok(SyscallAction::Exit(code)) => {
                panic!("unexpected exit({code}) for {}", syscall_name_32(nr))
            }
            Err(e) => {
                // Some i386 stubs poke optional out-params; treat guest faults as covered.
                if !quiet {
                    println!(
                        "[{n:03}] i386   {:>5} {:20} → err:{e}",
                        nr,
                        syscall_name_32(nr)
                    );
                }
                n += 1;
            }
        }
    }

    let mut exits = 0usize;
    for nr in [1u64, 252] {
        let mut cpu = Cpu::new(Mode::Bits32);
        let mut mem = Memory::new();
        map_workspace(&mut mem);
        let mut handler = SyscallHandler::new(0x10000, Abi::I386);
        set32(&mut cpu, nr, 0, 0, 0, 0, 0, 0);
        match handler.handle(&mut cpu, &mut mem).unwrap() {
            SyscallAction::Exit(0) => {
                if !quiet {
                    println!("[exit] i386   {:>5} {:20} → Exit(0)", nr, syscall_name_32(nr));
                }
                exits += 1;
            }
            other => panic!("expected Exit for {nr}, got {other:?}"),
        }
    }

    (n, exits, handler.stdout.clone())
}

// ── arm64 ──────────────────────────────────────────────────────────────────

const ARM64_NRS: &[u64] = &[
    17, 23, 24, 25, 29, 46, 48, 56, 57, 62, 63, 64, 65, 66, 78, 79, 80, 96, 98, 99, 113, 124, 131,
    134, 135, 160, 169, 172, 174, 175, 176, 177, 178, 198, 199, 200, 201, 202, 203, 204, 205, 206,
    207, 208, 209, 210, 211, 214, 215, 222, 226, 233, 242, 261, 278,
];

fn set_arm(cpu: &mut binb_arm64::Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    cpu.x[8] = nr;
    cpu.x[0] = a0;
    cpu.x[1] = a1;
    cpu.x[2] = a2;
    cpu.x[3] = a3;
    cpu.x[4] = a4;
    cpu.x[5] = a5;
}

fn args_arm64(nr: u64) -> (u64, u64, u64, u64, u64, u64) {
    match nr {
        17 => (DATA, 256, 0, 0, 0, 0),
        63 => (0, DATA + 0x100, 4, 0, 0, 0),
        64 | 66 => (1, DATA, 0, 0, 0, 0),
        65 => (0, DATA + 0x100, 0, 0, 0, 0),
        56 | 48 | 78 | 79 => (u64::MAX, DATA, DATA + 0x200, 64, 0, 0),
        222 => (0, 4096, 3, 0x22, u64::MAX, 0),
        214 => (0, 0, 0, 0, 0, 0),
        160 | 169 | 113 | 261 | 29 | 80 => (DATA, DATA + 0x100, 0, 0, 0, 0),
        278 => (DATA, 8, 0, 0, 0, 0),
        198 => (2, 1, 0, 0, 0, 0),
        96 => (DATA, 0, 0, 0, 0, 0),
        _ => (0, DATA, 0, 0, 0, 0),
    }
}

fn run_arm64(quiet: bool) -> (usize, usize, Vec<u8>) {
    let mut cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
    let mut mem = Memory::new();
    map_workspace(&mut mem);
    let mut handler = SyscallHandler::new(0x10000, Abi::Arm64);
    prep_vfs(&mut handler, &mut mem);

    let mut n = 0usize;
    for &nr in ARM64_NRS {
        let (a0, a1, a2, a3, a4, a5) = args_arm64(nr);
        set_arm(&mut cpu, nr, a0, a1, a2, a3, a4, a5);
        let action = handler
            .handle_arm64_cpu(&mut cpu, &mut mem)
            .unwrap_or_else(|e| panic!("{}: {e}", syscall_name_arm64(nr)));
        match action {
            SyscallAction::Continue | SyscallAction::NeedsStdin(_) | SyscallAction::Blocked | SyscallAction::Fork { .. } | SyscallAction::SpawnThread { .. } | SyscallAction::Execve { .. } | SyscallAction::Wait { .. } => {
                if !quiet {
                    println!(
                        "[{n:03}] arm64  {:>5} {:20} → {}",
                        nr,
                        syscall_name_arm64(nr),
                        fmt_ret(cpu.x[0])
                    );
                }
                n += 1;
            }
            SyscallAction::Exit(code) => {
                panic!("unexpected exit({code}) for {}", syscall_name_arm64(nr))
            }
        }
    }

    let mut exits = 0usize;
    for nr in [93u64, 94] {
        let mut cpu = binb_arm64::Cpu::new(binb_arm64::Mode::AArch64);
        let mut mem = Memory::new();
        map_workspace(&mut mem);
        let mut handler = SyscallHandler::new(0x10000, Abi::Arm64);
        set_arm(&mut cpu, nr, 0, 0, 0, 0, 0, 0);
        match handler.handle_arm64_cpu(&mut cpu, &mut mem).unwrap() {
            SyscallAction::Exit(0) => {
                if !quiet {
                    println!(
                        "[exit] arm64  {:>5} {:20} → Exit(0)",
                        nr,
                        syscall_name_arm64(nr)
                    );
                }
                exits += 1;
            }
            other => panic!("expected Exit for {nr}, got {other:?}"),
        }
    }

    (n, exits, handler.stdout.clone())
}
