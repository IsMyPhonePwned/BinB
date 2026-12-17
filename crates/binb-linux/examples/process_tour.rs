//! A realistic guest “tour” of the Linux process model (x86-64 ABI).
//!
//! Walks through identity, VFS I/O, pipes, mmap/brk, clocks, TLS, and exit —
//! the path a small statically linked program would hit during bring-up.
//!
//! ```sh
//! cargo run -p binb-linux --example process_tour
//! ```

use binb_linux::{syscall_name_64, Abi, SyscallAction, SyscallHandler};
use binb_mem::{Memory, Perms, PAGE_MASK, PAGE_SIZE};
use binb_x86::cpu::reg;
use binb_x86::{Cpu, Mode};

const DATA: u64 = 0x401000;

fn main() {
    let mut cpu = Cpu::new(Mode::Bits64);
    let mut mem = Memory::new();
    mem.mmap(DATA & PAGE_MASK, PAGE_SIZE as usize * 2, Perms::RW)
        .unwrap();
    let mut p = SyscallHandler::new(0x0040_0000, Abi::X86_64);
    p.vfs.add_file("/etc/motd", b"welcome to binb-linux\n".to_vec());
    p.vfs.add_file("/tmp/note", b"payload".to_vec());
    p.stdin_data = b"from-host\n".to_vec();
    p.trace = true;

    println!("== process tour (x86-64) ==");

    // Identity
    call(&mut p, &mut cpu, &mut mem, "getpid", 39, 0, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "getuid", 102, 0, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "gettid", 186, 0, 0, 0, 0, 0, 0);

    // uname + cwd
    call(&mut p, &mut cpu, &mut mem, "uname", 63, DATA, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "getcwd", 79, DATA + 0x100, 256, 0, 0, 0, 0);
    write_cstr(&mut mem, DATA + 0x200, "/");
    call(&mut p, &mut cpu, &mut mem, "chdir", 80, DATA + 0x200, 0, 0, 0, 0, 0);

    // VFS open / read / lseek / close
    write_cstr(&mut mem, DATA, "/etc/motd");
    call(
        &mut p,
        &mut cpu,
        &mut mem,
        "openat",
        257,
        u64::MAX,
        DATA,
        0,
        0,
        0,
        0,
    );
    let fd = cpu.gpr[reg::RAX];
    call(&mut p, &mut cpu, &mut mem, "read", 0, fd, DATA + 0x300, 64, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "lseek", 8, fd, 0, 0, 0, 0, 0); // SEEK_SET
    call(&mut p, &mut cpu, &mut mem, "fstat", 5, fd, DATA + 0x400, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "close", 3, fd, 0, 0, 0, 0, 0);

    // stdin + stdout write / writev
    call(&mut p, &mut cpu, &mut mem, "read(stdin)", 0, 0, DATA + 0x500, 16, 0, 0, 0);
    write_cstr(&mut mem, DATA + 0x600, "tour: hello via write\n");
    call(
        &mut p,
        &mut cpu,
        &mut mem,
        "write",
        1,
        1,
        DATA + 0x600,
        22,
        0,
        0,
        0,
    );
    mem.write_u64(DATA + 0x700, DATA + 0x600).unwrap();
    mem.write_u64(DATA + 0x708, 6).unwrap();
    call(&mut p, &mut cpu, &mut mem, "writev", 20, 1, DATA + 0x700, 1, 0, 0, 0);

    // pipe + dup
    call(&mut p, &mut cpu, &mut mem, "pipe", 22, DATA + 0x800, 0, 0, 0, 0, 0);
    let r = mem.read_u32(DATA + 0x800).unwrap() as u64;
    let w = mem.read_u32(DATA + 0x804).unwrap() as u64;
    call(&mut p, &mut cpu, &mut mem, "dup", 32, 1, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "dup2", 33, 1, 9, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "dup3", 292, 9, 10, 0, 0, 0, 0);
    let _ = (r, w);

    // brk + mmap + mprotect + mremap + munmap
    call(&mut p, &mut cpu, &mut mem, "brk(0)", 12, 0, 0, 0, 0, 0, 0);
    let brk = cpu.gpr[reg::RAX];
    call(&mut p, &mut cpu, &mut mem, "brk(+4k)", 12, brk + 0x1000, 0, 0, 0, 0, 0);
    call(
        &mut p,
        &mut cpu,
        &mut mem,
        "mmap",
        9,
        0,
        4096,
        3,
        0x22,
        u64::MAX,
        0,
    );
    let map = cpu.gpr[reg::RAX];
    call(&mut p, &mut cpu, &mut mem, "mprotect", 10, map, 4096, 1, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "mremap", 25, map, 4096, 8192, 0, 0, 0);
    let map2 = cpu.gpr[reg::RAX];
    call(&mut p, &mut cpu, &mut mem, "munmap", 11, map2, 8192, 0, 0, 0, 0);

    // clocks / random / limits
    call(&mut p, &mut cpu, &mut mem, "time", 201, DATA, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "gettimeofday", 96, DATA, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "clock_gettime", 228, 0, DATA, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "clock_getres", 229, 0, DATA, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "getrandom", 318, DATA, 16, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "getrlimit", 97, 3, DATA, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "prlimit64", 302, 0, 3, 0, DATA, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "sysinfo", 99, DATA, 0, 0, 0, 0, 0);

    // TLS / prctl / affinity / eventfd / memfd
    call(&mut p, &mut cpu, &mut mem, "arch_prctl SET_FS", 158, 0x1002, DATA, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "prctl", 157, 15, 0, 0, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "sched_getaffinity", 204, 0, 8, DATA, 0, 0, 0);
    call(&mut p, &mut cpu, &mut mem, "eventfd", 284, 0, 0, 0, 0, 0, 0);
    write_cstr(&mut mem, DATA + 0x900, "note");
    call(&mut p, &mut cpu, &mut mem, "memfd_create", 319, DATA + 0x900, 0, 0, 0, 0, 0);

    // access / statx / umask / getresuid
    write_cstr(&mut mem, DATA, "/tmp/note");
    call(&mut p, &mut cpu, &mut mem, "access", 21, DATA, 0, 0, 0, 0, 0);
    call(
        &mut p,
        &mut cpu,
        &mut mem,
        "statx",
        332,
        u64::MAX,
        DATA,
        0,
        0,
        DATA + 0xa00,
        0,
    );
    call(&mut p, &mut cpu, &mut mem, "umask", 95, 0o022, 0, 0, 0, 0, 0);
    call(
        &mut p,
        &mut cpu,
        &mut mem,
        "getresuid",
        117,
        DATA,
        DATA + 8,
        DATA + 16,
        0,
        0,
        0,
    );

    // Network stub path (denied unless allow_network)
    call(&mut p, &mut cpu, &mut mem, "socket (denied)", 41, 2, 1, 0, 0, 0, 0);
    p.allow_network = true;
    call(&mut p, &mut cpu, &mut mem, "socket (allowed)", 41, 2, 1, 0, 0, 0, 0);

    // exit_group
    set(&mut cpu, 231, 0, 0, 0, 0, 0, 0);
    match p.handle(&mut cpu, &mut mem).unwrap() {
        SyscallAction::Exit(0) => println!("→ exit_group(0)"),
        other => panic!("{other:?}"),
    }

    println!();
    println!("guest stdout:\n{}", String::from_utf8_lossy(&p.stdout));
    println!("trace lines: {}", p.trace_log.len());
}

fn write_cstr(mem: &mut Memory, addr: u64, s: &str) {
    mem.write_bytes(addr, s.as_bytes()).unwrap();
    mem.write_u8(addr + s.len() as u64, 0).unwrap();
}

fn set(cpu: &mut Cpu, nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) {
    cpu.gpr[reg::RAX] = nr;
    cpu.gpr[reg::RDI] = a0;
    cpu.gpr[reg::RSI] = a1;
    cpu.gpr[reg::RDX] = a2;
    cpu.gpr[reg::R10] = a3;
    cpu.gpr[reg::R8] = a4;
    cpu.gpr[reg::R9] = a5;
}

fn call(
    p: &mut SyscallHandler,
    cpu: &mut Cpu,
    mem: &mut Memory,
    label: &str,
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) {
    set(cpu, nr, a0, a1, a2, a3, a4, a5);
    let action = p.handle(cpu, mem).unwrap_or_else(|e| panic!("{label}: {e}"));
    match action {
        SyscallAction::Continue | SyscallAction::NeedsStdin(_) | SyscallAction::Blocked | SyscallAction::Fork { .. } | SyscallAction::SpawnThread { .. } | SyscallAction::Execve { .. } | SyscallAction::Wait { .. } => {
            let ret = cpu.gpr[reg::RAX];
            let s = ret as i64;
            let shown = if (-4095..0).contains(&s) {
                format!("-{}", -s)
            } else {
                format!("{ret:#x}")
            };
            println!(
                "  {label:<22} {} ({nr}) → {shown}",
                syscall_name_64(nr)
            );
        }
        SyscallAction::Exit(code) => panic!("{label}: unexpected exit({code})"),
    }
}
