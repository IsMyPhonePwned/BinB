# binb-linux

Linux user-mode support for BinB.

| Layer | What it is |
| --- | --- |
| [`process`](src/process) | Full **Linux syscall + process model** ported from elfbrowser (`vfs`, fd table, 80+ syscalls, x86-64 / i386 / arm64 ABIs) |
| [`stub`](src/stub.rs) | Smaller shellcode-oriented [`SyscallStub`] kept for demos / TUI / Python |
| [`vfs`](src/vfs.rs) | Virtual filesystem + fd table used by the process model |

## Process model

```rust
use binb_mem::{Memory, Perms};
use binb_x86::{Cpu, Event, Mode};
use binb_linux::{SyscallAction, SyscallHandler};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RW);
mem.poke(0x1000, b"hi").unwrap();

let mut cpu = Cpu::new(Mode::Bits64);
let mut proc = SyscallHandler::for_x86(0x2000_0000, Mode::Bits64);

cpu.gpr[binb_x86::cpu::reg::RAX] = 1; // write
cpu.gpr[binb_x86::cpu::reg::RDI] = 1;
cpu.gpr[binb_x86::cpu::reg::RSI] = 0x1000;
cpu.gpr[binb_x86::cpu::reg::RDX] = 2;
assert!(matches!(
    proc.dispatch_x86(&mut cpu, &mut mem, Event::Syscall).unwrap(),
    SyscallAction::Continue
));
assert_eq!(proc.stdout, b"hi");
```

ARM64 uses the same handler via `handle_arm64_cpu` (`X8` = nr, `X0`–`X5` = args).

Load files into the guest with `proc.vfs.add_file("/etc/passwd", data)` or
`VirtualFs::with_sysroot("/path/to/rootfs")`. Network syscalls require
`proc.allow_network = true`.

`Process` is a type alias for `SyscallHandler`.

## Syscall stub

Handled on x86-64 (`syscall`) and i386 (`int 0x80` / `sysenter`):

| Call | Notes |
| --- | --- |
| `read` | fd 0 → EOF (0); else `-EBADF` |
| `write` | fd 1/2 captured into the stub's stdout buffer |
| `open` | always `-ENOENT` (so error paths are exercisable) |
| `close` | always `0` |
| `brk` | bump allocator inside a pre-mapped heap arena |
| `mmap` | anonymous maps from a bump base (or fixed address) |
| `mprotect` | remaps the range with the requested `PROT_*` |
| `exit` / `exit_group` | reports process exit |

Anything else returns `-ENOSYS`.

```rust
use binb_mem::{Memory, Perms};
use binb_x86::{Cpu, Event, Mode};
use binb_linux::{Dispatch, SyscallStub};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RW);
mem.poke(0x1000, b"hi").unwrap();

let mut cpu = Cpu::new(Mode::Bits64);
cpu.gpr[binb_x86::cpu::reg::RAX] = 1; // write
cpu.gpr[binb_x86::cpu::reg::RDI] = 1;
cpu.gpr[binb_x86::cpu::reg::RSI] = 0x1000;
cpu.gpr[binb_x86::cpu::reg::RDX] = 2;

let mut linux = SyscallStub::new();
linux.map_heap(&mut mem);
match linux.dispatch(&mut cpu, &mut mem, Event::Syscall) {
    Dispatch::Continue { note } => assert!(note.contains("write")),
    other => panic!("{other:?}"),
}
assert_eq!(linux.stdout, b"hi");
```

## Layout defaults (stub)

| Region | Base | Size |
| --- | --- | --- |
| heap (`brk`) | `0x2000_0000` | 1 MiB |
| anonymous `mmap` bump | `0x4000_0000` | grows upward |

## Python

Python bindings currently expose the stub API:

```sh
uv venv .venv && source .venv/bin/activate && pip install maturin
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-x86 && maturin develop --release)
(cd crates/binb-linux && maturin develop --release)
python -m unittest discover -s crates/binb-linux/python/tests
python crates/binb-linux/python/examples/hello_stub.py
```

## Examples

```sh
# Every dispatched syscall number (x86-64 / i386 / arm64)
cargo run -p binb-linux --example linux_all_syscalls
cargo run -p binb-linux --example linux_all_syscalls -- --arch i386
cargo run -p binb-linux --example linux_all_syscalls -- --arch arm64 --quiet

# Realistic bring-up tour (identity → VFS → mmap → clocks → exit)
cargo run -p binb-linux --example linux_process_tour

# Original shellcode stub demo
cargo run -p binb-linux --example linux_run_shellcode
```

`all_syscalls` walks **all** numbers handled by `handle_64` / `handle_32` /
`handle_arm64` and prints `nr`, name, and return value.

## Testing

```sh
cargo test -p binb-linux
```

Each syscall module under `src/process/linux/` carries its own unit tests next to the
implementation. Shared helpers live in `linux/test_support.rs`.

Dispatch-level coverage (exit/identity, x86-64 / arm64 “every number” smoke, i386
samples) lives in `src/process/mod.rs` tests.
