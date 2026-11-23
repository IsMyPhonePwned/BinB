# binb-linux

Minimal Linux user-mode support for BinB. Today this is a **syscall stub** aimed
at shellcode and early process bring-up; ELF loading, auxv, and a real VFS will
land here later.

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

## Layout defaults

| Region | Base | Size |
| --- | --- | --- |
| heap (`brk`) | `0x2000_0000` | 1 MiB |
| anonymous `mmap` bump | `0x4000_0000` | grows upward |

## Python

```sh
uv venv .venv && source .venv/bin/activate && pip install maturin
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-x86 && maturin develop --release)
(cd crates/binb-linux && maturin develop --release)
python -m unittest discover -s crates/binb-linux/python/tests
python crates/binb-linux/python/examples/hello_stub.py
```

```python
import binb_mem, binb_x86, binb_linux

mem = binb_mem.Memory()
# ... map code + stack ...
cpu = binb_x86.Cpu(64)
stub = binb_linux.SyscallStub()
stub.map_heap(mem)

while True:
    stop = cpu.run(mem)
    result = stub.dispatch(cpu, mem, stop)
    if result.kind == "exit":
        break
print(bytes(stub.stdout))
```

## Testing

```sh
cargo test -p binb-linux
```
