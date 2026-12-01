# BinB

An instruction-accurate x86 / x86-64 emulator written in Rust. It is designed
to run real-world glibc- and musl-linked Linux binaries, and to compile to
WebAssembly so it can run inside a web UI.

| Crate | Description | Python package |
| --- | --- | --- |
| [`binb-mem`](crates/binb-mem) | sparse paged guest memory from elfbrowser (R/W/X, access log, dirty-code tracking) | `binb_mem` |
| [`binb-x86`](crates/binb-x86) | the interpreter: integer ISA, SSE through SSE4.2, x87/MMX, with a deterministic software FPU | `binb_x86` (uses `binb_mem.Memory`) |
| [`binb-arm64`](crates/binb-arm64) | AArch64 interpreter: integer/bitfield/cond, LSE atomics, scalar FP (`rustc_apfloat`) + NEON | `binb_arm64` (uses `binb_mem.Memory`) |
| [`binb-linux`](crates/binb-linux) | Linux user-mode stub: `read`/`write`/`open`/`close`/`brk`/`mmap`/`mprotect`/`exit` | `binb_linux` |
| [`binb-tui`](crates/binb-tui) | ratatui stepper (x86 / arm64): registers, flags, disassembly, memory, verbose trace | — |

![BinB TUI stepping hello64 shellcode](docs/assets/binb-tui.gif)

*Stepping the bundled `hello64.hex` shellcode — write(1, …) then exit(0).*  
[Still frame (PNG)](docs/assets/binb-tui.png) · full TUI docs in [`crates/binb-tui`](crates/binb-tui).

Each crate has its own Python binding, behind its `python` feature and built
by its own `pyproject.toml`. Each crate's README contains runnable Rust
examples, which run as doctests, and Python examples, which run in the
crate's Python tests.

Behaviour is checked against independent reference models: randomized
operation sequences for memory, and per-instruction oracles for integer, SSE,
x87 and SSE4.2 string instructions. Each crate's README has a Testing section
describing them.

## Quick start

```sh
cargo test                                         # unit, reference-model and README tests
cargo build --target wasm32-unknown-unknown        # core crates build for wasm

uv venv .venv && source .venv/bin/activate && pip install maturin
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-x86 && maturin develop --release)
(cd crates/binb-arm64 && maturin develop --release)
(cd crates/binb-linux && maturin develop --release)
python -m unittest discover -s crates/binb-mem/python/tests
python -m unittest discover -s crates/binb-x86/python/tests
python -m unittest discover -s crates/binb-arm64/python/tests
python -m unittest discover -s crates/binb-linux/python/tests
```

## Real examples

### Interactive TUI

```sh
# demo blob (hello + exit) — opens the ratatui UI
cargo run -p binb-tui
cargo run -p binb-tui -- --arch arm64

# hex file with comments / spaces
cargo run -p binb-tui -- --file crates/binb-tui/examples/hello64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/hello_arm64.hex

# longer TUI demos (`a` ≈240ms/insn): long ≈5 min, longer ≈10 min
cargo run -p binb-tui -- --file crates/binb-tui/examples/long_x86_64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/longer_arm64.hex

# self-modifying / staged shellcode (RWX image + non-zero entry)
cargo run -p binb-tui -- --rwx --entry 0x20 --file stage.bin

# text-only per-instruction trace (no TUI)
cargo run -p binb-tui -- --verbose --file crates/binb-tui/examples/exit_rax.asm.hex
```

Verbose trace of `exit_rax.asm.hex` (leave `rax=42`, then `exit(42)`):

```text
[     1] 0x10000000: 48 31 c0           xor rax, rax
         Δ flags: PF=1* ZF=1* (rflags=00000246)
[     2] 0x10000003: 48 ff c0           inc rax
         Δ rax: 0x0 → 0x1, flags: PF=0* ZF=0* (rflags=00000202)
[     3] 0x10000006: b8 2a 00 00 00     mov eax, 0x2a
         Δ rax: 0x1 → 0x2a
…
[     6] 0x10000013: 0f 05              syscall
--- halt: Exited(42) after 6 instructions ---
```

Keys in the TUI: `Space` step · `a` auto · `r` run · `R` reset · `s` memory view · `q` quit.

### Run shellcode from Rust

Tiny Linux `write`/`exit` layer inside `binb-x86`:

```sh
cargo run -p binb-x86 --example run_shellcode
# Hello from shellcode!
# --- Exited(0) after 10 instructions (56 bytes of 64-bit code)

cargo run -p binb-x86 --example run_shellcode -- --32
cargo run -p binb-x86 --example run_shellcode -- 4831ff b83c000000 0f05

# AArch64: mov x0,#0 ; mov x8,#93 ; svc #0
cargo run -p binb-arm64 --example run_shellcode
# syscall nr=93 a0=0 after 3 instructions
```

Same x86 blob under the shared [`binb-linux`](crates/binb-linux) stub (`SyscallStub`):

```sh
cargo run -p binb-linux --example run_shellcode
# Hello from shellcode!
# --- exited Some(0) after 10 instructions (64-bit)
```

Inline hex that just calls `exit(0)`:

```sh
cargo run -p binb-tui -- --verbose -- 31c0 4831ff b83c000000 0f05
```

### Python (`binb_linux` stub)

```sh
python crates/binb-linux/python/examples/hello_stub.py
```

```python
import binb_mem, binb_linux, binb_x86

CODE, STACK = 0x1000_0000, 0x7FFF_0000
MSG = b"Hello from binb_linux!\n"
program = bytes([
    0xEB, 0x1B, 0x5E,
    0xBF, 1, 0, 0, 0,
    0xBA, len(MSG), 0, 0, 0,
    0xB8, binb_linux.x64.WRITE, 0, 0, 0, 0x0F, 0x05,
    0x31, 0xFF,
    0xB8, binb_linux.x64.EXIT, 0, 0, 0, 0x0F, 0x05,
    0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
]) + MSG

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x"); mem.poke(CODE, program)
mem.map(STACK - 0x10000, 0x10000, "rw-")

cpu = binb_x86.Cpu(64)
cpu.rip = CODE
cpu["rsp"] = STACK

stub = binb_linux.SyscallStub()
stub.map_heap(mem)
while True:
    stop = cpu.run(mem)
    result = stub.dispatch(cpu, mem, stop)
    if result.kind == "exit":
        break
print(bytes(stub.stdout).decode(), end="")
```

### Python (`binb_arm64`)

```sh
python crates/binb-arm64/python/examples/hello_syscall.py
python crates/binb-arm64/python/examples/lse_atomics.py
```

## License

GPL-3.0-or-later.
