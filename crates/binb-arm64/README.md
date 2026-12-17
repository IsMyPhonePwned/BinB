# binb-arm64

Instruction-accurate AArch64 (ARMv8-A user-mode) interpreter for BinB, with an
AArch32 subset, SVE/SME soft state, crypto/CRC/PAC/MTE helpers, and NEON
vector FP. Ported from elfbrowser’s `executor_arm64` and extended.

```rust
use binb_arm64::{step, Cpu, Event, Mode};
use binb_mem::{Memory, Perms};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RX);
mem.poke(0x1000, &[
    0x00, 0x00, 0x80, 0xd2,
    0xa8, 0x0b, 0x80, 0xd2,
    0x01, 0x00, 0x00, 0xd4,
]).unwrap();

let mut cpu = Cpu::new(Mode::AArch64);
cpu.pc = 0x1000;
loop {
    match step(&mut cpu, &mut mem).unwrap() {
        None => {}
        Some(Event::Syscall) => {
            assert_eq!(cpu.x[8], 93);
            break;
        }
    }
}
```

## Coverage

### Core AArch64
| Group | Status |
| --- | --- |
| DP imm/reg, bitfield, CSEL/CCMP, branches, SVC | yes |
| LDR/STR/LDP/STP (+ SIMD forms) | yes |
| LSE atomics (LDADD/SWP/CAS/…) | yes (llvm-mc verified) |
| Exclusive monitor (LDXR/STXR/LDXP/STXP + CLREX) | **real local monitor** |
| Scalar FP (softfloat) + FCMP/FCSEL/FMADD/FCVT* | yes + FPCR trap path |
| NEON integer + **vector FP** + **ADDP** + **three-different** | yes |

### Extensions
| Extension | Status |
| --- | --- |
| CRC32 / CRC32C | yes |
| AES (AESE/AESD/AESMC/AESIMC) + SHA1/SHA256 ops | yes (soft tables) |
| Pointer auth (PAC/AUT/XPAC) | yes (deterministic soft mixer + keys on `Cpu`) |
| MTE (IRG/LDG/STG + `Memory` tag map / `FaultKind::TagCheck`) | yes |
| SVE / SVE2 soft VL (default 128-bit) + PTRUE/WHILELT/Z add/DUP | subset |
| SME ZA tile zero / enable | scaffold |
| AArch32 ARM + Thumb-16 integer/branch/SVC | subset |
| System regs (NZCV/FPCR/FPSR/TPIDR, DCZID, …) | partial user-mode |

## Python: `binb_arm64`

The crate ships its own Python extension, built from the `python` feature
with maturin. Guest memory is a `binb_mem.Memory` from the
[`binb_mem`](../binb-mem) package, so install that first. Both packages must
be built from the same sources with the same toolchain; `import binb_arm64`
checks this.

```sh
pip install maturin
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-arm64 && maturin develop --release)
python -m unittest discover -s crates/binb-arm64/python/tests
```

`Cpu.step` executes one instruction. `Cpu.run` runs with the GIL released
until a system call (returned as a `Stop`), a fault (raised as `CpuFault`), or
the end of the `max_insns` budget (returns `None`). Registers are read and
written by name (`x0`…`x30`, `w0`…, `sp`, `lr`, `pc`, AArch32 `r0`…).

```python
import binb_mem
import binb_arm64

# movz x0, #42 ; mov x8, #93 ; svc #0
code = bytes.fromhex("400580d2 a80b80d2 010000d4".replace(" ", ""))
mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, code)
cpu = binb_arm64.Cpu(64)
cpu.pc = 0x1000
stop = cpu.run(mem)
assert stop.kind == "syscall" and cpu["x0"] == 42 and cpu["x8"] == 93
print(cpu.disassemble(mem, addr=0x1000, count=3))
```

Faults are precise and carry the kind, Linux signal and address. Snapshots
use `Cpu.copy()` with `Memory.copy()`:

```python
import binb_mem
import binb_arm64

mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, bytes.fromhex("200040f9"))  # ldr x0, [x1]
cpu = binb_arm64.Cpu(64)
cpu.pc = 0x1000
cpu["x1"] = 0x5000
try:
    cpu.step(mem)
except binb_arm64.CpuFault as e:
    print(e.kind, e.signal, hex(e.addr), e.access)  # page-fault 11 0x5000 read
assert cpu.pc == 0x1000

mem.map(0x5000, 0x1000, "rw-")
mem.write_int(0x5000, 7, 8)
before = cpu.copy(), mem.copy()
cpu.step(mem)
assert cpu["x0"] == 7
cpu, mem = before
assert cpu["x0"] == 0
```

Scalar FP / NEON state is exposed as 128-bit `vreg(i)` integers:

```python
import struct
import binb_mem
import binb_arm64

# movz/movk 1.0 ; fmov d0/d1 ; fadd d2, d0, d1
code = bytes.fromhex("000080d2 00fee7f2 0000679e 0100679e 0288611e".replace(" ", ""))
mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, code)
cpu = binb_arm64.Cpu(64)
cpu.pc = 0x1000
cpu.run(mem, max_insns=5)
bits = cpu.vreg(2) & ((1 << 64) - 1)
assert struct.unpack("<d", bits.to_bytes(8, "little"))[0] == 2.0
```

| Example | What it shows |
| --- | --- |
| [`hello_syscall.py`](python/examples/hello_syscall.py) | write + exit under a tiny Python kernel |
| [`trace.py`](python/examples/trace.py) | single-step tracing with disassembly until a page fault |
| [`strace.py`](python/examples/strace.py) | strace-like syscall decode / emulate / log |
| [`neon_fadd.py`](python/examples/neon_fadd.py) | scalar FP via softfloat |
| [`lse_atomics.py`](python/examples/lse_atomics.py) | LSE `ldadd` |
| [`aarch32_thumb.py`](python/examples/aarch32_thumb.py) | Thumb-16 `movs` + `svc` |

Type stubs are in [`binb_arm64/_binb_arm64.pyi`](python/binb_arm64/_binb_arm64.pyi).

## Rust examples

```sh
cargo test -p binb-arm64
cargo run -p binb-arm64 --example arm64_run_shellcode
cargo run -p binb-arm64 --example arm64_disasm
cargo run -p binb-arm64 --example arm64_disasm -- a80b80d2 010000d4
cargo run -p binb-arm64 --example arm64_lse_atomics
```

| Example | What it shows |
| --- | --- |
| [`arm64_run_shellcode`](examples/run_shellcode.rs) | `exit(0)` via `svc #0` |
| [`arm64_disasm`](examples/disasm.rs) | decoder dump of hex bytes |
| [`arm64_lse_atomics`](examples/lse_atomics.rs) | `ldadd` with llvm-mc encoding |

## Layout

- `src/cpu.rs` — X/SP/PC/NZCV, V0–31, exclusive monitor, PAC keys, MTE, SVE Z/P/FFR, SME ZA
- `src/fp/` — `rustc_apfloat` + `maybe_trap`
- `src/exec/` — decode groups (`neon_ext`, `lse`, `crc`, `crypto`, `pac`, `mte`, `sve`, `aarch32`, …)
- `python/` — maturin package `binb_arm64`

## Honest limits

This is still a **user-mode soft-ISA**, not a cycle-accurate / EL1 softmmu:

- SVE/SME are a **working subset**, not the full architecture manuals
- AArch32 is a **small** ARM/Thumb-16 slice
- PAC is not QARMA5; AES/SHA match instruction shapes for software crypto paths
- Exclusive monitor is **local single-PE** (correct for single-threaded guests)
