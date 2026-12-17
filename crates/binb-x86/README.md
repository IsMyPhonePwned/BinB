# binb-x86

An instruction-accurate interpreter for user-mode x86 (i386) and x86-64
code. [`step`] executes one instruction against a [`Cpu`] and a
[`binb_mem::Memory`]. System calls come back as [`Event`]s, and faults come
back as [`Exception`]s carrying hardware-exact state, so the operating-system
layer, whether Linux emulation, a sandbox or a debugger, is entirely up to
you.

- **Integer ISA**:
  - exact flags (including AF and PF), and #DE/#UD/#GP/#PF with *precise*
    faults: `rip` and the flags are left untouched;
  - REP string instructions, BCD, segments with the Linux GDT model (TLS for
    i386 `set_thread_area`), BMI1/BMI2, MOVBE, CRC32, CMPXCHG16B.
- **SSE through SSE4.2**:
  - scalar and packed floating point with exact MXCSR flags, DAZ/FTZ, and
    #XM when an exception is unmasked;
  - all the conversions, PSHUFB and the rest of SSSE3, SSE4.1, and
    PCMPESTRI/M and PCMPISTRI/M;
  - the 16-byte alignment rule for legacy SSE instructions.
- **x87 and MMX**:
  - 80-bit arithmetic honouring the precision-control field (single, double
    or extended significands with the extended exponent range), comparisons,
    conversions, BCD, FPREM/FPREM1, FXAM, FSAVE/FRSTOR and FXSAVE/FXRSTOR;
  - transcendentals (FSIN/FCOS/FSINCOS/FPTAN/FPATAN, F2XM1, FYL2X/FYL2XP1)
    evaluated in binary128 softfloat and rounded once to F80;
  - MMX sharing the x87 registers.
- **CPU models**: the decoder rejects instructions whose CPUID feature is
  disabled, as hardware does. `V2` (the default) is x86-64-v2 (SSE4.2,
  POPCNT, CX16) plus BMI and MOVBE; `BASELINE` is plain SSE2.
- **Deterministic and portable**: all floating point is done in software
  (module [`fp`]), and RDTSC counts retired instructions. Results are
  identical on every host, including `wasm32-unknown-unknown`.
- **Self-modifying code**: decoded instructions are cached per page and
  invalidated through `binb-mem`'s dirty-code tracking.

## Running code

```rust
use binb_mem::{Memory, Perms};
use binb_x86::{cpu::reg, step, Cpu, Mode};

// 1 + 2 + ... + 10
let code = [
    0x31, 0xC0,                 // xor  eax, eax
    0xB9, 0x0A, 0, 0, 0,        // mov  ecx, 10
    0x01, 0xC8,                 // .l: add eax, ecx
    0xE2, 0xFC,                 // loop .l
];
let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RX);
mem.poke(0x1000, &code).unwrap();

let mut cpu = Cpu::new(Mode::Bits64);
cpu.rip = 0x1000;
while cpu.rip != 0x1000 + code.len() as u64 {
    step(&mut cpu, &mut mem).unwrap();
}
assert_eq!(cpu.gpr[reg::RAX], 55);
assert_eq!(cpu.icount, 2 + 2 * 10);
```

## A minimal OS layer: handling system calls

`step` returns `Ok(Some(Event::Syscall))` after a 64-bit `syscall`,
`Event::Sysenter` after `sysenter`, and `Event::Interrupt(0x80)` after i386
`int 0x80`. In every case `rip` already points past the instruction, so the
handler only has to set the result register.

```rust
use binb_mem::{Memory, Perms};
use binb_x86::{cpu::reg, step, Cpu, Event, Mode};

const MSG: &[u8] = b"hello, i386\n";
// i386: write(1, msg, len); exit(7)   (eax = nr, ebx/ecx/edx = args)
let mut code = vec![
    0xB8, 4, 0, 0, 0,                           // mov eax, 4   ; __NR_write
    0xBB, 1, 0, 0, 0,                           // mov ebx, 1
    0xB9, 0x22, 0x10, 0, 0,                     // mov ecx, 0x1022 (msg)
    0xBA, MSG.len() as u8, 0, 0, 0,             // mov edx, len
    0xCD, 0x80,                                 // int 0x80
    0xB8, 1, 0, 0, 0,                           // mov eax, 1   ; __NR_exit
    0xBB, 7, 0, 0, 0,                           // mov ebx, 7
    0xCD, 0x80,                                 // int 0x80
];
code.extend_from_slice(MSG);

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RX);
mem.poke(0x1000, &code).unwrap();
let mut cpu = Cpu::new(Mode::Bits32);
cpu.rip = 0x1000;

let mut stdout = Vec::new();
let status = loop {
    match step(&mut cpu, &mut mem) {
        Ok(None) => {}
        Ok(Some(Event::Interrupt(0x80))) => {
            let [eax, ebx, ecx, edx] = [reg::RAX, reg::RBX, reg::RCX, reg::RDX].map(|r| cpu.gpr[r]);
            match eax {
                4 => {
                    let data = mem.read_vec(ecx, edx as usize).unwrap();
                    assert_eq!(ebx, 1);
                    stdout.extend_from_slice(&data);
                    cpu.gpr[reg::RAX] = data.len() as u64;
                }
                1 => break ebx,
                _ => cpu.gpr[reg::RAX] = (-38i32) as u32 as u64, // -ENOSYS
            }
        }
        other => panic!("unexpected {other:?}"),
    }
};
assert_eq!(stdout, MSG);
assert_eq!(status, 7);
```

## Exceptions are precise and map to signals

A faulting instruction leaves `rip` and the flags as they were. The exception
says which Linux signal a kernel would deliver, and a page fault records the
address and the kind of access.

```rust
use binb_mem::{Access, Memory, Perms};
use binb_x86::{step, Cpu, Exception, Mode};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RX);
// add dword [0x5000], 1   (0x5000 is unmapped)
mem.poke(0x1000, &[0x83, 0x04, 0x25, 0x00, 0x50, 0x00, 0x00, 0x01]).unwrap();

let mut cpu = Cpu::new(Mode::Bits64);
cpu.rip = 0x1000;
let before = cpu.rflags;
match step(&mut cpu, &mut mem) {
    Err(Exception::PageFault(f)) => {
        assert_eq!((f.addr, f.access), (0x5000, Access::Read));
    }
    other => panic!("{other:?}"),
}
assert_eq!(cpu.rip, 0x1000);       // still at the faulting instruction
assert_eq!(cpu.rflags, before);

// Map the page (as a SIGSEGV handler might) and retry: now it succeeds.
mem.map(0x5000, 0x1000, Perms::RW);
step(&mut cpu, &mut mem).unwrap();
assert_eq!(mem.read_u32(0x5000).unwrap(), 1);

// #DE -> SIGFPE (8), #UD -> SIGILL (4), #GP/#PF -> SIGSEGV (11)
assert_eq!(Exception::DivideError.signal(), 8);
assert_eq!(Exception::InvalidOpcode.signal(), 4);
assert_eq!(Exception::GeneralProtection(0).signal(), 11);
```

## SSE4.2 string instructions and CPU models

The classic `strlen` built on PCMPISTRI runs as on hardware. On a CPU model
without SSE4.2 the same bytes raise `#UD`, which is what lets glibc's and
musl's runtime dispatch (IFUNC/CPUID) be exercised for every code path.

```rust
use binb_mem::{Memory, Perms};
use binb_x86::{cpu::reg, step, Cpu, CpuidModel, Exception, Mode};

let strlen = [
    0x48, 0xC7, 0xC0, 0xF0, 0xFF, 0xFF, 0xFF,   // mov  rax, -16
    0x66, 0x0F, 0xEF, 0xC0,                     // pxor xmm0, xmm0
    0x48, 0x83, 0xC0, 0x10,                     // .l: add rax, 16
    0x66, 0x0F, 0x3A, 0x63, 0x04, 0x07, 0x08,   // pcmpistri xmm0, [rdi+rax], 0x08
    0x75, 0xF3,                                 // jnz .l
    0x48, 0x01, 0xC8,                           // add rax, rcx
];
let run = |model: CpuidModel, s: &[u8]| -> Result<u64, Exception> {
    let mut mem = Memory::new();
    mem.map(0x1000, 0x1000, Perms::RX);
    mem.poke(0x1000, &strlen).unwrap();
    mem.map(0x8000, 0x1000, Perms::RW);
    mem.write(0x8000, s).unwrap();
    let mut cpu = Cpu::new(Mode::Bits64);
    cpu.cpuid = model;
    cpu.rip = 0x1000;
    cpu.gpr[reg::RDI] = 0x8000;
    while cpu.rip != 0x1000 + strlen.len() as u64 {
        step(&mut cpu, &mut mem)?;
    }
    Ok(cpu.gpr[reg::RAX])
};

assert_eq!(run(CpuidModel::V2, b"hello, world\0"), Ok(12));
assert_eq!(run(CpuidModel::V2, b"a string longer than one 16-byte block\0"), Ok(38));
assert_eq!(run(CpuidModel::BASELINE, b"hello\0"), Err(Exception::InvalidOpcode));
```

## Bit-exact floating point

The [`fp`] module is the soft-float layer behind SSE and x87, and it can be
used on its own. Its results are correctly rounded with x86 NaN rules, and the
flag bits match MXCSR (IE, DE, ZE, OE, UE, PE).

```rust
use binb_x86::fp::{self, Env, Op, F32, F64, IE, PE, ZE};
use rustc_apfloat::Round;

let d = |v: f64| v.to_bits() as u128;
let mut flags = 0;

// 1/3 rounds: inexact
let r = fp::arith::<F64>(Op::Div, d(1.0), d(3.0), Env::nearest(), &mut flags);
assert_eq!(f64::from_bits(r as u64), 1.0 / 3.0);
assert_eq!(flags, PE);

// 1/0 = +inf with ZE; 0/0 = the x86 "real indefinite" NaN with IE
flags = 0;
fp::arith::<F64>(Op::Div, d(1.0), d(0.0), Env::nearest(), &mut flags);
assert_eq!(flags, ZE);
flags = 0;
let nan = fp::arith::<F64>(Op::Div, d(0.0), d(0.0), Env::nearest(), &mut flags);
assert_eq!((nan as u64, flags), (0xFFF8_0000_0000_0000, IE));

// CVTTSD2SI of an out-of-range value gives the "integer indefinite"
flags = 0;
let i = fp::to_int::<F64>(d(3e10), 32, Round::TowardZero, Env::nearest(), &mut flags);
assert_eq!((i, flags), (0x8000_0000, IE));

// Same operation, rounding mode from MXCSR (RC = round down)
let down = Env::from_mxcsr(0x1F80 | (1 << 13));
let mut f = 0;
let a = fp::arith::<F32>(Op::Add, 1.0f32.to_bits() as u128, 1e-10f32.to_bits() as u128, down, &mut f);
assert_eq!(f32::from_bits(a as u32), 1.0);
```

(`rustc_apfloat` is needed in your own `Cargo.toml` only to name `Round`.)

## Disassembly and snapshots

[`decode_at`] decodes through the same cache the interpreter uses, and
`iced_x86` is re-exported for formatting. `Cpu` is `Clone` and serde
`Serialize`/`Deserialize`, so a snapshot of the machine is a clone of the CPU
and the memory.

```rust
use binb_mem::{Memory, Perms};
use binb_x86::iced_x86::{Formatter, IntelFormatter};
use binb_x86::{decode_at, step, Cpu, Mode};

let mut mem = Memory::new();
mem.map(0x1000, 0x1000, Perms::RX);
mem.poke(0x1000, &[0xF3, 0x0F, 0xB8, 0xC1, 0x0F, 0xA2]).unwrap(); // popcnt eax, ecx ; cpuid
let mut cpu = Cpu::new(Mode::Bits64);
cpu.rip = 0x1000;

let mut fmt = IntelFormatter::new();
let mut text = String::new();
let insn = decode_at(&mut cpu, &mut mem, 0x1000).unwrap();
fmt.format(&insn, &mut text);
assert_eq!(text, "popcnt eax,ecx");

cpu.gpr[1] = 0xF0F0;
let snapshot = (cpu.clone(), mem.clone());
step(&mut cpu, &mut mem).unwrap();
assert_eq!(cpu.gpr[0], 8);

let (cpu, _mem) = snapshot;                      // rewind
assert_eq!((cpu.rip, cpu.gpr[0]), (0x1000, 0));
```

## Python: `binb_x86`

The crate ships its own Python extension, built from the `python` feature
with maturin. Guest memory is a `binb_mem.Memory` from the
[`binb_mem`](../binb-mem) package, so install that first. Both packages must
be built from the same sources with the same toolchain; `import binb_x86`
checks this.

```sh
pip install maturin
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-x86 && maturin develop --release)
python -m unittest discover -s crates/binb-x86/python/tests
```

`Cpu.step` executes one instruction. `Cpu.run` runs with the GIL released
until a system call (returned as a `Stop`), a fault (raised as `CpuFault`), or
the end of the `max_insns` budget (returns `None`). Registers are read and
written by name with x86 semantics. Here is a complete i386 "hello world"
whose `int 0x80` system calls are implemented in Python:

```python
import binb_mem
import binb_x86

MSG = b"hello, i386\n"
code = bytes([
    0xB8, 4, 0, 0, 0,                   # mov eax, 4      ; __NR_write
    0xBB, 1, 0, 0, 0,                   # mov ebx, 1
    0xB9, 0x22, 0x10, 0, 0,             # mov ecx, 0x1022 ; msg
    0xBA, len(MSG), 0, 0, 0,            # mov edx, len
    0xCD, 0x80,                         # int 0x80
    0xB8, 1, 0, 0, 0,                   # mov eax, 1      ; __NR_exit
    0xBB, 7, 0, 0, 0,                   # mov ebx, 7
    0xCD, 0x80,                         # int 0x80
]) + MSG

mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, code)
cpu = binb_x86.Cpu(32)
cpu.rip = 0x1000

out = b""
while True:
    stop = cpu.run(mem)
    assert (stop.kind, stop.vector) == ("interrupt", 0x80)
    if cpu["eax"] == 4:
        out += mem.read(cpu["ecx"], cpu["edx"])
        cpu["eax"] = cpu["edx"]
    elif cpu["eax"] == 1:
        break
assert out == MSG
print(f"exit({cpu['ebx']}) after {cpu.icount} instructions")   # exit(7) after 8 instructions
```

Faults are precise, and they carry the exception, the Linux signal and the
fault address. `Cpu.copy()` together with `Memory.copy()` gives cheap
snapshots:

```python
import binb_mem
import binb_x86

mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, bytes.fromhex("8b042500500000" "f7f3"))   # mov eax, [0x5000] ; div ebx
cpu = binb_x86.Cpu(64)
cpu.rip = 0x1000

try:
    cpu.step(mem)
except binb_x86.CpuFault as e:
    print(e.kind, e.signal, hex(e.addr), e.access)         # #PF 11 0x5000 read
assert cpu.rip == 0x1000                                   # nothing was executed

mem.map(0x5000, 0x1000, "rw-")                             # "handle" the fault
mem.write_int(0x5000, 100, 4)
cpu.step(mem)
before = cpu.copy(), mem.copy()

try:
    cpu.step(mem)                                          # ebx == 0
except binb_x86.CpuFault as e:
    assert (e.kind, e.signal) == ("#DE", 8)

cpu, mem = before
cpu["ebx"] = 7
cpu.step(mem)
assert (cpu["eax"], cpu["edx"]) == (14, 2)                 # 100 = 7 * 14 + 2
```

SSE and x87 state is available too: XMM registers as 128-bit integers, ST(i)
as floats, and MXCSR. Choosing `cpuid="baseline"` gives an SSE2-only CPU,
which raises `#UD` on newer instructions, as such hardware does:

```python
import struct
import binb_mem
import binb_x86

mem = binb_mem.Memory()
mem.map(0x1000, 0x1000, "r-x")
mem.poke(0x1000, bytes.fromhex(
    "b802000000"      # mov      eax, 2
    "f20f2ac0"        # cvtsi2sd xmm0, eax
    "f20f51c0"        # sqrtsd   xmm0, xmm0
    "d9e8"))          # fld1
cpu = binb_x86.Cpu(64)
cpu.rip = 0x1000
cpu.run(mem, max_insns=4)

(root,) = struct.unpack("<d", (cpu.xmm(0) & (2**64 - 1)).to_bytes(8, "little"))
assert root == 2 ** 0.5 and cpu.st(0) == 1.0
assert cpu.mxcsr & 0x20                                    # PE: sqrt(2) is inexact
print(cpu.disassemble(mem, 0x1000, count=4)[2])            # (4105, 4, 'sqrtsd xmm0, xmm0')

mem.poke(0x1000, bytes.fromhex("660f3800c1"))              # pshufb xmm0, xmm1 (SSSE3)
old = binb_x86.Cpu(64, cpuid="baseline")
old.rip = 0x1000
try:
    old.step(mem)
except binb_x86.CpuFault as e:
    assert e.kind == "#UD"
```

Runnable scripts in [`python/examples/`](python/examples):

| Script | What it shows |
| --- | --- |
| [`hello_syscall.py`](python/examples/hello_syscall.py) | an x86-64 program whose `write`/`exit` syscalls are implemented in Python |
| [`sse42_strlen.py`](python/examples/sse42_strlen.py) | the PCMPISTRI `strlen` on SSE4.2 and on a baseline CPU |
| [`trace.py`](python/examples/trace.py) | single-step tracing with disassembly until a page fault |
| [`strace.py`](python/examples/strace.py) | an strace-like tracer: syscalls decoded, emulated in Python and logged with their results |
| [`coverage.py`](python/examples/coverage.py) | per-instruction hit counts and taken branches, as an annotated listing |
| [`crackme_snapshots.py`](python/examples/crackme_snapshots.py) | recovering a password from instruction counts, restarting from one snapshot |

```text
$ python python/examples/trace.py
0x1000  mov ecx, 5               eax=0    ecx=5 ZF=0
0x1005  mov eax, 1               eax=1    ecx=5 ZF=0
0x100a  imul eax, ecx            eax=5    ecx=5 ZF=0
...
0x100f  jne 0x100a               eax=120  ecx=0 ZF=1
0x1011  mov [0], eax             !! #PF write at 0x0 -> signal 11
```

```text
$ python python/examples/crackme_snapshots.py
position 0: 'p' (14 instructions vs 8)
position 1: 'w' (20 instructions vs 14)
...
recovered 'pwn!3' in 475 runs; check() returns 1 after 36 instructions

$ python python/examples/coverage.py
     1  0x400000  test edi, edi
     1  0x400002  je 0x400026
   112  0x400006  cmp edi, 1
   111  0x400011  jne 0x400017                 -> 0x400017 x41
    70  0x400013  shr edi, 1
 #####  0x400026  mov eax, 0xffffffff
...
```

Type stubs are in [`binb_x86/_binb_x86.pyi`](python/binb_x86/_binb_x86.pyi).

## Rust examples

```sh
cargo run -p binb-x86 --example x86_run_shellcode              # x86-64 hello-world shellcode
cargo run -p binb-x86 --example x86_run_shellcode -- --32      # the i386 version (int 0x80)
cargo run -p binb-x86 --example x86_run_shellcode -- 4831ffb83c0000000f05   # your own bytes
cargo run -p binb-x86 --example x86_disasm                     # glibc-style SSE code
cargo run -p binb-x86 --example x86_disasm -- 660f3a63c108 f30fb8c1
```

[`run_shellcode`](examples/run_shellcode.rs) runs shellcode under a small
system-call layer (write, exit, exit_group) and reports its output, exit
status, retired instruction count, or the signal a fault would raise.
[`disasm`](examples/disasm.rs) decodes bytes through the interpreter and
shows each instruction's CPUID feature. It also marks the instructions an
SSE2-only CPU would reject:

```text
0x40100c  66 0f 38 00 c1          pshufb xmm0, xmm1               SSSE3     #UD on baseline
0x401011  66 0f 3a 63 07 08       pcmpistri xmm0, [rdi], 8        SSE4_2    #UD on baseline
0x401017  f3 0f b8 c1             popcnt eax, ecx                 POPCNT    #UD on baseline
0x40101f  f3 48 0f bc c7          tzcnt rax, rdi                  BMI1
```

(`tzcnt` is `rep bsf`, so CPUs without BMI1 execute it as BSF.)

## Testing

Each instruction family is compared, case by case, against an independent
reference. Values are random but biased towards edge cases: zero, all-ones,
the sign bit, NaNs, subnormals and tie values.

| Test | Reference |
| --- | --- |
| [`tests/alu_reference.rs`](tests/alu_reference.rs) | a 128-bit integer model of ADD/ADC/SUB/SBB/logic/CMP/TEST, INC/DEC/NEG/NOT, shifts and rotates (including RCL/RCR), MUL/IMUL/DIV/IDIV with #DE, BSF/BSR/TZCNT/LZCNT/POPCNT, BT*, SHLD/SHRD, CMOVcc/SETcc, XADD, CMPXCHG and BSWAP, in 8/16/32/64-bit sizes and in both modes |
| [`tests/fp_vs_host.rs`](tests/fp_vs_host.rs) | the host's IEEE 754 `f32`/`f64` arithmetic, plus x86 NaN, MXCSR and integer-indefinite rules: scalar and packed SSE arithmetic, correctly rounded RCPSS/RSQRTSS, sqrt, min/max, (U)COMISD, conversions in all four rounding modes, ROUNDSD/PS, and x87 under single and double precision control |
| [`fp::transcend`](src/fp/transcend.rs) | Quad softfloat series for x87 FSIN/FCOS/F2XM1/FYL2X/…; checks that results beat an f64-widen path |
| [`tests/simd_reference.rs`](tests/simd_reference.rs) | lane-by-lane code written from the SDM pseudo-code: packed add/sub/saturate/compare/min/max/abs/sign/multiply/PMADD*/PSADBW/horizontal ops, PSHUFB/PALIGNR/PSHUF*/PBLENDW, packs, unpacks, PMOVZX/SX, shifts, PTEST/PMOVMSKB, and PCMPxSTRI/M for all 128 relevant immediates |
| [`python/tests/test_alu_model.py`](python/tests/test_alu_model.py) | a Python big-integer model, driving hand-encoded instructions through the binding |

In every integer case all sixteen GPRs are compared. Flags are compared too,
using iced's per-instruction tables: undefined flags are masked out, and flags
the instruction doesn't modify must keep their random initial value.

## Crate layout

| Module | Contents |
| --- | --- |
| [`cpu`] | `Cpu` state: GPRs, flags, segments and TLS descriptors, XMM, MXCSR, x87 |
| [`cpuid`] | `CpuidModel`: which extensions exist and what CPUID reports |
| [`exception`] | `Exception` (with `signal()`) and `Event` |
| [`fp`] | software IEEE-754 with x86 semantics (f32, f64, 80-bit extended) plus Quad transcendentals |
| `exec` (private) | decoder cache and instruction semantics: integer, SIMD, x87 |
