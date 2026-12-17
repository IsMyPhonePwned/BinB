# binb-exec

Glue crate that loads an ELF with [`binb-elf`](../binb-elf), attaches a
[`binb-linux`](../binb-linux) process / VFS, and runs it on the x86 or arm64
interpreter until exit.

| Kind | How it works |
| --- | --- |
| **Static** (musl) | Map `PT_LOAD`, set up stack/auxv, jump to `e_entry`. No sysroot needed. |
| **Dynamic** (glibc) | Also map `PT_INTERP` (`ld.so`) from the VFS; guest `ld.so` then `openat`/`mmap`s libc from the same VFS (sysroot or in-memory files). |

## Examples

```sh
# Static musl hello (bundled fixture)
cargo run -p binb-exec --example run_elf -- crates/binb-exec/testdata/hello-x64

# fork + waitpid / pthread_create + join (sources: testdata/fork_hello.c, thread_hello.c)
cargo run -p binb-exec --example run_elf -- crates/binb-exec/testdata/fork_hello-x64
cargo run -p binb-exec --example run_elf -- crates/binb-exec/testdata/thread_hello-arm64

# memory paint @ 0x4a000000 (best viewed in binb-tui Maps / hex)
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/thread_mem-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_thread_mem-x64

# Dynamic glibc hello (bundled elfbrowser-style minimal sysroot)
cargo run -p binb-exec --example run_elf -- \
  --sysroot crates/binb-exec/testdata/sysroots/glibc-x64-min \
  crates/binb-exec/testdata/hello_dynamic-x64

# GDB RSP server ([`binb-gdb`](../binb-gdb))
cargo run -p binb-exec --example run_elf -- --gdb 127.0.0.1:1234 \
  crates/binb-exec/testdata/hello-x64
```

## Python

```sh
(cd crates/binb-exec && maturin develop --release)
python crates/binb-exec/python/examples/fork_and_thread.py
```

```python
import binb_exec
m = binb_exec.Machine.from_path("testdata/thread_hello-x64", args=["./thread_hello-x64"])
assert m.run()["kind"] == "exit"
assert b"joined" in bytes(m.stdout)
```

`testdata/sysroots/glibc-x64-min` is elfbrowser's `sysroot-x64-local` (ld.so +
libc only). A fuller tree still works via `--sysroot` / `BINB_SYSROOT` if you
have elfbrowser's `sysroot/sysroot-x64` checked out.

## Dynamic linking validation

| Target | Sysroot | Status |
| --- | --- | --- |
| **x86-64 glibc** | Bundled `testdata/sysroots/glibc-x64-min` | `tests/dynamic_hello.rs` (always on) |
| **x86-64 musl (Alpine)** | Bundled `testdata/sysroots/musl-x64-min` | `tests/dynamic_hello_musl.rs` (always on) |
| **ARM64 musl (Alpine)** | Bundled `testdata/sysroots/musl-arm64-min` | `tests/dynamic_hello_arm64.rs` (always on) |

```sh
# Bundled musl dynamics (no external sysroot)
cargo run -p binb-exec --example run_elf -- \
  --sysroot crates/binb-exec/testdata/sysroots/musl-x64-min \
  crates/binb-exec/testdata/hello_dynamic-musl-x64
cargo run -p binb-exec --example run_elf -- \
  --sysroot crates/binb-exec/testdata/sysroots/musl-arm64-min \
  crates/binb-exec/testdata/hello_dynamic-arm64
```

Rebuild musl fixtures with Docker: `crates/binb-exec/scripts/build_musl_fixtures.sh`.

BinB does **not** implement a custom dynamic linker: `PT_INTERP` is mapped and the
real guest `ld.so` runs via syscalls. vDSO stubs expose `AT_SYSINFO_EHDR` with
minimal `__kernel_rt_sigreturn` / time trampolines. IRELATIVE/ifunc resolution is
guest-side (CPUID already constrained).

OS milestones (signals, cooperative threads/futex, poll/epoll, in-VM fork/execve)
are documented in [`binb-linux/SYSCALLS.md`](../binb-linux/SYSCALLS.md).
