# binb-tui

Interactive, step-by-step view of the BinB interpreters (x86 / x86-64 and
AArch64), built with [Ratatui](https://ratatui.rs/). Feed it a shellcode blob
(file, stdin, or hex args) **or a Linux ELF** (static musl / dynamic glibc with
`--sysroot`) and step or run it under the Linux process model
(`binb-linux` `SyscallHandler` for both arches).

![BinB TUI — hello64.hex](../../docs/assets/binb-tui.gif)

Still frame after six instructions (about to `syscall` write):

![BinB TUI still](../../docs/assets/binb-tui.png)

## Load a blob

```sh
# demo (hello + exit) — x86-64 by default
cargo run -p binb-tui

# AArch64 demo
cargo run -p binb-tui -- --arch arm64

# hex text file (comments / \x / spaces OK)
cargo run -p binb-tui -- --file crates/binb-tui/examples/hello64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/hello_arm64.hex

# echo demos — run (`r`) until read, then type a line + Enter (Ctrl-D = EOF)
cargo run -p binb-tui -- --file crates/binb-tui/examples/echo64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/echo_arm64.hex
# or preload guest stdin (also works with --verbose):
cargo run -p binb-tui -- --file crates/binb-tui/examples/echo64.hex --stdin hello
cargo run -p binb-tui -- --verbose --arch arm64 \
  --file crates/binb-tui/examples/echo_arm64.hex --stdin 'from host'

# timeless debugger — press `t` to record, `r` to run, ← / → to scrub
# shellcode demos:
cargo run -p binb-tui -- --file crates/binb-tui/examples/memops64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/memops_arm64.hex
# real-world static musl ELFs (stack buf fill / mutate / fold + printf):
cargo run -p binb-tui -- --file crates/binb-tui/examples/timeless_memops-x64
cargo run -p binb-tui -- --file crates/binb-tui/examples/timeless_memops-arm64
# rebuild ELFs: crates/binb-tui/scripts/build_timeless_elfs.sh

# longer demos (press `a` for auto-step ≈240ms/insn):
#   long_*    ≈ 5 min  · stack fill/fold + mix + hex digest
#   longer_*  ≈ 10 min
cargo run -p binb-tui -- --file crates/binb-tui/examples/long_x86_64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/long_arm64.hex
cargo run -p binb-tui -- --file crates/binb-tui/examples/longer_x86_64.hex
cargo run -p binb-tui -- --arch arm64 --file crates/binb-tui/examples/longer_arm64.hex
# regenerate (self-checking; x86/arm64 digests must match):
cargo run -p binb-tui --example gen_long_demos

# raw binary
cargo run -p binb-tui -- --file stage.bin --raw

# Linux ELF (auto-detected; arch from ELF header)
cargo run -p binb-tui -- --file crates/binb-exec/testdata/hello-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/hello-arm64

# fork / threads that paint a fixed arena at 0x4a000000 (Maps → hex)
# status bar shows pid/tid/parked; `s` cycles to Maps; `t`+`r`+←/→ for R/W tints
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/thread_mem-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_thread_mem-x64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/fork_mem-arm64
cargo run -p binb-tui -- --file crates/binb-exec/testdata/thread_mem-arm64
# dynamic musl (bundled fixtures + minimal sysroots)
cargo run -p binb-tui -- \
  --sysroot crates/binb-exec/testdata/sysroots/musl-x64-min \
  --file crates/binb-exec/testdata/hello_dynamic-musl-x64
cargo run -p binb-tui -- \
  --sysroot crates/binb-exec/testdata/sysroots/musl-arm64-min \
  --file crates/binb-exec/testdata/hello_dynamic-arm64
# dynamic glibc (bundled elfbrowser-style sysroot)
cargo run -p binb-tui -- \
  --sysroot crates/binb-exec/testdata/sysroots/glibc-x64-min \
  --file crates/binb-exec/testdata/hello_dynamic-x64

# stdin
cat stage.bin | cargo run -p binb-tui -- --file -

# self-modifying / staged shellcode
cargo run -p binb-tui -- --rwx --entry 0x20 --file stage.bin

# i386
cargo run -p binb-tui -- --32 --file payload32.bin
# same as:
cargo run -p binb-tui -- --arch i386 --file payload32.bin

# inline hex
cargo run -p binb-tui -- 4831ff b83c000000 0f05
cargo run -p binb-tui -- --arch arm64 -- a80b80d2 010000d4

# text-only verbose trace
cargo run -p binb-tui -- --verbose --file crates/binb-tui/examples/exit_rax.asm.hex
cargo run -p binb-tui -- --arch arm64 --verbose
```

| Flag | Meaning |
| --- | --- |
| `--arch ARCH` | `x86-64` (default), `i386`, or `arm64` / `aarch64` |
| `--file PATH` / `-F` | load blob or ELF (`-` = stdin); auto-detects ELF / hex / raw |
| `--sysroot DIR` | mount host dir as guest `/` (dynamic ELF) |
| `--stdin TEXT` | preload guest stdin (appends `\n` if missing) |
| `--hex` / `--raw` | force shellcode format (disable ELF auto-detect) |
| `--entry OFF` | start PC/RIP at `CODE_BASE + OFF` (shellcode only) |
| `--rwx` | map the shellcode image RWX |
| `--pad N` | extra mapped bytes after the shellcode blob (default `0x1000`) |
| `--max-steps N` | budget for `r` / `--verbose` (default 100000) |
| `--32` | shorthand for `--arch i386` |
| `--screenshot PATH` | write a PNG of the UI (no interactive session) |
| `--screenshot-gif PATH` | write an animated GIF while auto-stepping |
| `--screenshot-steps N` | instructions before a still PNG (default 4) |
| `--screenshot-gif-frames N` | frames for the GIF (default 12) |

Regenerate the README assets:

```sh
cargo run -p binb-tui -- --file crates/binb-tui/examples/hello64.hex \
  --screenshot docs/assets/binb-tui.png --screenshot-steps 6
cargo run -p binb-tui -- --file crates/binb-tui/examples/hello64.hex \
  --screenshot-gif docs/assets/binb-tui.gif --screenshot-gif-frames 14
```

## What the TUI shows

- colour-coded disassembly with flow markers, branch targets, insn inspector
- annotated stack words, scrollable hex of **all mapped memory** (flat index across regions), region map
- **ELF** panel: static/dynamic, entry / `AT_ENTRY`, `PT_LOAD` ranges, interpreter / sysroot
- **VFS** panel: host sysroot, open fds, guest-accessed paths, in-memory overlay, sysroot tree
- GPRs / flags / gauges (x86 XMM or arm64 V0–V3 preview)
- Linux syscalls: full [`binb-linux`](../binb-linux) process model for both x86 and arm64, including cooperative **fork / threads / wait** (status bar shows `pid` / `tid` / `parked`)
- **Timeless** mode ([`binb-trace`](../binb-trace)): press `t` to record; ← / → seek through the ring (CPU + memory replay from a checkpoint). Hex / stack views tint **reads** (dark yellow), **writes** (bright yellow), **both**, and earlier writes — same QIRA-style colours as elfbrowser

## Keys

| Key | Action |
| --- | --- |
| `Space` / `n` | step one instruction (**pauses** auto/run if active) |
| `a` / `p` | toggle auto-step · while AUTO/RUN: pause |
| `r` | run until stop / budget (interruptible: Space / `a` / `q`) |
| `R` | **reset** — reload blob, restore CPU/memory |
| `s` | cycle memory view (code ↔ stack ↔ **mem** ↔ maps ↔ elf ↔ **vfs**) |
| `f` / `Tab` | cycle focus (disasm ↔ memory ↔ log) |
| `g` | snap memory view to code / stack |
| `G` | goto hex guest VA (opens all-memory hex view) |
| `[` / `]` | jump to previous / next mapped region |
| `Home` / `End` | first / last row of all mapped memory |
| `↑` `↓` / `j` `k` / PgUp PgDn | scroll focused pane |
| `q` / Esc | quit |
| `t` | toggle **timeless** recording (`REC` / `SEEK` badge + timeline gauge) |
| `←` / `→` | seek one instruction back / forward (memory R/W tints follow the cursor) |
| *(while `NeedsStdin`)* type + Enter | send a line to guest `read(0,…)` |
| *(while `NeedsStdin`)* Ctrl-D | EOF on guest stdin |
