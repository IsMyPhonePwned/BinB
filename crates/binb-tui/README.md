# binb-tui

Interactive, step-by-step view of the BinB interpreters (x86 / x86-64 and
AArch64), built with [Ratatui](https://ratatui.rs/). Feed it a shellcode blob
(file, stdin, or hex args) and step or run it under a small Linux syscall stub.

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
| `--file PATH` / `-F` | load blob (`-` = stdin); auto-detects hex vs raw |
| `--hex` / `--raw` | force format |
| `--entry OFF` | start PC/RIP at `CODE_BASE + OFF` |
| `--rwx` | map the image RWX |
| `--pad N` | extra mapped bytes after the blob (default `0x1000`) |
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
- annotated stack words, scrollable hex of the **full** mapped image, region map
- GPRs / flags / gauges (x86 XMM or arm64 V0–V3 preview)
- Linux syscalls: x86 via [`binb-linux`](../binb-linux); arm64 handles `write` / `exit` / `brk` in-TUI

## Keys

| Key | Action |
| --- | --- |
| `Space` / `n` | step one instruction |
| `a` | toggle auto-step |
| `r` | run until stop / budget |
| `R` | **reset** — reload blob, restore CPU/memory |
| `s` | cycle memory view (code ↔ stack ↔ bytes ↔ maps) |
| `f` / `Tab` | cycle focus (disasm ↔ memory ↔ log) |
| `g` | snap memory view to code / stack |
| `↑` `↓` / `j` `k` / PgUp PgDn | scroll focused pane |
| `q` / Esc | quit |
