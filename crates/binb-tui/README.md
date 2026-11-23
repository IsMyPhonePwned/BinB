# binb-tui

Interactive, step-by-step view of the BinB x86 / x86-64 interpreter, built with
[Ratatui](https://ratatui.rs/). Feed it a full shellcode blob (file, stdin, or
hex args) and step or run it under a small Linux syscall stub.

![BinB TUI — hello64.hex](../../docs/assets/binb-tui.gif)

Still frame after six instructions (about to `syscall` write):

![BinB TUI still](../../docs/assets/binb-tui.png)

## Load a blob

```sh
# demo (hello + exit)
cargo run -p binb-tui

# hex text file (comments / \x / spaces OK)
cargo run -p binb-tui -- --file crates/binb-tui/examples/hello64.hex

# raw binary
cargo run -p binb-tui -- --file stage.bin --raw

# stdin
cat stage.bin | cargo run -p binb-tui -- --file -

# self-modifying / staged shellcode
cargo run -p binb-tui -- --rwx --entry 0x20 --file stage.bin

# i386
cargo run -p binb-tui -- --32 --file payload32.bin

# inline hex
cargo run -p binb-tui -- 4831ff b83c000000 0f05

# text-only verbose trace
cargo run -p binb-tui -- --verbose --file crates/binb-tui/examples/exit_rax.asm.hex
```

| Flag | Meaning |
| --- | --- |
| `--file PATH` / `-F` | load blob (`-` = stdin); auto-detects hex vs raw |
| `--hex` / `--raw` | force format |
| `--entry OFF` | start RIP at `CODE_BASE + OFF` |
| `--rwx` | map the image RWX |
| `--pad N` | extra mapped bytes after the blob (default `0x1000`) |
| `--max-steps N` | budget for `r` / `--verbose` (default 100000) |
| `--32` | i386 mode |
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
- GPRs / flags / gauges; blob size + source in the status bar
- Linux syscalls via [`binb-linux`](../binb-linux): `read`/`write`/`open`/`close`/`brk`/`mmap`/`mprotect`/`exit`

## Keys

| Key | Action |
| --- | --- |
| `Space` / `n` | step one instruction |
| `a` | toggle auto-step |
| `r` | run until stop / budget |
| `R` | **reset** — reload blob, restore CPU/memory |
| `s` | cycle memory view (code ↔ stack ↔ bytes ↔ maps) |
| `f` / `Tab` | cycle focus (disasm ↔ memory ↔ log) |
| `↑`/`↓`/`j`/`k` | scroll focused panel |
| `g` | jump memory to stack / reset scroll |
| `q` / `Esc` | quit |
