# binb-gdb

GDB Remote Serial Protocol stub for BinB — ported from elfbrowser
(`crates/core/src/gdb.rs`).

Lets GDB or LLDB attach over TCP to a loaded [`binb_exec::Machine`]: registers,
memory, software/hardware breakpoints, single-step, and continue.

## Quick start

```sh
# Terminal 1 — serve a static musl hello
cargo run -p binb-exec --example run_elf -- --gdb 127.0.0.1:1234 \
  crates/binb-exec/testdata/hello-x64

# Terminal 2
gdb -ex "set architecture i386:x86-64" \
    -ex "target remote 127.0.0.1:1234" \
    crates/binb-exec/testdata/hello-x64
# (gdb) break *0x...   # or just: continue / stepi
```

LLDB:

```sh
lldb -o "gdb-remote 1234" crates/binb-exec/testdata/hello-x64
```

## API

```rust
use binb_exec::{LoadOptions, Machine};
use binb_gdb::{run_gdb_server, GdbTarget};

let bytes = std::fs::read("hello")?;
let mut machine = Machine::from_elf(&bytes, LoadOptions::default())?;
run_gdb_server(&mut machine, "127.0.0.1:1234")?;
```

[`GdbTarget`] is implemented for [`Machine`]. Use [`run_gdb_session`] when you
already have a connected `TcpStream` (tests).

## Python

```sh
(cd crates/binb-gdb && maturin develop --release)
python -c 'import binb_gdb; binb_gdb.serve("127.0.0.1:1234", "crates/binb-exec/testdata/hello-x64")'
```

## Tests

```sh
cargo test -p binb-gdb
```
