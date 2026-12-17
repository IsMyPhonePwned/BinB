//! Serve `hello-x64` over GDB RSP.
//!
//! ```sh
//! cargo run -p binb-gdb --example gdb_hello -- 127.0.0.1:1234
//! gdb -ex "target remote :1234" crates/binb-exec/testdata/hello-x64
//! ```

use std::env;
use std::process;

use binb_exec::{LoadOptions, Machine};
use binb_gdb::run_gdb_server;

fn main() {
    let _ = env_logger::builder().format_timestamp(None).try_init();
    let addr = env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:1234".into());
    let elf = env::args()
        .nth(2)
        .unwrap_or_else(|| "../binb-exec/testdata/hello-x64".into());

    let bytes = std::fs::read(&elf).unwrap_or_else(|e| {
        eprintln!("cannot read {elf}: {e}");
        process::exit(1);
    });
    let mut machine = Machine::from_elf(
        &bytes,
        LoadOptions::default().args([elf.as_bytes()]),
    )
    .unwrap_or_else(|e| {
        eprintln!("load failed: {e}");
        process::exit(1);
    });

    if let Err(e) = run_gdb_server(&mut machine, &addr) {
        eprintln!("gdb server: {e}");
        process::exit(1);
    }
}
