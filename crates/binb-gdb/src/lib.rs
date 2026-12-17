#![doc = include_str!("../README.md")]

//! GDB Remote Serial Protocol stub for BinB.
//!
//! ```text
//! cargo run -p binb-exec --example run_elf -- --gdb 127.0.0.1:1234 \
//!   crates/binb-exec/testdata/hello-x64
//!
//! gdb -ex "target remote :1234" crates/binb-exec/testdata/hello-x64
//! ```

#![cfg(not(target_arch = "wasm32"))]

mod hexutil;
#[cfg(feature = "python")]
mod python;
mod stub;
mod target;

pub use stub::{run_gdb_server, run_gdb_session};
pub use target::{ExpeditedRegs, GdbArch, GdbTarget};
