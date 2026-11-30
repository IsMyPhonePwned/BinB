#![doc = include_str!("../README.md")]

#[cfg(feature = "capi")]
pub mod capi;
pub mod cpu;
pub mod exception;
mod exec;
pub mod fp;
#[cfg(feature = "python")]
mod python;

pub use cpu::{Cpu, Mode};
pub use exception::{Event, Exception};
pub use exec::{disasm_at, disasm_range, step};
