#![doc = include_str!("../README.md")]

//! Linux ELF process runner for BinB.

mod machine;
#[cfg(feature = "python")]
mod python;

pub use machine::{
    ExitReason, Guest, LoadOptions, Machine, MachineError, Region, DEFAULT_MAX_INSTRUCTIONS,
};
