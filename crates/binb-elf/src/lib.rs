#![doc = include_str!("../README.md")]

//! Linux ELF image loader (static + dynamic via real `ld.so`).

mod load;
#[cfg(feature = "python")]
mod python;
mod stack;

pub use load::{load_elf, EmptyFs, ElfArch, ElfError, ElfInfo, GuestFs};
pub use stack::setup_stack;
