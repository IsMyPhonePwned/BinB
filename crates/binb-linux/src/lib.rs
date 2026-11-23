#![doc = include_str!("../README.md")]

//! Linux user-mode glue for BinB. The first piece is a shellcode-oriented
//! [`SyscallStub`]; ELF loading and a fuller VFS will grow around it.

pub mod nums;
#[cfg(feature = "python")]
mod python;
mod stub;

pub use stub::{Dispatch, SyscallStub, HEAP_BASE, HEAP_SIZE, MMAP_BASE};
