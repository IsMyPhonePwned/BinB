#![doc = include_str!("../README.md")]

//! Linux user-mode glue for BinB.
//!
//! - [`process`]: full Linux syscall / process model (ported from elfbrowser)
//! - [`stub`]: smaller shellcode-oriented [`SyscallStub`] kept for demos / TUI
//! - [`vfs`]: virtual filesystem and fd table used by the process model

pub mod nums;
pub mod process;
#[cfg(feature = "python")]
mod python;
mod stub;
pub mod vfs;

pub use process::{
    format_return_value, format_syscall_entry_32, format_syscall_entry_64,
    format_syscall_entry_arm64, format_syscall_line_32, format_syscall_line_64,
    format_syscall_line_arm64, syscall_name_32, syscall_name_64, syscall_name_arm64, Abi,
    DeliverResult, EpollState, Process, SignalState, SyscallAction, SyscallHandler, Thread,
    ThreadState, ThreadTable,
};
pub use stub::{Dispatch, SyscallStub, HEAP_BASE, HEAP_SIZE, MMAP_BASE};
pub use vfs::{FdEntry, FdFlags, FdTable, VirtualFs};
