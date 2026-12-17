//! Timeless debugging: execution trace recording and replay helpers.
//!
//! Ported from elfbrowser (`crates/core/src/trace.rs`). Records per-instruction
//! state (PC, GPRs, flags, memory accesses) in a fixed-size ring buffer so the
//! host can navigate backwards and forwards through recent execution history.
//!
//! Memory access records use [`binb_mem::MemAccess`] (same shape as elfbrowser).

#![deny(missing_docs)]

#[cfg(feature = "python")]
mod python;
mod recorder;

pub use binb_mem::MemAccess;
pub use recorder::{AccessMark, TraceEntry, TraceRecorder};

/// Default ring capacity (~200K entries, same as elfbrowser).
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;
