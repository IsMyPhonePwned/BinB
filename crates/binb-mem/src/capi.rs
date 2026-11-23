//! C ABI through which other Python extensions (such as `binb_x86`) operate
//! on a `binb_mem.Memory` object.
//!
//! The `binb_mem` module exports a [`MemoryCApi`] in a capsule named
//! [`CAPSULE_NAME`]. A consumer imports the capsule, checks [`MemoryCApi::abi`]
//! and the layout fields against its own copy of this crate, and then calls
//! [`MemoryCApi::with_memory`] to get exclusive access to the `Memory` inside
//! the Python object for the duration of a callback.

use std::ffi::{c_char, c_int, c_void, CStr};

use crate::Memory;

/// `PyCapsule` name, also its import path: module `binb_mem._binb_mem`,
/// attribute `_C_API`.
pub const CAPSULE_NAME: &CStr = c"binb_mem._binb_mem._C_API";

/// Crate version, compiler version and target this copy was built with.
pub const ABI_TAG: &str = concat!(env!("BINB_MEM_ABI"), "\0");

pub const OK: c_int = 0;
/// The object is not a `binb_mem.Memory`.
pub const NOT_MEMORY: c_int = 1;
/// The `Memory` is already borrowed (used concurrently from another thread).
pub const BORROWED: c_int = 2;

/// Called with exclusive access to the memory; `ctx` is passed through.
pub type MemoryCallback = unsafe extern "C" fn(mem: *mut Memory, ctx: *mut c_void);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemoryCApi {
    /// NUL-terminated [`ABI_TAG`] of the exporting module.
    pub abi: unsafe extern "C" fn() -> *const c_char,
    pub memory_size: usize,
    pub memory_align: usize,
    /// Borrow the `Memory` of Python object `obj` (a `PyObject*`) mutably
    /// and call `cb` with it. Must be called with the GIL held. Returns
    /// [`OK`], [`NOT_MEMORY`] or [`BORROWED`].
    pub with_memory: unsafe extern "C" fn(obj: *mut c_void, cb: MemoryCallback, ctx: *mut c_void) -> c_int,
}

impl MemoryCApi {
    /// Whether an API exported by another extension can be used with this
    /// crate's `Memory` type.
    pub fn is_compatible(&self) -> bool {
        // SAFETY: `abi` returns a static NUL-terminated string.
        let theirs = unsafe { CStr::from_ptr((self.abi)()) };
        theirs.to_bytes_with_nul() == ABI_TAG.as_bytes()
            && self.memory_size == std::mem::size_of::<Memory>()
            && self.memory_align == std::mem::align_of::<Memory>()
    }

    /// Describe the exporter's ABI (for error messages).
    pub fn describe(&self) -> String {
        // SAFETY: as above.
        let theirs = unsafe { CStr::from_ptr((self.abi)()) };
        format!("{} (Memory: {} bytes, align {})", theirs.to_string_lossy(), self.memory_size, self.memory_align)
    }
}
