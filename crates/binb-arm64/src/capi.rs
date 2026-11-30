//! C ABI through which other Python extensions operate on a `binb_arm64.Cpu`.

use std::ffi::{c_char, c_int, c_void, CStr};

use crate::Cpu;

/// `PyCapsule` name / import path: module `binb_arm64._binb_arm64`, attribute `_C_API`.
pub const CAPSULE_NAME: &CStr = c"binb_arm64._binb_arm64._C_API";

/// Crate version, compiler version and target this copy was built with.
pub const ABI_TAG: &str = concat!(env!("BINB_ARM64_ABI"), "\0");

pub const OK: c_int = 0;
/// The object is not a `binb_arm64.Cpu`.
pub const NOT_CPU: c_int = 1;
/// The `Cpu` is already borrowed.
pub const BORROWED: c_int = 2;

/// Called with exclusive access to the CPU; `ctx` is passed through.
pub type CpuCallback = unsafe extern "C" fn(cpu: *mut Cpu, ctx: *mut c_void);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CpuCApi {
    /// NUL-terminated [`ABI_TAG`] of the exporting module.
    pub abi: unsafe extern "C" fn() -> *const c_char,
    pub cpu_size: usize,
    pub cpu_align: usize,
    /// Borrow the `Cpu` of Python object `obj` (a `PyObject*`) mutably and
    /// call `cb` with it. Must be called with the GIL held.
    pub with_cpu: unsafe extern "C" fn(obj: *mut c_void, cb: CpuCallback, ctx: *mut c_void) -> c_int,
}

impl CpuCApi {
    pub fn is_compatible(&self) -> bool {
        // SAFETY: `abi` returns a static NUL-terminated string.
        let theirs = unsafe { CStr::from_ptr((self.abi)()) };
        theirs.to_bytes_with_nul() == ABI_TAG.as_bytes()
            && self.cpu_size == std::mem::size_of::<Cpu>()
            && self.cpu_align == std::mem::align_of::<Cpu>()
    }

    pub fn describe(&self) -> String {
        // SAFETY: as above.
        let theirs = unsafe { CStr::from_ptr((self.abi)()) };
        format!(
            "{} (Cpu: {} bytes, align {})",
            theirs.to_string_lossy(),
            self.cpu_size,
            self.cpu_align
        )
    }
}
