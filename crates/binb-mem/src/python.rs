//! The `binb_mem` Python extension module.

use std::ffi::{c_char, c_int, c_void};

use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyCapsule};

use crate::capi::{self, MemoryCApi, MemoryCallback};
use crate::{Access, Fault, FaultKind, Perms};

pyo3::create_exception!(binb_mem, MemoryFault, PyException, "Access to unmapped or protected guest memory.");

fn parse_perms(s: &str) -> PyResult<Perms> {
    let mut p = Perms::NONE;
    for ch in s.chars() {
        p = p.union(match ch {
            'r' => Perms::R,
            'w' => Perms::W,
            'x' => Perms::X,
            '-' => Perms::NONE,
            _ => return Err(PyValueError::new_err(format!("bad permission string {s:?} (use e.g. \"rw-\")"))),
        });
    }
    Ok(p)
}

fn access_name(a: Access) -> &'static str {
    match a {
        Access::Read => "read",
        Access::Write => "write",
        Access::Fetch => "fetch",
    }
}

fn fault_err(py: Python<'_>, f: Fault) -> PyErr {
    let e = MemoryFault::new_err(f.to_string());
    let v = e.value(py);
    let _ = v.setattr("addr", f.addr);
    let _ = v.setattr("access", access_name(f.access));
    let _ = v.setattr(
        "kind",
        match f.kind {
            FaultKind::NotMapped => "not-mapped",
            FaultKind::Protection => "protection",
            FaultKind::TagCheck => "tag-check",
        },
    );
    e
}

fn check_int_size(size: usize) -> PyResult<()> {
    if matches!(size, 1 | 2 | 4 | 8) {
        Ok(())
    } else {
        Err(PyValueError::new_err("size must be 1, 2, 4 or 8"))
    }
}

/// Sparse guest address space with 4 KiB pages and R/W/X permissions.
#[pyclass(name = "Memory", module = "binb_mem")]
#[derive(Default)]
pub struct PyMemory {
    pub inner: crate::Memory,
}

#[pymethods]
impl PyMemory {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Map `[addr, addr+size)` (rounded out to pages) with permissions such as "rw-".
    fn map(&mut self, addr: u64, size: u64, perms: &str) -> PyResult<()> {
        self.inner.map(addr, size, parse_perms(perms)?);
        Ok(())
    }

    fn unmap(&mut self, addr: u64, size: u64) {
        self.inner.unmap(addr, size);
    }

    /// Change permissions; returns False if part of the range was unmapped.
    fn protect(&mut self, addr: u64, size: u64, perms: &str) -> PyResult<bool> {
        Ok(self.inner.protect(addr, size, parse_perms(perms)?))
    }

    /// Permissions of the page containing `addr` ("r-x"...), or None if unmapped.
    fn perms(&self, addr: u64) -> Option<String> {
        self.inner.perms(addr).map(|p| p.to_string())
    }

    fn is_mapped(&self, addr: u64) -> bool {
        self.inner.is_mapped(addr)
    }

    /// Mapped regions as (start, end, perms), adjacent pages with equal permissions merged.
    fn regions(&self) -> Vec<(u64, u64, String)> {
        self.inner.regions().into_iter().map(|(s, len, p)| (s, s + len, p.to_string())).collect()
    }

    /// Read `size` bytes as the guest would (needs "r").
    fn read<'py>(&self, py: Python<'py>, addr: u64, size: usize) -> PyResult<Bound<'py, PyBytes>> {
        let v = self.inner.read_vec(addr, size).map_err(|f| fault_err(py, f))?;
        Ok(PyBytes::new(py, &v))
    }

    /// Write bytes as the guest would (needs "w"; all-or-nothing).
    fn write(&mut self, py: Python<'_>, addr: u64, data: &[u8]) -> PyResult<()> {
        self.inner.write(addr, data).map_err(|f| fault_err(py, f))
    }

    /// Read ignoring permissions (debugger access).
    fn peek<'py>(&self, py: Python<'py>, addr: u64, size: usize) -> PyResult<Bound<'py, PyBytes>> {
        let mut v = vec![0u8; size];
        self.inner.peek(addr, &mut v).map_err(|f| fault_err(py, f))?;
        Ok(PyBytes::new(py, &v))
    }

    /// Write ignoring permissions (loaders, patching code).
    fn poke(&mut self, py: Python<'_>, addr: u64, data: &[u8]) -> PyResult<()> {
        self.inner.poke(addr, data).map_err(|f| fault_err(py, f))
    }

    /// Read a little-endian unsigned integer of 1, 2, 4 or 8 bytes.
    #[pyo3(signature = (addr, size = 8))]
    fn read_int(&self, py: Python<'_>, addr: u64, size: usize) -> PyResult<u64> {
        check_int_size(size)?;
        self.inner.read_sized(addr, size).map_err(|f| fault_err(py, f))
    }

    /// Write a little-endian unsigned integer of 1, 2, 4 or 8 bytes.
    #[pyo3(signature = (addr, value, size = 8))]
    fn write_int(&mut self, py: Python<'_>, addr: u64, value: u64, size: usize) -> PyResult<()> {
        check_int_size(size)?;
        self.inner.write_sized(addr, value, size).map_err(|f| fault_err(py, f))
    }

    /// Read a NUL-terminated string (without the NUL), at most `max` bytes.
    #[pyo3(signature = (addr, max = 4096))]
    fn read_cstr<'py>(&self, py: Python<'py>, addr: u64, max: usize) -> PyResult<Bound<'py, PyBytes>> {
        let v = self.inner.read_cstr(addr, max).map_err(|f| fault_err(py, f))?;
        Ok(PyBytes::new(py, &v))
    }

    /// Instruction fetch (needs "x"): up to `size` bytes, stopping at the
    /// first non-executable byte.
    #[pyo3(signature = (addr, size = 15))]
    fn fetch<'py>(&mut self, py: Python<'py>, addr: u64, size: usize) -> PyResult<Bound<'py, PyBytes>> {
        let mut v = vec![0u8; size];
        let n = self.inner.fetch(addr, &mut v).map_err(|f| fault_err(py, f))?;
        Ok(PyBytes::new(py, &v[..n]))
    }

    /// Page numbers of executed pages modified since the last call.
    fn take_dirty_code(&mut self) -> Vec<u64> {
        self.inner.take_dirty_code()
    }

    /// Deep copy (snapshot) of the whole address space.
    fn copy(&self) -> Self {
        PyMemory { inner: self.inner.clone() }
    }

    fn __len__(&self) -> usize {
        self.inner.page_count()
    }

    fn __repr__(&self) -> String {
        format!("<binb_mem.Memory {} pages>", self.inner.page_count())
    }
}

// ── C API for other extensions ──────────────────────────────────────────────

unsafe extern "C" fn abi() -> *const c_char {
    capi::ABI_TAG.as_ptr().cast()
}

unsafe extern "C" fn with_memory(obj: *mut c_void, cb: MemoryCallback, ctx: *mut c_void) -> c_int {
    // SAFETY: the caller holds the GIL and passes a valid object pointer.
    let py = unsafe { Python::assume_attached() };
    let any = unsafe { Bound::from_borrowed_ptr(py, obj.cast()) };
    let Ok(m) = any.cast::<PyMemory>() else {
        return capi::NOT_MEMORY;
    };
    let Ok(mut guard) = m.try_borrow_mut() else {
        return capi::BORROWED;
    };
    // SAFETY: exclusive borrow held for the duration of the callback.
    unsafe { cb(&mut guard.inner, ctx) };
    capi::OK
}

#[pymodule]
fn _binb_mem(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<PyMemory>()?;
    m.add("MemoryFault", py.get_type::<MemoryFault>())?;
    m.add("PAGE_SIZE", crate::PAGE_SIZE)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    let api = MemoryCApi {
        abi,
        memory_size: std::mem::size_of::<crate::Memory>(),
        memory_align: std::mem::align_of::<crate::Memory>(),
        with_memory,
    };
    m.add("_C_API", PyCapsule::new_with_value(py, api, capi::CAPSULE_NAME)?)?;
    Ok(())
}
