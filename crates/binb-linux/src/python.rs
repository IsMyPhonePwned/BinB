//! The `binb_linux` Python extension module.
//!
//! Operates on `binb_x86.Cpu` and `binb_mem.Memory` through their C API capsules.

use std::any::Any;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};

use binb_mem::capi::{self as mem_capi, MemoryCApi};
use binb_mem::Memory;
use binb_x86::capi::{self as cpu_capi, CpuCApi};
use binb_x86::{Cpu, Event};
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyCapsule, PyModule};

use crate::{Dispatch, SyscallStub, HEAP_BASE, HEAP_SIZE, MMAP_BASE};

// ── Capsules ────────────────────────────────────────────────────────────────

static MEMORY_API: PyOnceLock<MemoryCApi> = PyOnceLock::new();
static CPU_API: PyOnceLock<CpuCApi> = PyOnceLock::new();

fn memory_api(py: Python<'_>) -> PyResult<&'static MemoryCApi> {
    MEMORY_API.get_or_try_init(py, || {
        // SAFETY: capsule holds a MemoryCApi.
        let api: MemoryCApi = unsafe { *PyCapsule::import::<MemoryCApi>(py, mem_capi::CAPSULE_NAME)? };
        if !api.is_compatible() {
            return Err(PyRuntimeError::new_err(format!(
                "binb_mem was built differently from binb_linux (binb_mem: {}; binb_linux expects: {}); \
                 rebuild both from the same sources with the same toolchain",
                api.describe(),
                mem_capi::ABI_TAG.trim_end_matches('\0'),
            )));
        }
        Ok(api)
    })
}

fn cpu_api(py: Python<'_>) -> PyResult<&'static CpuCApi> {
    CPU_API.get_or_try_init(py, || {
        // SAFETY: capsule holds a CpuCApi.
        let api: CpuCApi = unsafe { *PyCapsule::import::<CpuCApi>(py, cpu_capi::CAPSULE_NAME)? };
        if !api.is_compatible() {
            return Err(PyRuntimeError::new_err(format!(
                "binb_x86 was built differently from binb_linux (binb_x86: {}; binb_linux expects: {}); \
                 rebuild both from the same sources with the same toolchain",
                api.describe(),
                cpu_capi::ABI_TAG.trim_end_matches('\0'),
            )));
        }
        Ok(api)
    })
}

fn with_memory<F: FnOnce(&mut Memory) -> R, R>(mem: &Bound<'_, PyAny>, f: F) -> PyResult<R> {
    struct Ctx<F, R> {
        f: Option<F>,
        out: Option<Result<R, Box<dyn Any + Send>>>,
    }
    unsafe extern "C" fn trampoline<F: FnOnce(&mut Memory) -> R, R>(m: *mut Memory, ctx: *mut c_void) {
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F, R>>() };
        let f = ctx.f.take().unwrap();
        let m = unsafe { &mut *m };
        ctx.out = Some(panic::catch_unwind(AssertUnwindSafe(|| f(m))));
    }

    let api = memory_api(mem.py())?;
    let mut ctx = Ctx { f: Some(f), out: None };
    let rc = unsafe {
        (api.with_memory)(mem.as_ptr().cast(), trampoline::<F, R>, (&mut ctx as *mut Ctx<F, R>).cast())
    };
    match rc {
        mem_capi::OK => match ctx.out.take().expect("binb_mem did not run the callback") {
            Ok(r) => Ok(r),
            Err(p) => panic::resume_unwind(p),
        },
        mem_capi::NOT_MEMORY => Err(PyTypeError::new_err(format!(
            "expected a binb_mem.Memory, got {}",
            mem.get_type().name().map(|n| n.to_string()).unwrap_or_default()
        ))),
        _ => Err(PyRuntimeError::new_err("the binb_mem.Memory is already in use")),
    }
}

fn with_cpu<F: FnOnce(&mut Cpu) -> R, R>(cpu: &Bound<'_, PyAny>, f: F) -> PyResult<R> {
    struct Ctx<F, R> {
        f: Option<F>,
        out: Option<Result<R, Box<dyn Any + Send>>>,
    }
    unsafe extern "C" fn trampoline<F: FnOnce(&mut Cpu) -> R, R>(c: *mut Cpu, ctx: *mut c_void) {
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F, R>>() };
        let f = ctx.f.take().unwrap();
        let c = unsafe { &mut *c };
        ctx.out = Some(panic::catch_unwind(AssertUnwindSafe(|| f(c))));
    }

    let api = cpu_api(cpu.py())?;
    let mut ctx = Ctx { f: Some(f), out: None };
    let rc = unsafe {
        (api.with_cpu)(cpu.as_ptr().cast(), trampoline::<F, R>, (&mut ctx as *mut Ctx<F, R>).cast())
    };
    match rc {
        cpu_capi::OK => match ctx.out.take().expect("binb_x86 did not run the callback") {
            Ok(r) => Ok(r),
            Err(p) => panic::resume_unwind(p),
        },
        cpu_capi::NOT_CPU => Err(PyTypeError::new_err(format!(
            "expected a binb_x86.Cpu, got {}",
            cpu.get_type().name().map(|n| n.to_string()).unwrap_or_default()
        ))),
        _ => Err(PyRuntimeError::new_err("the binb_x86.Cpu is already in use")),
    }
}

fn with_cpu_and_memory<F, R>(cpu: &Bound<'_, PyAny>, mem: &Bound<'_, PyAny>, f: F) -> PyResult<R>
where
    F: FnOnce(&mut Cpu, &mut Memory) -> R,
{
    // Hold both exclusive borrows for the duration of `f`.
    with_cpu(cpu, |c| with_memory(mem, |m| f(c, m)))?
}

fn event_from_stop(stop: &Bound<'_, PyAny>) -> PyResult<Event> {
    let kind = match stop.getattr("kind") {
        Ok(k) => k.extract::<String>()?,
        Err(_) => {
            return Err(PyTypeError::new_err(format!(
                "expected a binb_x86.Stop, got {}",
                stop.get_type().name().map(|n| n.to_string()).unwrap_or_default()
            )));
        }
    };
    match kind.as_str() {
        "syscall" => Ok(Event::Syscall),
        "sysenter" => Ok(Event::Sysenter),
        "interrupt" => {
            let vector: Option<u8> = stop.getattr("vector")?.extract()?;
            let v = vector.ok_or_else(|| PyValueError::new_err("interrupt Stop needs a vector"))?;
            Ok(Event::Interrupt(v))
        }
        other => Err(PyValueError::new_err(format!("unknown Stop.kind {other:?}"))),
    }
}

// ── DispatchResult ──────────────────────────────────────────────────────────

/// Outcome of [`SyscallStub::dispatch`](crate::SyscallStub::dispatch).
#[pyclass(name = "DispatchResult", module = "binb_linux", frozen)]
struct PyDispatch {
    #[pyo3(get)]
    kind: &'static str,
    #[pyo3(get)]
    note: String,
    /// Exit status when `kind == "exit"`, else None.
    #[pyo3(get)]
    code: Option<u64>,
}

#[pymethods]
impl PyDispatch {
    fn __repr__(&self) -> String {
        match self.code {
            Some(c) => format!("DispatchResult(kind={:?}, code={c}, note={:?})", self.kind, self.note),
            None => format!("DispatchResult(kind={:?}, note={:?})", self.kind, self.note),
        }
    }
}

impl From<Dispatch> for PyDispatch {
    fn from(d: Dispatch) -> Self {
        match d {
            Dispatch::Continue { note } => PyDispatch { kind: "continue", note, code: None },
            Dispatch::Exit { code, note } => PyDispatch { kind: "exit", note, code: Some(code) },
            Dispatch::Unsupported { note } => PyDispatch { kind: "unsupported", note, code: None },
        }
    }
}

// ── SyscallStub ─────────────────────────────────────────────────────────────

/// Minimal Linux syscall stub (read/write/open/close/brk/mmap/mprotect/exit).
#[pyclass(name = "SyscallStub", module = "binb_linux")]
struct PyStub {
    inner: SyscallStub,
}

#[pymethods]
impl PyStub {
    /// Optional custom layout: `heap_base`, `heap_size`, `mmap_base`.
    #[new]
    #[pyo3(signature = (heap_base = None, heap_size = None, mmap_base = None))]
    fn new(heap_base: Option<u64>, heap_size: Option<u64>, mmap_base: Option<u64>) -> Self {
        let stub = match (heap_base, heap_size, mmap_base) {
            (None, None, None) => SyscallStub::new(),
            _ => SyscallStub::with_layout(
                heap_base.unwrap_or(HEAP_BASE),
                heap_size.unwrap_or(HEAP_SIZE),
                mmap_base.unwrap_or(MMAP_BASE),
            ),
        };
        PyStub { inner: stub }
    }

    #[getter]
    fn brk(&self) -> u64 {
        self.inner.brk
    }
    #[getter]
    fn mmap_bump(&self) -> u64 {
        self.inner.mmap_bump
    }
    #[getter]
    fn heap_base(&self) -> u64 {
        self.inner.heap_base
    }
    #[getter]
    fn heap_limit(&self) -> u64 {
        self.inner.heap_limit
    }
    #[getter]
    fn mmap_base(&self) -> u64 {
        self.inner.mmap_base
    }

    /// Bytes the guest wrote to fd 1 or 2.
    #[getter]
    fn stdout<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.stdout)
    }

    /// Reset brk / mmap bump / stdout (does not unmap guest memory).
    fn reset(&mut self) {
        self.inner.reset();
    }

    /// Map the brk heap arena into a `binb_mem.Memory` as RW.
    fn map_heap(&self, mem: &Bound<'_, PyAny>) -> PyResult<()> {
        with_memory(mem, |m| self.inner.map_heap(m))
    }

    /// Handle a `binb_x86.Stop` from `Cpu.step` / `Cpu.run`.
    ///
    /// Updates the CPU's return register and guest memory as needed; returns a
    /// `DispatchResult` (`kind` is `"continue"`, `"exit"`, or `"unsupported"`).
    fn dispatch(
        &mut self,
        cpu: &Bound<'_, PyAny>,
        mem: &Bound<'_, PyAny>,
        stop: &Bound<'_, PyAny>,
    ) -> PyResult<PyDispatch> {
        // Type-check Cpu/Memory first so callers get TypeError on the wrong object.
        let event = event_from_stop(stop)?;
        let stub = &mut self.inner;
        let d = with_cpu_and_memory(cpu, mem, |c, m| stub.dispatch(c, m, event))?;
        Ok(PyDispatch::from(d))
    }

    fn __repr__(&self) -> String {
        format!(
            "<binb_linux.SyscallStub brk={:#x} mmap_bump={:#x} stdout={}B>",
            self.inner.brk,
            self.inner.mmap_bump,
            self.inner.stdout.len()
        )
    }
}

fn add_nums(m: &Bound<'_, PyModule>, name: &str, pairs: &[(&str, u64)]) -> PyResult<()> {
    let py = m.py();
    let sub = PyModule::new(py, name)?;
    for &(n, v) in pairs {
        sub.add(n, v)?;
    }
    m.add(name, sub)?;
    Ok(())
}

#[pymodule]
fn _binb_linux(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    // Fail early if peer extensions are missing / mismatched.
    memory_api(py)?;
    cpu_api(py)?;

    m.add_class::<PyStub>()?;
    m.add_class::<PyDispatch>()?;
    m.add("HEAP_BASE", HEAP_BASE)?;
    m.add("HEAP_SIZE", HEAP_SIZE)?;
    m.add("MMAP_BASE", MMAP_BASE)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;

    add_nums(
        m,
        "x64",
        &[
            ("READ", crate::nums::x64::READ),
            ("WRITE", crate::nums::x64::WRITE),
            ("OPEN", crate::nums::x64::OPEN),
            ("CLOSE", crate::nums::x64::CLOSE),
            ("MMAP", crate::nums::x64::MMAP),
            ("MPROTECT", crate::nums::x64::MPROTECT),
            ("BRK", crate::nums::x64::BRK),
            ("EXIT", crate::nums::x64::EXIT),
            ("EXIT_GROUP", crate::nums::x64::EXIT_GROUP),
        ],
    )?;
    add_nums(
        m,
        "i386",
        &[
            ("EXIT", crate::nums::i386::EXIT),
            ("READ", crate::nums::i386::READ),
            ("WRITE", crate::nums::i386::WRITE),
            ("OPEN", crate::nums::i386::OPEN),
            ("CLOSE", crate::nums::i386::CLOSE),
            ("BRK", crate::nums::i386::BRK),
            ("MMAP", crate::nums::i386::MMAP),
            ("MPROTECT", crate::nums::i386::MPROTECT),
            ("EXIT_GROUP", crate::nums::i386::EXIT_GROUP),
        ],
    )?;
    Ok(())
}
