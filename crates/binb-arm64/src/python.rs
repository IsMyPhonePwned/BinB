//! The `binb_arm64` Python extension module.
//!
//! Guest memory is a `binb_mem.Memory` from the separate `binb_mem`
//! extension; it is reached through the C API capsule that module exports.

use std::any::Any;
use std::ffi::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};

use binb_mem::capi::{self as mem_capi, MemoryCApi};
use binb_mem::Memory;
use pyo3::exceptions::{PyException, PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyCapsule;

use crate::capi::{self as cpu_capi, CpuCApi, CpuCallback};
use crate::cpu::{C, N, V, Z};
use crate::{Event, Exception, Mode};

pyo3::create_exception!(
    binb_arm64,
    CpuFault,
    PyException,
    "An architectural exception raised by an instruction."
);

// ── Access to binb_mem.Memory ───────────────────────────────────────────────

static MEMORY_API: PyOnceLock<MemoryCApi> = PyOnceLock::new();

fn memory_api(py: Python<'_>) -> PyResult<&'static MemoryCApi> {
    MEMORY_API.get_or_try_init(py, || {
        // SAFETY: the capsule named CAPSULE_NAME holds a MemoryCApi.
        let api: MemoryCApi =
            unsafe { *PyCapsule::import::<MemoryCApi>(py, mem_capi::CAPSULE_NAME)? };
        if !api.is_compatible() {
            return Err(PyRuntimeError::new_err(format!(
                "binb_mem was built differently from binb_arm64 (binb_mem: {}; binb_arm64 expects: {}); \
                 rebuild both from the same sources with the same toolchain",
                api.describe(),
                mem_capi::ABI_TAG.trim_end_matches('\0'),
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
    unsafe extern "C" fn trampoline<F: FnOnce(&mut Memory) -> R, R>(
        m: *mut Memory,
        ctx: *mut c_void,
    ) {
        // SAFETY: `ctx` is the `Ctx` below and `m` is exclusively borrowed.
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F, R>>() };
        let f = ctx.f.take().unwrap();
        let m = unsafe { &mut *m };
        ctx.out = Some(panic::catch_unwind(AssertUnwindSafe(|| f(m))));
    }

    let api = memory_api(mem.py())?;
    let mut ctx = Ctx { f: Some(f), out: None };
    // SAFETY: the GIL is held; the callback only runs during the call.
    let rc = unsafe {
        (api.with_memory)(
            mem.as_ptr().cast(),
            trampoline::<F, R>,
            (&mut ctx as *mut Ctx<F, R>).cast(),
        )
    };
    match rc {
        mem_capi::OK => match ctx.out.take().expect("binb_mem did not run the callback") {
            Ok(r) => Ok(r),
            Err(p) => panic::resume_unwind(p),
        },
        mem_capi::NOT_MEMORY => Err(PyTypeError::new_err(format!(
            "expected a binb_mem.Memory, got {}",
            mem.get_type()
                .name()
                .map(|n| n.to_string())
                .unwrap_or_default()
        ))),
        _ => Err(PyRuntimeError::new_err(
            "the binb_mem.Memory is already in use",
        )),
    }
}

// ── Errors and events ───────────────────────────────────────────────────────

fn cpu_err(py: Python<'_>, ex: Exception) -> PyErr {
    let kind = match &ex {
        Exception::Undefined { .. } => "undefined",
        Exception::Unimplemented { .. } => "unimplemented",
        Exception::Breakpoint => "brk",
        Exception::Halt => "hlt",
        Exception::PageFault(_) => "page-fault",
        Exception::Alignment => "alignment",
        Exception::FpTrap { .. } => "fp-trap",
        Exception::TagCheck { .. } => "tag-check",
    };
    let e = CpuFault::new_err(ex.to_string());
    let v = e.value(py);
    let _ = v.setattr("kind", kind);
    let _ = v.setattr("signal", ex.signal());
    let (addr, access) = match &ex {
        Exception::PageFault(f) => (
            Some(f.addr),
            Some(match f.access {
                binb_mem::Access::Read => "read",
                binb_mem::Access::Write => "write",
                binb_mem::Access::Fetch => "fetch",
            }),
        ),
        Exception::TagCheck { addr } => (Some(*addr), Some("tag")),
        Exception::Undefined { addr, .. } | Exception::Unimplemented { addr, .. } => {
            (Some(*addr), None)
        }
        Exception::FpTrap { .. } => (None, None),
        _ => (None, None),
    };
    let _ = v.setattr("addr", addr);
    let _ = v.setattr("access", access);
    let _ = v.setattr(
        "name",
        match &ex {
            Exception::Unimplemented { name, .. } => Some(name.clone()),
            _ => None,
        },
    );
    e
}

/// A request for the operating system (currently only `svc` → `"syscall"`).
#[pyclass(module = "binb_arm64", frozen, eq)]
#[derive(Clone, PartialEq)]
struct Stop {
    #[pyo3(get)]
    kind: &'static str,
}

#[pymethods]
impl Stop {
    fn __repr__(&self) -> String {
        format!("Stop(kind='{}')", self.kind)
    }
}

impl From<Event> for Stop {
    fn from(e: Event) -> Self {
        match e {
            Event::Syscall => Stop { kind: "syscall" },
        }
    }
}

// ── Registers ───────────────────────────────────────────────────────────────

fn parse_xreg(name: &str) -> Option<usize> {
    let n = name.to_ascii_lowercase();
    if n == "sp" {
        return Some(31);
    }
    if n == "lr" {
        return Some(30);
    }
    if n == "fp" {
        return Some(29);
    }
    if let Some(rest) = n.strip_prefix('x') {
        let i: usize = rest.parse().ok()?;
        if i <= 30 {
            return Some(i);
        }
    }
    if let Some(rest) = n.strip_prefix('w') {
        let i: usize = rest.parse().ok()?;
        if i <= 30 {
            return Some(i);
        }
    }
    // AArch32 r0–r15
    if let Some(rest) = n.strip_prefix('r') {
        let i: usize = rest.parse().ok()?;
        if i <= 15 {
            return Some(i);
        }
    }
    None
}

fn is_wreg(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with('w')
}

fn flag_bit(name: &str) -> PyResult<u64> {
    Ok(match name.to_ascii_uppercase().as_str() {
        "N" => N,
        "Z" => Z,
        "C" => C,
        "V" => V,
        _ => return Err(PyKeyError::new_err(format!("unknown flag {name:?}"))),
    })
}

// ── Cpu ─────────────────────────────────────────────────────────────────────

/// One AArch64 / AArch32 hardware thread.
#[pyclass(name = "Cpu", module = "binb_arm64")]
struct PyCpu {
    inner: crate::Cpu,
}

#[pymethods]
impl PyCpu {
    /// `mode` is 64 (AArch64, default) or 32 (AArch32 Thumb by default).
    #[new]
    #[pyo3(signature = (mode = 64))]
    fn new(mode: u32) -> PyResult<Self> {
        let mode = match mode {
            64 => Mode::AArch64,
            32 => Mode::AArch32,
            _ => return Err(PyValueError::new_err("mode must be 32 or 64")),
        };
        Ok(PyCpu {
            inner: crate::Cpu::new(mode),
        })
    }

    /// 64 or 32.
    #[getter]
    fn mode(&self) -> u32 {
        self.inner.mode.bitness()
    }

    #[getter]
    fn pc(&self) -> u64 {
        self.inner.pc
    }
    #[setter]
    fn set_pc(&mut self, v: u64) {
        self.inner.pc = v;
    }

    #[getter]
    fn pstate(&self) -> u64 {
        self.inner.pstate
    }
    #[setter]
    fn set_pstate(&mut self, v: u64) {
        self.inner.pstate = v;
    }

    #[getter]
    fn fpcr(&self) -> u32 {
        self.inner.fpcr
    }
    #[setter]
    fn set_fpcr(&mut self, v: u32) {
        self.inner.fpcr = v;
    }

    #[getter]
    fn fpsr(&self) -> u32 {
        self.inner.fpsr
    }
    #[setter]
    fn set_fpsr(&mut self, v: u32) {
        self.inner.fpsr = v;
    }

    #[getter]
    fn tpidr_el0(&self) -> u64 {
        self.inner.tpidr_el0
    }
    #[setter]
    fn set_tpidr_el0(&mut self, v: u64) {
        self.inner.tpidr_el0 = v;
    }

    #[getter]
    fn thumb(&self) -> bool {
        self.inner.thumb
    }
    #[setter]
    fn set_thumb(&mut self, v: bool) {
        self.inner.thumb = v;
    }

    #[getter]
    fn icount(&self) -> u64 {
        self.inner.icount
    }

    /// `cpu["x0"]`, `cpu["w0"]`, `cpu["sp"]`, `cpu["pc"]`, …
    fn __getitem__(&self, name: &str) -> PyResult<u64> {
        if name.eq_ignore_ascii_case("pc") {
            return Ok(self.inner.pc);
        }
        let i = parse_xreg(name).ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        let v = self.inner.x[i];
        if is_wreg(name) {
            Ok(v & 0xFFFF_FFFF)
        } else {
            Ok(v)
        }
    }

    fn __setitem__(&mut self, name: &str, value: u64) -> PyResult<()> {
        if name.eq_ignore_ascii_case("pc") {
            self.inner.pc = value;
            return Ok(());
        }
        let i = parse_xreg(name).ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        self.inner.x[i] = if is_wreg(name) {
            value & 0xFFFF_FFFF
        } else {
            value
        };
        Ok(())
    }

    /// NZCV flag by name: "N", "Z", "C", "V".
    fn flag(&self, name: &str) -> PyResult<bool> {
        Ok(self.inner.pstate & flag_bit(name)? != 0)
    }

    fn set_flag(&mut self, name: &str, value: bool) -> PyResult<()> {
        let bit = flag_bit(name)?;
        if value {
            self.inner.pstate |= bit;
        } else {
            self.inner.pstate &= !bit;
        }
        Ok(())
    }

    /// V/Q register as a 128-bit integer.
    fn vreg(&self, i: usize) -> PyResult<u128> {
        self.inner
            .v
            .get(i)
            .copied()
            .ok_or_else(|| PyValueError::new_err("v register index out of range"))
    }

    fn set_vreg(&mut self, i: usize, value: u128) -> PyResult<()> {
        let r = self
            .inner
            .v
            .get_mut(i)
            .ok_or_else(|| PyValueError::new_err("v register index out of range"))?;
        *r = value;
        Ok(())
    }

    /// Execute one instruction. Returns a `Stop` for `svc`, None otherwise;
    /// raises `CpuFault` on an exception.
    fn step(&mut self, mem: &Bound<'_, PyAny>) -> PyResult<Option<Stop>> {
        let py = mem.py();
        let cpu = &mut self.inner;
        let r = with_memory(mem, |m| crate::step(cpu, m))?;
        r.map(|e| e.map(Stop::from)).map_err(|e| cpu_err(py, e))
    }

    /// Run until a syscall (`Stop`), an exception (`CpuFault`), or `max_insns`.
    #[pyo3(signature = (mem, max_insns = 100_000_000))]
    fn run(&mut self, mem: &Bound<'_, PyAny>, max_insns: u64) -> PyResult<Option<Stop>> {
        let py = mem.py();
        let cpu = &mut self.inner;
        let r = with_memory(mem, |m| {
            py.detach(|| {
                for _ in 0..max_insns {
                    match crate::step(cpu, m) {
                        Ok(None) => {}
                        other => return other,
                    }
                }
                Ok(None)
            })
        })?;
        r.map(|e| e.map(Stop::from)).map_err(|e| cpu_err(py, e))
    }

    /// Disassemble `count` instructions starting at `addr` (default: pc).
    /// Returns (address, length, text) tuples.
    #[pyo3(signature = (mem, addr = None, count = 1))]
    fn disassemble(
        &self,
        mem: &Bound<'_, PyAny>,
        addr: Option<u64>,
        count: usize,
    ) -> PyResult<Vec<(u64, usize, String)>> {
        let start = addr.unwrap_or(self.inner.pc);
        with_memory(mem, |m| {
            crate::disasm_range(m, start, count)
                .into_iter()
                .map(|(a, len, text, _)| (a, len, text))
                .collect::<Vec<_>>()
        })
    }

    /// Independent copy of the CPU state (for snapshots).
    fn copy(&self) -> Self {
        PyCpu {
            inner: self.inner.clone(),
        }
    }

    /// Multi-line register dump.
    fn dump(&self) -> String {
        self.inner.dump()
    }

    fn __repr__(&self) -> String {
        format!(
            "<binb_arm64.Cpu {}-bit pc={:#x} icount={}>",
            self.inner.mode.bitness(),
            self.inner.pc,
            self.inner.icount
        )
    }
}

// ── C API for other extensions ──────────────────────────────────────────────

unsafe extern "C" fn cpu_abi() -> *const c_char {
    cpu_capi::ABI_TAG.as_ptr().cast()
}

unsafe extern "C" fn with_cpu(obj: *mut c_void, cb: CpuCallback, ctx: *mut c_void) -> c_int {
    // SAFETY: the caller holds the GIL and passes a valid object pointer.
    let py = unsafe { Python::assume_attached() };
    let any = unsafe { Bound::from_borrowed_ptr(py, obj.cast()) };
    let Ok(c) = any.cast::<PyCpu>() else {
        return cpu_capi::NOT_CPU;
    };
    let Ok(mut guard) = c.try_borrow_mut() else {
        return cpu_capi::BORROWED;
    };
    // SAFETY: exclusive borrow held for the duration of the callback.
    unsafe { cb(&mut guard.inner, ctx) };
    cpu_capi::OK
}

#[pymodule]
fn _binb_arm64(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    memory_api(py)?;
    m.add_class::<PyCpu>()?;
    m.add_class::<Stop>()?;
    m.add("CpuFault", py.get_type::<CpuFault>())?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    let api = CpuCApi {
        abi: cpu_abi,
        cpu_size: std::mem::size_of::<crate::Cpu>(),
        cpu_align: std::mem::align_of::<crate::Cpu>(),
        with_cpu,
    };
    m.add(
        "_C_API",
        PyCapsule::new_with_value(py, api, cpu_capi::CAPSULE_NAME)?,
    )?;
    Ok(())
}
