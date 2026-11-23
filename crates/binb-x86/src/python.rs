//! The `binb_x86` Python extension module.
//!
//! Guest memory is a `binb_mem.Memory` from the separate `binb_mem`
//! extension; it is reached through the C API capsule that module exports.

use std::any::Any;
use std::ffi::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};

use binb_mem::capi::{self as mem_capi, MemoryCApi};
use binb_mem::Memory;
use iced_x86::{Formatter, IntelFormatter};
use pyo3::exceptions::{PyException, PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyCapsule;

use crate::capi::{self as cpu_capi, CpuCApi, CpuCallback};
use crate::cpu::{AF, CF, DF, OF, PF, SF, ZF};
use crate::{CpuidModel, Event, Exception, Mode};

pyo3::create_exception!(binb_x86, CpuFault, PyException, "An architectural exception raised by an instruction.");

// ── Access to binb_mem.Memory ───────────────────────────────────────────────

static MEMORY_API: PyOnceLock<MemoryCApi> = PyOnceLock::new();

fn memory_api(py: Python<'_>) -> PyResult<&'static MemoryCApi> {
    MEMORY_API.get_or_try_init(py, || {
        // SAFETY: the capsule named CAPSULE_NAME holds a MemoryCApi.
        let api: MemoryCApi = unsafe { *PyCapsule::import::<MemoryCApi>(py, mem_capi::CAPSULE_NAME)? };
        if !api.is_compatible() {
            return Err(PyRuntimeError::new_err(format!(
                "binb_mem was built differently from binb_x86 (binb_mem: {}; binb_x86 expects: {}); \
                 rebuild both from the same sources with the same toolchain",
                api.describe(),
                mem_capi::ABI_TAG.trim_end_matches('\0'),
            )));
        }
        Ok(api)
    })
}

/// Run `f` with exclusive access to the Rust `Memory` inside a
/// `binb_mem.Memory` object.
fn with_memory<F: FnOnce(&mut Memory) -> R, R>(mem: &Bound<'_, PyAny>, f: F) -> PyResult<R> {
    struct Ctx<F, R> {
        f: Option<F>,
        out: Option<Result<R, Box<dyn Any + Send>>>,
    }
    unsafe extern "C" fn trampoline<F: FnOnce(&mut Memory) -> R, R>(m: *mut Memory, ctx: *mut c_void) {
        // SAFETY: `ctx` is the `Ctx` below and `m` is exclusively borrowed.
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F, R>>() };
        let f = ctx.f.take().unwrap();
        let m = unsafe { &mut *m };
        // Never unwind across the C boundary.
        ctx.out = Some(panic::catch_unwind(AssertUnwindSafe(|| f(m))));
    }

    let api = memory_api(mem.py())?;
    let mut ctx = Ctx { f: Some(f), out: None };
    // SAFETY: the GIL is held; the callback only runs during the call.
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

// ── Errors and events ───────────────────────────────────────────────────────

fn cpu_err(py: Python<'_>, ex: Exception) -> PyErr {
    let kind = match &ex {
        Exception::DivideError => "#DE",
        Exception::Breakpoint => "#BP",
        Exception::Overflow => "#OF",
        Exception::InvalidOpcode => "#UD",
        Exception::GeneralProtection(_) => "#GP",
        Exception::StackFault => "#SS",
        Exception::PageFault(_) => "#PF",
        Exception::X87Fp => "#MF",
        Exception::SimdFp => "#XM",
        Exception::AlignmentCheck => "#AC",
        Exception::Unimplemented { .. } => "unimplemented",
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
        _ => (None, None),
    };
    let _ = v.setattr("addr", addr);
    let _ = v.setattr("access", access);
    let _ = v.setattr(
        "error_code",
        match &ex {
            Exception::GeneralProtection(c) => Some(*c),
            _ => None,
        },
    );
    let _ = v.setattr(
        "mnemonic",
        match &ex {
            Exception::Unimplemented { mnemonic, .. } => Some(mnemonic.clone()),
            _ => None,
        },
    );
    e
}

/// A request for the operating system: "syscall", "sysenter" or "interrupt".
#[pyclass(module = "binb_x86", frozen, eq)]
#[derive(Clone, PartialEq)]
struct Stop {
    #[pyo3(get)]
    kind: &'static str,
    /// Interrupt vector for `int n` (e.g. 0x80), else None.
    #[pyo3(get)]
    vector: Option<u8>,
}

#[pymethods]
impl Stop {
    fn __repr__(&self) -> String {
        match self.vector {
            Some(v) => format!("Stop(kind='{}', vector={v:#x})", self.kind),
            None => format!("Stop(kind='{}')", self.kind),
        }
    }
}

impl From<Event> for Stop {
    fn from(e: Event) -> Self {
        match e {
            Event::Syscall => Stop { kind: "syscall", vector: None },
            Event::Sysenter => Stop { kind: "sysenter", vector: None },
            Event::Interrupt(v) => Stop { kind: "interrupt", vector: Some(v) },
        }
    }
}

// ── Registers ───────────────────────────────────────────────────────────────

const GPR64: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const GPR32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
    "r15d",
];
const GPR16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const GPR8: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b",
    "r15b",
];
const GPR8H: [&str; 4] = ["ah", "ch", "dh", "bh"];

/// (gpr index, bit shift, width in bits)
fn parse_reg(name: &str) -> Option<(usize, u32, u32)> {
    let n = name.to_ascii_lowercase();
    let find = |t: &[&str]| t.iter().position(|r| *r == n);
    if let Some(i) = find(&GPR64) {
        Some((i, 0, 64))
    } else if let Some(i) = find(&GPR32) {
        Some((i, 0, 32))
    } else if let Some(i) = find(&GPR16) {
        Some((i, 0, 16))
    } else if let Some(i) = find(&GPR8) {
        Some((i, 0, 8))
    } else {
        find(&GPR8H).map(|i| (i, 8, 8))
    }
}

fn flag_bit(name: &str) -> PyResult<u64> {
    Ok(match name.to_ascii_uppercase().as_str() {
        "CF" => CF,
        "PF" => PF,
        "AF" => AF,
        "ZF" => ZF,
        "SF" => SF,
        "DF" => DF,
        "OF" => OF,
        _ => return Err(PyKeyError::new_err(format!("unknown flag {name:?}"))),
    })
}

// ── Cpu ─────────────────────────────────────────────────────────────────────

/// One x86 hardware thread: registers, flags, SSE and x87 state.
#[pyclass(name = "Cpu", module = "binb_x86")]
struct PyCpu {
    inner: crate::Cpu,
}

#[pymethods]
impl PyCpu {
    /// `mode` is 64 (x86-64) or 32 (i386); `cpuid` is "v2" (SSE4.2, default) or "baseline" (SSE2 only).
    #[new]
    #[pyo3(signature = (mode = 64, cpuid = "v2"))]
    fn new(mode: u32, cpuid: &str) -> PyResult<Self> {
        let mode = match mode {
            64 => Mode::Bits64,
            32 => Mode::Bits32,
            _ => return Err(PyValueError::new_err("mode must be 32 or 64")),
        };
        let mut inner = crate::Cpu::new(mode);
        inner.cpuid = CpuidModel::by_name(cpuid)
            .ok_or_else(|| PyValueError::new_err(format!("unknown CPU model {cpuid:?}")))?;
        Ok(PyCpu { inner })
    }

    /// 64 or 32.
    #[getter]
    fn mode(&self) -> u32 {
        self.inner.mode.bitness()
    }

    #[getter]
    fn rip(&self) -> u64 {
        self.inner.rip
    }
    #[setter]
    fn set_rip(&mut self, v: u64) {
        self.inner.rip = v;
    }

    #[getter]
    fn rflags(&self) -> u64 {
        self.inner.rflags
    }
    #[setter]
    fn set_rflags(&mut self, v: u64) {
        self.inner.rflags = v;
    }

    #[getter]
    fn mxcsr(&self) -> u32 {
        self.inner.mxcsr
    }
    #[setter]
    fn set_mxcsr(&mut self, v: u32) {
        self.inner.mxcsr = v;
    }

    #[getter]
    fn fs_base(&self) -> u64 {
        self.inner.fs_base()
    }
    #[setter]
    fn set_fs_base(&mut self, v: u64) {
        self.inner.set_fs_base(v);
    }

    #[getter]
    fn gs_base(&self) -> u64 {
        self.inner.gs_base()
    }
    #[setter]
    fn set_gs_base(&mut self, v: u64) {
        self.inner.set_gs_base(v);
    }

    /// Instructions retired so far.
    #[getter]
    fn icount(&self) -> u64 {
        self.inner.icount
    }

    /// `cpu["rax"]`, `cpu["eax"]`, `cpu["ah"]`, `cpu["rip"]`...
    fn __getitem__(&self, name: &str) -> PyResult<u64> {
        if name.eq_ignore_ascii_case("rip") || name.eq_ignore_ascii_case("eip") {
            return Ok(self.inner.rip);
        }
        let (i, sh, w) = parse_reg(name).ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        let m = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
        Ok((self.inner.gpr[i] >> sh) & m)
    }

    /// Writes follow x86 rules: 32-bit names zero-extend, 8/16-bit names merge.
    fn __setitem__(&mut self, name: &str, value: u64) -> PyResult<()> {
        if name.eq_ignore_ascii_case("rip") || name.eq_ignore_ascii_case("eip") {
            self.inner.rip = value;
            return Ok(());
        }
        let (i, sh, w) = parse_reg(name).ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        let g = &mut self.inner.gpr[i];
        *g = match w {
            64 => value,
            32 => value & 0xFFFF_FFFF,
            _ => {
                let m = ((1u64 << w) - 1) << sh;
                (*g & !m) | ((value << sh) & m)
            }
        };
        Ok(())
    }

    /// Status flag by name: "CF", "ZF", "SF", "OF", "PF", "AF", "DF".
    fn flag(&self, name: &str) -> PyResult<bool> {
        Ok(self.inner.flag(flag_bit(name)?))
    }

    fn set_flag(&mut self, name: &str, value: bool) -> PyResult<()> {
        self.inner.set_flag(flag_bit(name)?, value);
        Ok(())
    }

    /// XMM register as a 128-bit integer.
    fn xmm(&self, i: usize) -> PyResult<u128> {
        self.inner.xmm.get(i).copied().ok_or_else(|| PyValueError::new_err("xmm index out of range"))
    }

    fn set_xmm(&mut self, i: usize, value: u128) -> PyResult<()> {
        let r = self.inner.xmm.get_mut(i).ok_or_else(|| PyValueError::new_err("xmm index out of range"))?;
        *r = value;
        Ok(())
    }

    /// x87 ST(i) converted to a Python float, or None if the register is empty.
    fn st(&self, i: usize) -> PyResult<Option<f64>> {
        if i > 7 {
            return Err(PyValueError::new_err("st index out of range"));
        }
        let x = &self.inner.x87;
        let p = (x.top as usize + i) & 7;
        if x.empty & (1 << p) != 0 {
            return Ok(None);
        }
        let mut fl = 0;
        let bits = crate::fp::convert::<crate::fp::F80, crate::fp::F64>(x.regs[p], crate::fp::Env::nearest(), false, &mut fl);
        Ok(Some(f64::from_bits(bits as u64)))
    }

    /// Execute one instruction. Returns a `Stop` for system calls, None
    /// otherwise; raises `CpuFault` on an exception (rip is left at the
    /// faulting instruction).
    fn step(&mut self, mem: &Bound<'_, PyAny>) -> PyResult<Option<Stop>> {
        let py = mem.py();
        let cpu = &mut self.inner;
        let r = with_memory(mem, |m| crate::step(cpu, m))?;
        r.map(|e| e.map(Stop::from)).map_err(|e| cpu_err(py, e))
    }

    /// Run until a system call (returned as a `Stop`), an exception (raised
    /// as `CpuFault`) or `max_insns` instructions (returns None). The GIL is
    /// released while running.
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

    /// Disassemble `count` instructions starting at `addr` (default: rip).
    /// Returns (address, length, Intel-syntax text) tuples.
    #[pyo3(signature = (mem, addr = None, count = 1))]
    fn disassemble(
        &mut self,
        mem: &Bound<'_, PyAny>,
        addr: Option<u64>,
        count: usize,
    ) -> PyResult<Vec<(u64, usize, String)>> {
        let py = mem.py();
        let start = addr.unwrap_or(self.inner.rip);
        let cpu = &mut self.inner;
        let r = with_memory(mem, |m| {
            let mut fmt = IntelFormatter::new();
            let o = fmt.options_mut();
            o.set_hex_prefix("0x");
            o.set_hex_suffix("");
            o.set_uppercase_hex(false);
            o.set_branch_leading_zeros(false);
            o.set_show_branch_size(false);
            o.set_space_after_operand_separator(true);
            let mut out = Vec::with_capacity(count);
            let mut a = start;
            for _ in 0..count {
                let i = crate::decode_at(cpu, m, a)?;
                let mut s = String::new();
                fmt.format(&i, &mut s);
                out.push((a, i.len(), s));
                a = a.wrapping_add(i.len() as u64);
            }
            Ok(out)
        })?;
        r.map_err(|e| cpu_err(py, e))
    }

    /// Independent copy of the CPU state (for snapshots).
    fn copy(&self) -> Self {
        PyCpu { inner: self.inner.clone() }
    }

    /// Multi-line register dump.
    fn dump(&self) -> String {
        self.inner.dump()
    }

    fn __repr__(&self) -> String {
        format!("<binb_x86.Cpu {}-bit rip={:#x} icount={}>", self.inner.mode.bitness(), self.inner.rip, self.inner.icount)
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
fn _binb_x86(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    // Fail at import time, with a clear message, if binb_mem is missing or incompatible.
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
    m.add("_C_API", PyCapsule::new_with_value(py, api, cpu_capi::CAPSULE_NAME)?)?;
    Ok(())
}
