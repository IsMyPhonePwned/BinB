//! The `binb_elf` Python extension module.
//!
//! Operates on `binb_mem.Memory` through its C API capsule.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};

use binb_mem::capi::{self as mem_capi, MemoryCApi};
use binb_mem::Memory;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyCapsule, PyDict, PyList, PyModule};

use crate::{load_elf, setup_stack, ElfArch, ElfInfo, GuestFs};

static MEMORY_API: PyOnceLock<MemoryCApi> = PyOnceLock::new();

fn memory_api(py: Python<'_>) -> PyResult<&'static MemoryCApi> {
    MEMORY_API.get_or_try_init(py, || {
        // SAFETY: capsule holds a MemoryCApi.
        let api: MemoryCApi =
            unsafe { *PyCapsule::import::<MemoryCApi>(py, mem_capi::CAPSULE_NAME)? };
        if !api.is_compatible() {
            return Err(PyRuntimeError::new_err(format!(
                "binb_mem was built differently from binb_elf (binb_mem: {}; binb_elf expects: {}); \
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
        let ctx = unsafe { &mut *ctx.cast::<Ctx<F, R>>() };
        let f = ctx.f.take().unwrap();
        let m = unsafe { &mut *m };
        ctx.out = Some(panic::catch_unwind(AssertUnwindSafe(|| f(m))));
    }

    let api = memory_api(mem.py())?;
    let mut ctx = Ctx {
        f: Some(f),
        out: None,
    };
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

struct MapFs(HashMap<String, Vec<u8>>);

impl GuestFs for MapFs {
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self.0.get(path).cloned()
    }
}

fn arch_name(a: ElfArch) -> &'static str {
    match a {
        ElfArch::X86_64 => "x86_64",
        ElfArch::I386 => "i386",
        ElfArch::Arm64 => "arm64",
    }
}

fn info_to_dict(py: Python<'_>, info: &ElfInfo) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("entry", info.entry)?;
    d.set_item("arch", arch_name(info.arch))?;
    d.set_item("stack_top", info.stack_top)?;
    d.set_item("brk_start", info.brk_start)?;
    d.set_item("interp_path", info.interp_path.clone())?;
    d.set_item("phdr_addr", info.phdr_addr)?;
    d.set_item("phdr_entry_size", info.phdr_entry_size)?;
    d.set_item("phdr_count", info.phdr_count)?;
    d.set_item("interp_base", info.interp_base)?;
    d.set_item("interp_entry", info.interp_entry)?;
    d.set_item("original_entry", info.original_entry)?;
    d.set_item("main_ranges", info.main_ranges.clone())?;
    d.set_item("interp_ranges", info.interp_ranges.clone())?;
    Ok(d.unbind())
}

fn dict_to_info(d: &Bound<'_, PyDict>) -> PyResult<ElfInfo> {
    let arch_s: String = d
        .get_item("arch")?
        .ok_or_else(|| PyValueError::new_err("ElfInfo missing 'arch'"))?
        .extract()?;
    let arch = match arch_s.as_str() {
        "x86_64" => ElfArch::X86_64,
        "i386" => ElfArch::I386,
        "arm64" => ElfArch::Arm64,
        other => {
            return Err(PyValueError::new_err(format!(
                "unknown arch {other:?}; expected x86_64|i386|arm64"
            )))
        }
    };
    Ok(ElfInfo {
        entry: d
            .get_item("entry")?
            .ok_or_else(|| PyValueError::new_err("missing entry"))?
            .extract()?,
        arch,
        stack_top: d
            .get_item("stack_top")?
            .ok_or_else(|| PyValueError::new_err("missing stack_top"))?
            .extract()?,
        brk_start: d
            .get_item("brk_start")?
            .ok_or_else(|| PyValueError::new_err("missing brk_start"))?
            .extract()?,
        interp_path: d
            .get_item("interp_path")?
            .map(|v| v.extract())
            .transpose()?
            .flatten(),
        phdr_addr: d.get_item("phdr_addr")?.map(|v| v.extract()).transpose()?.unwrap_or(0),
        phdr_entry_size: d
            .get_item("phdr_entry_size")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or(0),
        phdr_count: d.get_item("phdr_count")?.map(|v| v.extract()).transpose()?.unwrap_or(0),
        interp_base: d.get_item("interp_base")?.map(|v| v.extract()).transpose()?.unwrap_or(0),
        interp_entry: d
            .get_item("interp_entry")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or(0),
        original_entry: d
            .get_item("original_entry")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or(0),
        main_ranges: d
            .get_item("main_ranges")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or_default(),
        interp_ranges: d
            .get_item("interp_ranges")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or_default(),
    })
}

/// Load an ELF image into a `binb_mem.Memory`.
///
/// `vfs` is an optional `dict[str, bytes]` used only to resolve `PT_INTERP`.
#[pyfunction(name = "load_elf")]
#[pyo3(signature = (mem, elf_bytes, vfs=None))]
fn py_load_elf(
    py: Python<'_>,
    mem: Bound<'_, PyAny>,
    elf_bytes: Bound<'_, PyBytes>,
    vfs: Option<Bound<'_, PyDict>>,
) -> PyResult<Py<PyDict>> {
    let bytes = elf_bytes.as_bytes().to_vec();
    let map = if let Some(d) = vfs {
        let mut m = HashMap::new();
        for (k, v) in d.iter() {
            let path: String = k.extract()?;
            let data: Vec<u8> = v.extract()?;
            m.insert(path, data);
        }
        MapFs(m)
    } else {
        MapFs(HashMap::new())
    };

    let info = with_memory(&mem, |memory| load_elf(memory, &bytes, &map))?
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    info_to_dict(py, &info)
}

/// Build the Linux argc/argv/envp/auxv stack; returns the initial SP.
#[pyfunction(name = "setup_stack")]
#[pyo3(signature = (mem, info, args=None, env=None))]
fn py_setup_stack(
    mem: Bound<'_, PyAny>,
    info: Bound<'_, PyDict>,
    args: Option<Bound<'_, PyList>>,
    env: Option<Bound<'_, PyList>>,
) -> PyResult<u64> {
    let info = dict_to_info(&info)?;
    let args_v: Vec<Vec<u8>> = match args {
        Some(l) => l
            .iter()
            .map(|x| {
                if let Ok(b) = x.extract::<Vec<u8>>() {
                    Ok(b)
                } else {
                    x.extract::<String>().map(|s| s.into_bytes())
                }
            })
            .collect::<PyResult<_>>()?,
        None => vec![b"program".to_vec()],
    };
    let env_v: Vec<Vec<u8>> = match env {
        Some(l) => l
            .iter()
            .map(|x| {
                if let Ok(b) = x.extract::<Vec<u8>>() {
                    Ok(b)
                } else {
                    x.extract::<String>().map(|s| s.into_bytes())
                }
            })
            .collect::<PyResult<_>>()?,
        None => Vec::new(),
    };
    let arg_refs: Vec<&[u8]> = args_v.iter().map(|a| a.as_slice()).collect();
    let env_refs: Vec<&[u8]> = env_v.iter().map(|e| e.as_slice()).collect();

    with_memory(&mem, |memory| setup_stack(memory, &info, &arg_refs, &env_refs))?
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pymodule]
fn _binb_elf(m: &Bound<'_, PyModule>) -> PyResult<()> {
    memory_api(m.py())?;
    m.add_function(wrap_pyfunction!(py_load_elf, m)?)?;
    m.add_function(wrap_pyfunction!(py_setup_stack, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
