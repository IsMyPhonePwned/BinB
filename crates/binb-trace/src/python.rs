//! The `binb_trace` Python extension — timeless debugger ring buffer.

#![allow(missing_docs)]

use binb_mem::MemAccess;
use pyo3::exceptions::{PyIndexError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyModule};

use crate::{AccessMark, TraceEntry, TraceRecorder, DEFAULT_MAX_ENTRIES};

fn access_from_py(obj: &Bound<'_, PyAny>) -> PyResult<MemAccess> {
    if let Ok(d) = obj.cast::<PyDict>() {
        let addr: u64 = d
            .get_item("addr")?
            .ok_or_else(|| PyValueError::new_err("mem access missing addr"))?
            .extract()?;
        let size: u8 = d
            .get_item("size")?
            .ok_or_else(|| PyValueError::new_err("mem access missing size"))?
            .extract()?;
        let is_write: bool = d
            .get_item("is_write")?
            .map(|v| v.extract())
            .transpose()?
            .unwrap_or(false);
        let data: Option<u64> = d.get_item("data")?.map(|v| v.extract()).transpose()?;
        return Ok(MemAccess {
            addr,
            size,
            is_write,
            data,
        });
    }
    // (addr, size, is_write[, data])
    let t = obj.extract::<(u64, u8, bool)>();
    if let Ok((addr, size, is_write)) = t {
        return Ok(MemAccess {
            addr,
            size,
            is_write,
            data: None,
        });
    }
    let (addr, size, is_write, data): (u64, u8, bool, Option<u64>) = obj.extract()?;
    Ok(MemAccess {
        addr,
        size,
        is_write,
        data,
    })
}

fn entry_to_dict(py: Python<'_>, e: &TraceEntry) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("rip", e.rip)?;
    d.set_item("gpr", e.gpr.to_vec())?;
    d.set_item("rflags", e.rflags)?;
    d.set_item("is_syscall", e.is_syscall)?;
    let accesses = PyList::empty(py);
    for a in &e.mem_accesses {
        let ad = PyDict::new(py);
        ad.set_item("addr", a.addr)?;
        ad.set_item("size", a.size)?;
        ad.set_item("is_write", a.is_write)?;
        ad.set_item("data", a.data)?;
        accesses.append(ad)?;
    }
    d.set_item("mem_accesses", accesses)?;
    Ok(d.unbind())
}

/// Ring-buffer execution trace recorder.
#[pyclass(name = "TraceRecorder", module = "binb_trace")]
struct PyTraceRecorder {
    inner: TraceRecorder,
}

#[pymethods]
impl PyTraceRecorder {
    #[new]
    #[pyo3(signature = (max_entries = None))]
    fn new(max_entries: Option<usize>) -> Self {
        Self {
            inner: TraceRecorder::new(max_entries.unwrap_or(DEFAULT_MAX_ENTRIES)),
        }
    }

    #[getter]
    fn enabled(&self) -> bool {
        self.inner.enabled
    }

    #[setter]
    fn set_enabled(&mut self, v: bool) {
        self.inner.enabled = v;
    }

    #[getter]
    fn max_entries(&self) -> usize {
        self.inner.max_entries
    }

    #[getter]
    fn base_index(&self) -> u64 {
        self.inner.base_index
    }

    #[getter]
    fn total_recorded(&self) -> u64 {
        self.inner.total_recorded
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// Record one instruction (call after it executed).
    ///
    /// ``gpr`` must be a sequence of up to 32 integers (padded with zeros).
    /// ``mem_accesses`` is a list of dicts or ``(addr, size, is_write[, data])``.
    #[pyo3(signature = (rip, gpr, rflags=0, mem_accesses=None, is_syscall=false))]
    fn record(
        &mut self,
        rip: u64,
        gpr: Vec<u64>,
        rflags: u64,
        mem_accesses: Option<Bound<'_, PyList>>,
        is_syscall: bool,
    ) -> PyResult<()> {
        let mut g = [0u64; 32];
        for (i, v) in gpr.into_iter().take(32).enumerate() {
            g[i] = v;
        }
        let mut acc = Vec::new();
        if let Some(list) = mem_accesses {
            for item in list.iter() {
                acc.push(access_from_py(&item)?);
            }
        }
        self.inner.record(rip, &g, rflags, acc, is_syscall);
        Ok(())
    }

    fn clear(&mut self) {
        self.inner.clear();
    }

    fn get(&self, py: Python<'_>, local_index: usize) -> PyResult<Py<PyDict>> {
        let e = self
            .inner
            .get(local_index)
            .ok_or_else(|| PyIndexError::new_err("trace index out of range"))?;
        entry_to_dict(py, e)
    }

    fn get_global(&self, py: Python<'_>, global: u64) -> PyResult<Py<PyDict>> {
        let e = self
            .inner
            .get_global(global)
            .ok_or_else(|| PyIndexError::new_err("global index not in buffer"))?;
        entry_to_dict(py, e)
    }

    fn global_index(&self, local_index: usize) -> u64 {
        self.inner.global_index(local_index)
    }

    fn local_index(&self, global: u64) -> Option<usize> {
        self.inner.local_index(global)
    }

    fn rip_timeline(&self) -> Vec<u64> {
        self.inner.rip_timeline()
    }

    #[pyo3(signature = (target_rip, max_results=64))]
    fn search_by_rip(&self, target_rip: u64, max_results: usize) -> Vec<usize> {
        self.inner.search_by_rip(target_rip, max_results)
    }

    #[pyo3(signature = (addr, size=1, max_results=64))]
    fn search_by_data_addr(&self, addr: u64, size: u64, max_results: usize) -> Vec<usize> {
        self.inner.search_by_data_addr(addr, size, max_results)
    }

    fn next_by_rip(&self, target_rip: u64, start: usize) -> Option<usize> {
        self.inner.next_by_rip(target_rip, start)
    }

    fn prev_by_rip(&self, target_rip: u64, start: usize) -> Option<usize> {
        self.inner.prev_by_rip(target_rip, start)
    }

    fn __repr__(&self) -> String {
        format!(
            "TraceRecorder(len={}, total={}, enabled={})",
            self.inner.len(),
            self.inner.total_recorded,
            self.inner.enabled
        )
    }
}

#[pymodule]
fn _binb_trace(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyTraceRecorder>()?;
    m.add("DEFAULT_MAX_ENTRIES", DEFAULT_MAX_ENTRIES)?;
    m.add("PRIOR_WRITE", AccessMark::PRIOR_WRITE)?;
    m.add("READ", AccessMark::READ)?;
    m.add("WRITE", AccessMark::WRITE)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
