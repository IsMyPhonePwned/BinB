//! The `binb_exec` Python extension — run Linux ELF binaries on BinB.

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyModule, PyType};

use crate::{ExitReason, LoadOptions, Machine, DEFAULT_MAX_INSTRUCTIONS};

fn reason_kind(r: &ExitReason) -> &'static str {
    match r {
        ExitReason::Running => "running",
        ExitReason::Exit(_) => "exit",
        ExitReason::MaxInstructions => "max_instructions",
        ExitReason::NeedsStdin(_) => "needs_stdin",
        ExitReason::Breakpoint => "breakpoint",
    }
}

fn reason_dict(py: Python<'_>, r: ExitReason) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("kind", reason_kind(&r))?;
    match r {
        ExitReason::Exit(code) => d.set_item("code", code)?,
        ExitReason::NeedsStdin(n) => d.set_item("n", n)?,
        _ => {}
    }
    Ok(d.unbind())
}

fn py_args(args: Option<&Bound<'_, PyList>>) -> PyResult<Vec<Vec<u8>>> {
    match args {
        None => Ok(vec![b"program".to_vec()]),
        Some(l) => l
            .iter()
            .map(|x| {
                if let Ok(b) = x.extract::<Vec<u8>>() {
                    Ok(b)
                } else {
                    x.extract::<String>().map(|s| s.into_bytes())
                }
            })
            .collect(),
    }
}

/// A loaded Linux ELF process ready to step/run.
#[pyclass(name = "Machine", module = "binb_exec", unsendable)]
struct PyMachine {
    inner: Machine,
}

#[pymethods]
impl PyMachine {
    /// Load from raw ELF bytes.
    #[classmethod]
    #[pyo3(signature = (elf_bytes, args=None, *, sysroot=None, max_instructions=None, trace_syscalls=false))]
    fn from_bytes(
        _cls: &Bound<'_, PyType>,
        elf_bytes: Bound<'_, PyBytes>,
        args: Option<Bound<'_, PyList>>,
        sysroot: Option<String>,
        max_instructions: Option<u64>,
        trace_syscalls: bool,
    ) -> PyResult<Self> {
        let mut opts = LoadOptions::default();
        opts.args = py_args(args.as_ref())?;
        opts.trace_syscalls = trace_syscalls;
        opts.max_instructions = max_instructions.unwrap_or(DEFAULT_MAX_INSTRUCTIONS);
        if let Some(sr) = sysroot {
            opts = opts.with_sysroot(&sr);
        }
        let inner = Machine::from_elf(elf_bytes.as_bytes(), opts)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Load from a host filesystem path.
    #[classmethod]
    #[pyo3(signature = (path, args=None, *, sysroot=None, max_instructions=None, trace_syscalls=false))]
    fn from_path(
        cls: &Bound<'_, PyType>,
        py: Python<'_>,
        path: &str,
        args: Option<Bound<'_, PyList>>,
        sysroot: Option<String>,
        max_instructions: Option<u64>,
        trace_syscalls: bool,
    ) -> PyResult<Self> {
        let bytes = std::fs::read(path)
            .map_err(|e| PyRuntimeError::new_err(format!("read {path}: {e}")))?;
        let py_bytes = PyBytes::new(py, &bytes);
        Self::from_bytes(
            cls,
            py_bytes,
            args,
            sysroot,
            max_instructions,
            trace_syscalls,
        )
    }

    /// Run until exit / budget / stdin / breakpoint.
    fn run(&mut self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let r = self
            .inner
            .run()
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        reason_dict(py, r)
    }

    /// Execute one instruction (and handle a syscall if it traps).
    fn step(&mut self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let r = self
            .inner
            .step()
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        reason_dict(py, r)
    }

    /// Bytes written to guest stdout (fd 1).
    #[getter]
    fn stdout(&self, py: Python<'_>) -> Py<PyBytes> {
        PyBytes::new(py, &self.inner.stdout()).unbind()
    }

    /// Bytes written to guest stderr (fd 2).
    #[getter]
    fn stderr(&self, py: Python<'_>) -> Py<PyBytes> {
        PyBytes::new(py, &self.inner.stderr()).unbind()
    }

    #[getter]
    fn max_instructions(&self) -> u64 {
        self.inner.max_instructions
    }

    #[setter]
    fn set_max_instructions(&mut self, v: u64) {
        self.inner.max_instructions = v;
    }

    /// Number of in-VM processes.
    fn process_count(&self) -> usize {
        self.inner.process_count()
    }

    /// Number of threads in the current process.
    fn thread_count(&self) -> usize {
        self.inner.thread_count()
    }

    /// Guest architecture: ``"x86_64"`` / ``"i386"`` / ``"arm64"``.
    #[getter]
    fn arch(&self) -> &'static str {
        match self.inner.info().arch {
            binb_elf::ElfArch::X86_64 => "x86_64",
            binb_elf::ElfArch::I386 => "i386",
            binb_elf::ElfArch::Arm64 => "arm64",
        }
    }

    /// Current program counter.
    #[getter]
    fn pc(&self) -> u64 {
        self.inner.guest().pc()
    }

    fn add_breakpoint(&mut self, addr: u64) -> bool {
        self.inner.add_breakpoint(addr)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> bool {
        self.inner.remove_breakpoint(addr)
    }

    fn feed_stdin(&mut self, data: Bound<'_, PyBytes>) -> PyResult<()> {
        self.inner.linux_mut().stdin_data.extend_from_slice(data.as_bytes());
        Ok(())
    }

    fn __repr__(&self) -> String {
        format!(
            "Machine(arch={:?}, pc={:#x}, procs={}, threads={})",
            self.arch(),
            self.pc(),
            self.process_count(),
            self.thread_count()
        )
    }
}

#[pymodule]
fn _binb_exec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyMachine>()?;
    m.add("DEFAULT_MAX_INSTRUCTIONS", DEFAULT_MAX_INSTRUCTIONS)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
