//! The `binb_gdb` Python extension — GDB RSP server for BinB machines.

use binb_exec::{LoadOptions, Machine};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyModule};

use crate::run_gdb_server;

fn py_args(args: Option<&Bound<'_, PyList>>, fallback: &str) -> PyResult<Vec<Vec<u8>>> {
    match args {
        None => Ok(vec![fallback.as_bytes().to_vec()]),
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

/// Load ``elf_path`` and serve GDB RSP on ``addr`` (e.g. ``"127.0.0.1:1234"``).
///
/// Blocks until the GDB client disconnects.
#[pyfunction]
#[pyo3(signature = (addr, elf_path, args=None, *, sysroot=None))]
fn serve(
    addr: &str,
    elf_path: &str,
    args: Option<Bound<'_, PyList>>,
    sysroot: Option<String>,
) -> PyResult<()> {
    let bytes = std::fs::read(elf_path)
        .map_err(|e| PyRuntimeError::new_err(format!("read {elf_path}: {e}")))?;
    let mut opts = LoadOptions::default();
    opts.args = py_args(args.as_ref(), elf_path)?;
    if let Some(sr) = sysroot {
        opts = opts.with_sysroot(&sr);
    }
    let mut machine = Machine::from_elf(&bytes, opts)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    run_gdb_server(&mut machine, addr).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pymodule]
fn _binb_gdb(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(serve, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
