//! Syscall: fstat(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_fstat(
    handler: &SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    buf: u64,
) -> Result<u64, MemoryError> {
    let size = match fd {
        0 | 1 | 2 => 0u64,
        _ => {
            if let Some(entry) = handler.fd_table.get(fd as u32) {
                entry.data.len() as u64
            } else {
                return Ok((-9i64) as u64);
            }
        }
    };
    handler.write_stat64(memory, buf, size, fd <= 2, false)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_fstat;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn fstat_stdin() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_fstat(&handler, &mut mem, 0, DATA_BASE).unwrap(), 0);
    }
}
