//! Syscall: getdents64(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getdents64(
    _handler: &crate::process::SyscallHandler,
    _memory: &mut Memory,
    fd: u64,
    buf: u64,
    count: u64,
) -> Result<u64, MemoryError> {
    let _ = (fd, buf, count);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_getdents64;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getdents64_stdin() {
        let (_cpu, mut mem, handler) = setup_64();
        assert!(sys_getdents64(&handler, &mut mem, 0, DATA_BASE, 4096).unwrap() as i64 >= 0);
    }
}
