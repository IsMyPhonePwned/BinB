//! Syscall: getrusage(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getrusage(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    _who: i32,
    buf: u64,
) -> Result<u64, MemoryError> {
    for i in 0..144u64 {
        memory.write_u8(buf + i, 0)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_getrusage;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getrusage_self() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_getrusage(&handler, &mut mem, 0, DATA_BASE).unwrap(), 0);
    }
}
