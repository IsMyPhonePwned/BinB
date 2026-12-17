//! Syscall: gettimeofday(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_gettimeofday(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    tv: u64,
) -> Result<u64, MemoryError> {
    if tv != 0 {
        memory.write_u64(tv, 1_700_000_000)?;
        memory.write_u64(tv + 8, 0)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_gettimeofday;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn gettimeofday_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_gettimeofday(&handler, &mut mem, DATA_BASE).unwrap(), 0);
    }
}
