//! Syscall: clock_getres(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_clock_getres(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    _clockid: u64,
    res: u64,
) -> Result<u64, MemoryError> {
    if res != 0 {
        memory.write_u64(res, 0)?;
        memory.write_u64(res + 8, 1)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_clock_getres;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn clock_getres_realtime() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_clock_getres(&handler, &mut mem, 0, DATA_BASE).unwrap(), 0);
    }
}
