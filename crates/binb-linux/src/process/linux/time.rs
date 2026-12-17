//! Syscall: time(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_time(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    t: u64,
) -> Result<u64, MemoryError> {
    let now = 1_700_000_000u64;
    if t != 0 {
        memory.write_u64(t, now)?;
    }
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::sys_time;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn time_writes() {
        let (_cpu, mut mem, handler) = setup_64();
        assert!(sys_time(&handler, &mut mem, DATA_BASE).unwrap() as i64 > 0);
    }
}
