//! Syscall: sched_getaffinity(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_sched_getaffinity(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    cpusetsize: u64,
    mask: u64,
) -> Result<u64, MemoryError> {
    let size = (cpusetsize as usize).min(128);
    for i in 0..size {
        memory.write_u8(mask + i as u64, 0)?;
    }
    if size > 0 {
        memory.write_u8(mask, 1)?;
    }
    Ok(size as u64)
}

#[cfg(test)]
mod tests {
    use super::sys_sched_getaffinity;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn sched_getaffinity_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        let ret = sys_sched_getaffinity(&handler, &mut mem, 32, DATA_BASE).unwrap();
        assert!(ret == 0 || ret == 32);
    }
}
