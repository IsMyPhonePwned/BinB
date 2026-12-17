//! Syscall: prlimit64(2)

use binb_mem::{Memory, MemoryError};

use super::getrlimit;
use crate::process::SyscallHandler;

pub fn sys_prlimit64(
    handler: &SyscallHandler,
    memory: &mut Memory,
    _pid: u64,
    resource: u64,
    new_rlim: u64,
    old_rlim: u64,
) -> Result<u64, MemoryError> {
    if old_rlim != 0 {
        return getrlimit::sys_getrlimit(handler, memory, resource, old_rlim);
    }
    let _ = new_rlim;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_prlimit64;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn prlimit64_get() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_prlimit64(&handler, &mut mem, 0, 0, 0, DATA_BASE).unwrap(), 0);
    }
}
