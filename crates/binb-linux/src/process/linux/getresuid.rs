//! Syscall: getresuid(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getresuid(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    ruid: u64,
    euid: u64,
    suid: u64,
) -> Result<u64, MemoryError> {
    memory.write_u32(ruid, 1000)?;
    memory.write_u32(euid, 1000)?;
    memory.write_u32(suid, 1000)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_getresuid;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getresuid_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(
            sys_getresuid(&handler, &mut mem, DATA_BASE, DATA_BASE + 8, DATA_BASE + 16).unwrap(),
            0
        );
    }
}
