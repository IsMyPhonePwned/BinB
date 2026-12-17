//! Syscall: getresgid(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getresgid(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    rgid: u64,
    egid: u64,
    sgid: u64,
) -> Result<u64, MemoryError> {
    memory.write_u32(rgid, 1000)?;
    memory.write_u32(egid, 1000)?;
    memory.write_u32(sgid, 1000)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_getresgid;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getresgid_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(
            sys_getresgid(&handler, &mut mem, DATA_BASE, DATA_BASE + 8, DATA_BASE + 16).unwrap(),
            0
        );
    }
}
