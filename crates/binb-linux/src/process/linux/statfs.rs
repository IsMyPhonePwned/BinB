//! Syscall: statfs(2) / fstatfs(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_statfs(_handler: &crate::process::SyscallHandler, memory: &mut Memory, buf: u64) -> Result<u64, MemoryError> {
    for i in 0..120u64 {
        memory.write_u8(buf + i, 0)?;
    }
    memory.write_u64(buf, 0xEF53)?;
    memory.write_u64(buf + 8, 4096)?;
    memory.write_u64(buf + 16, 1000000)?;
    memory.write_u64(buf + 24, 500000)?;
    memory.write_u64(buf + 32, 500000)?;
    memory.write_u64(buf + 40, 1000000)?;
    memory.write_u64(buf + 48, 500000)?;
    memory.write_u64(buf + 64, 255)?;
    memory.write_u64(buf + 72, 4096)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_statfs;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn statfs_buf() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_statfs(&handler, &mut mem, DATA_BASE).unwrap(), 0);
    }
}
