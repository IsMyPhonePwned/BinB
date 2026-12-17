//! Syscall: sysinfo(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_sysinfo(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    buf: u64,
) -> Result<u64, MemoryError> {
    for i in 0..112u64 {
        memory.write_u8(buf + i, 0)?;
    }
    memory.write_u64(buf, 3600)?;
    memory.write_u64(buf + 8, 0)?;
    memory.write_u64(buf + 16, 0)?;
    memory.write_u64(buf + 24, 0)?;
    memory.write_u64(buf + 32, 8 * 1024 * 1024 * 1024)?;
    memory.write_u64(buf + 40, 4 * 1024 * 1024 * 1024)?;
    memory.write_u64(buf + 48, 0)?;
    memory.write_u64(buf + 56, 0)?;
    memory.write_u64(buf + 64, 2u64 * 1024 * 1024 * 1024)?;
    memory.write_u64(buf + 72, 2u64 * 1024 * 1024 * 1024)?;
    memory.write_u16(buf + 80, 1)?;
    memory.write_u32(buf + 104, 1)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_sysinfo;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn sysinfo_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_sysinfo(&handler, &mut mem, DATA_BASE).unwrap(), 0);
    }
}
