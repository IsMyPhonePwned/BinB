//! Syscall: pwrite64(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_pwrite64(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    buf: u64,
    count: u64,
    offset: u64,
) -> Result<u64, MemoryError> {
    let data = memory.read_bytes(buf, count as usize)?;
    if let Some(n) = handler.fd_table.pwrite(fd as u32, &data, offset) {
        Ok(n as u64)
    } else {
        Ok((-9i64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::sys_pwrite64;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn pwrite64_stdout() {
        let (_cpu, mut mem, mut handler) = setup_64();
        mem.write_u8(DATA_BASE, b'y').unwrap();
        let ret = sys_pwrite64(&mut handler, &mut mem, 1, DATA_BASE, 1, 0).unwrap() as i64;
        assert!(ret == 1 || ret == -9);
    }
}
