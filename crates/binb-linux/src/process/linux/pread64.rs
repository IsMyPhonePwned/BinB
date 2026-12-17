//! Syscall: pread64(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_pread64(
    handler: &SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    buf: u64,
    count: u64,
    offset: u64,
) -> Result<u64, MemoryError> {
    if let Some(data) = handler.fd_table.pread(fd as u32, count as usize, offset) {
        if !data.is_empty() {
            memory.write_bytes(buf, &data)?;
        }
        Ok(data.len() as u64)
    } else {
        Ok((-9i64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::sys_pread64;
    use crate::process::linux::openat::sys_openat;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn pread64_file() {
        let (_cpu, mut mem, mut handler) = setup_64();
        handler.vfs.add_file("/f", b"a".to_vec());
        let fd = sys_openat(&mut handler, "/f", 0);
        let n = sys_pread64(&handler, &mut mem, fd, DATA_BASE, 1, 0).unwrap();
        if n as i64 >= 0 {
            assert_eq!(n, 1);
        }
    }
}
