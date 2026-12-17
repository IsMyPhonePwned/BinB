//! Syscall: stat(2) / lstat(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_stat(
    handler: &SyscallHandler,
    memory: &mut Memory,
    path: &str,
    buf: u64,
) -> Result<u64, MemoryError> {
    if let Some(size) = handler.vfs.file_size(path) {
        handler.write_stat64(memory, buf, size, false, false)?;
        Ok(0)
    } else if handler.vfs.is_dir(path) || handler.vfs.exists(path) {
        handler.write_stat64(memory, buf, 4096, false, true)?;
        Ok(0)
    } else {
        Ok((-2i64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::sys_stat;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn stat_vfs_file() {
        let (_cpu, mut mem, mut handler) = setup_64();
        handler.vfs.add_file("/f", vec![]);
        assert_eq!(sys_stat(&handler, &mut mem, "/f", DATA_BASE).unwrap(), 0);
    }
}
