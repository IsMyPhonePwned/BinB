//! Syscall: statx(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_statx(
    handler: &SyscallHandler,
    memory: &mut Memory,
    path: &str,
    buf: u64,
) -> Result<u64, MemoryError> {
    for i in 0..256u64 {
        memory.write_u8(buf + i, 0)?;
    }

    let (size, is_dir) = if let Some(sz) = handler.vfs.file_size(path) {
        (sz, false)
    } else if handler.vfs.is_dir(path) || handler.vfs.exists(path) {
        (4096u64, true)
    } else {
        return Ok((-2i64) as u64);
    };

    let mode: u32 = if is_dir { 0o040755 } else { 0o100644 };

    memory.write_u32(buf, 0x7FF)?;
    memory.write_u32(buf + 4, 4096)?;
    memory.write_u32(buf + 16, if is_dir { 2 } else { 1 })?;
    memory.write_u32(buf + 20, 1000)?;
    memory.write_u32(buf + 24, 1000)?;
    memory.write_u16(buf + 28, mode as u16)?;
    memory.write_u64(buf + 32, 1)?;
    memory.write_u64(buf + 40, size)?;
    memory.write_u64(buf + 48, (size + 511) / 512)?;

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_statx;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn statx_vfs_file() {
        let (_cpu, mut mem, mut handler) = setup_64();
        handler.vfs.add_file("/f", vec![]);
        assert_eq!(sys_statx(&handler, &mut mem, "/f", DATA_BASE).unwrap(), 0);
    }
}
