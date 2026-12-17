//! Syscall: readlink(2) / readlinkat(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_readlink(
    handler: &SyscallHandler,
    memory: &mut Memory,
    path: &str,
    buf: u64,
    bufsiz: u64,
) -> Result<u64, MemoryError> {
    if path == "/proc/self/exe" {
        let target = handler.exe_path.as_bytes();
        let len = (target.len() as u64).min(bufsiz);
        memory.write_bytes(buf, &target[..len as usize])?;
        return Ok(len);
    }
    if let Some(target) = handler.vfs.read_link(path) {
        let target_bytes = target.as_bytes();
        let len = (target_bytes.len() as u64).min(bufsiz);
        memory.write_bytes(buf, &target_bytes[..len as usize])?;
        return Ok(len);
    }
    Ok((-22i64) as u64)
}

#[cfg(test)]
mod tests {
    use super::sys_readlink;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn readlink_proc_self_exe() {
        let (_cpu, mut mem, handler) = setup_64();
        let _ = sys_readlink(&handler, &mut mem, "/proc/self/exe", DATA_BASE, 256).unwrap();
    }
}
