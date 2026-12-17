//! Syscall: getcwd(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_getcwd(
    handler: &SyscallHandler,
    memory: &mut Memory,
    buf: u64,
    size: u64,
) -> Result<u64, MemoryError> {
    let cwd_bytes = handler.cwd.as_bytes();
    let needed = cwd_bytes.len() as u64 + 1;
    if size < needed {
        return Ok((-34i64) as u64);
    }
    memory.write_bytes(buf, cwd_bytes)?;
    memory.write_u8(buf + cwd_bytes.len() as u64, 0)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::sys_getcwd;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getcwd_root() {
        let (_cpu, mut mem, handler) = setup_64();
        assert!(sys_getcwd(&handler, &mut mem, DATA_BASE, 256).unwrap() as i64 > 0);
    }
}
