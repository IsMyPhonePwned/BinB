//! Syscall: pipe(2) / pipe2(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_pipe(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    pipefd_addr: u64,
    flags: u32,
) -> Result<u64, MemoryError> {
    let (rfd, wfd) = handler.fd_table.pipe(flags);
    memory.write_u32(pipefd_addr, rfd)?;
    memory.write_u32(pipefd_addr + 4, wfd)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_pipe;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn pipe_and_pipe2() {
        let (_cpu, mut mem, mut handler) = setup_64();
        assert_eq!(sys_pipe(&mut handler, &mut mem, DATA_BASE, 0).unwrap(), 0);
        let r = mem.read_u32(DATA_BASE).unwrap();
        let w = mem.read_u32(DATA_BASE + 4).unwrap();
        assert!(r != w);
        assert_eq!(sys_pipe(&mut handler, &mut mem, DATA_BASE + 8, 0).unwrap(), 0);
    }
}
