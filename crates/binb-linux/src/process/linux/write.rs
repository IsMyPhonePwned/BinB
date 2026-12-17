//! Syscall: write(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_write(
    handler: &mut SyscallHandler,
    memory: &Memory,
    fd: u64,
    buf: u64,
    count: u64,
) -> Result<u64, MemoryError> {
    let data = memory.read_bytes(buf, count as usize)?;
    let target = handler.resolve_stdio_fd(fd);
    match target {
        1 => {
            handler.stdout.extend_from_slice(&data);
            handler.pending_stdout.push(data.to_vec());
            Ok(count)
        }
        2 => {
            handler.stderr.extend_from_slice(&data);
            handler.pending_stderr.push(data.to_vec());
            Ok(count)
        }
        _ => {
            if let Some(n) = handler.fd_table.write(fd as u32, &data) {
                Ok(n as u64)
            } else {
                Ok((-9i64) as u64)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sys_write;
    use crate::process::linux::test_support::{setup_64, write_cstr, DATA_BASE};

    #[test]
    fn write_stdout() {
        let (_cpu, mut mem, mut handler) = setup_64();
        write_cstr(&mut mem, DATA_BASE, "hi");
        let n = sys_write(&mut handler, &mem, 1, DATA_BASE, 2).unwrap();
        assert_eq!(n, 2);
        assert_eq!(&handler.stdout, b"hi");
    }
}
