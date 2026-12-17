//! Syscall: writev(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_writev(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    iov_addr: u64,
    iovcnt: u64,
    is_32bit: bool,
) -> Result<u64, MemoryError> {
    let mut total = 0u64;
    let (entry_size, read_ptr): (u64, fn(&Memory, u64) -> Result<u64, MemoryError>) = if is_32bit {
        (8, |m: &Memory, a| Ok(m.read_u32(a).map_err(MemoryError::from)? as u64))
    } else {
        (16, |m: &Memory, a| m.read_u64(a).map_err(MemoryError::from))
    };
    for i in 0..iovcnt {
        let iov_base = read_ptr(memory, iov_addr + i * entry_size)?;
        let iov_len = read_ptr(memory, iov_addr + i * entry_size + entry_size / 2)?;
        if iov_len == 0 {
            continue;
        }
        let ret = super::write::sys_write(handler, memory, fd, iov_base, iov_len)?;
        if (ret as i64) < 0 {
            return Ok(if total > 0 { total } else { ret });
        }
        total += ret;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::sys_writev;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn writev_stdout() {
        let (_cpu, mut mem, mut handler) = setup_64();
        mem.write_bytes(DATA_BASE + 64, b"abc").unwrap();
        mem.write_bytes(DATA_BASE + 80, b"de").unwrap();
        mem.write_u64(DATA_BASE, DATA_BASE + 64).unwrap();
        mem.write_u64(DATA_BASE + 8, 3).unwrap();
        mem.write_u64(DATA_BASE + 16, DATA_BASE + 80).unwrap();
        mem.write_u64(DATA_BASE + 24, 2).unwrap();
        let n = sys_writev(&mut handler, &mut mem, 1, DATA_BASE, 2, false).unwrap();
        assert_eq!(n, 5);
        assert_eq!(&handler.stdout, b"abcde");
    }
}
