//! Syscall: readv(2)

use binb_mem::{Memory, MemoryError};

use super::read::{self, ReadResult};
use crate::process::SyscallHandler;

pub fn sys_readv(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    iov_addr: u64,
    iovcnt: u64,
    is_32bit: bool,
) -> Result<ReadResult, MemoryError> {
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
        match read::sys_read(handler, memory, fd, iov_base, iov_len)? {
            ReadResult::NeedStdin(n) => return Ok(ReadResult::NeedStdin(n)),
            ReadResult::Bytes(n) => {
                if (n as i64) < 0 {
                    return Ok(ReadResult::Bytes(if total > 0 { total } else { n }));
                }
                total += n;
                if n < iov_len {
                    break;
                }
            }
        }
    }
    Ok(ReadResult::Bytes(total))
}

#[cfg(test)]
mod tests {
    use super::sys_readv;
    use crate::process::linux::read::ReadResult;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn readv_stdin() {
        let (_cpu, mut mem, mut handler) = setup_64();
        handler.stdin_data = b"xy".to_vec();
        mem.write_u64(DATA_BASE, DATA_BASE + 64).unwrap();
        mem.write_u64(DATA_BASE + 8, 2).unwrap();
        match sys_readv(&mut handler, &mut mem, 0, DATA_BASE, 1, false).unwrap() {
            ReadResult::Bytes(n) => assert_eq!(n, 2),
            other => panic!("{other:?}"),
        }
        assert_eq!(mem.read_bytes(DATA_BASE + 64, 2).unwrap().as_slice(), b"xy");
    }
}
