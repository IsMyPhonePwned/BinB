//! Syscall: read(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

/// Result of a read syscall: either bytes read, or signal that the host should provide stdin.
#[derive(Debug)]
pub enum ReadResult {
    Bytes(u64),
    NeedStdin(usize),
}

pub fn sys_read(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    fd: u64,
    buf: u64,
    count: u64,
) -> Result<ReadResult, MemoryError> {
    let target = handler.resolve_stdio_fd(fd);
    if target == 0 {
        // First try the pre-loaded stdin buffer (from --stdin_file or set_stdin)
        let available = handler.stdin_data.len() - handler.stdin_pos;
        if available > 0 {
            let to_read = (count as usize).min(available);
            let data = handler.stdin_data[handler.stdin_pos..handler.stdin_pos + to_read].to_vec();
            memory.write_bytes(buf, &data)?;
            handler.stdin_pos += to_read;
            return Ok(ReadResult::Bytes(to_read as u64));
        }
        // No pre-loaded data — try the live stdin source (e.g. host terminal)
        if let Some(ref mut source) = handler.stdin_source {
            let data = source(count as usize);
            if !data.is_empty() {
                memory.write_bytes(buf, &data)?;
            }
            return Ok(ReadResult::Bytes(data.len() as u64));
        }
        // No source: signal host to provide input (e.g. web UI prompt, CLI already uses stdin_source)
        return Ok(ReadResult::NeedStdin(count as usize));
    }
    if let Some(data) = handler.fd_table.read(fd as u32, count as usize) {
        if !data.is_empty() {
            memory.write_bytes(buf, &data)?;
        }
        return Ok(ReadResult::Bytes(data.len() as u64));
    }
    Ok(ReadResult::Bytes((-9i64) as u64))
}

#[cfg(test)]
mod tests {
    use super::{sys_read, ReadResult};
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn read_stdin() {
        let (_cpu, mut mem, mut handler) = setup_64();
        handler.stdin_data = b"ab".to_vec();
        match sys_read(&mut handler, &mut mem, 0, DATA_BASE, 2).unwrap() {
            ReadResult::Bytes(n) => assert_eq!(n, 2),
            other => panic!("{other:?}"),
        }
        assert_eq!(mem.read_bytes(DATA_BASE, 2).unwrap().as_slice(), b"ab");
    }
}
