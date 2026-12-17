//! Syscall: getrlimit(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getrlimit(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    resource: u64,
    rlim: u64,
) -> Result<u64, MemoryError> {
    let infinity: u64 = !0u64;
    let (cur, max) = match resource {
        0 => (1024, 1048576),
        1 => (infinity, infinity),
        2 => (infinity, infinity),
        3 => (8 * 1024 * 1024, infinity),
        4 => (0, 0),
        5 => (infinity, infinity),
        6 => (1024, 1048576),
        7 => (1024, 1048576),
        8 => (65536, 65536),
        9 => (infinity, infinity),
        10 => (0, 0),
        11 => (1024, 1024),
        12 => (65536, 65536),
        13 => (0, 0),
        14 => (0, 0),
        15 => (infinity, infinity),
        _ => (infinity, infinity),
    };
    memory.write_u64(rlim, cur)?;
    memory.write_u64(rlim + 8, max)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_getrlimit;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getrlimit_stack() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_getrlimit(&handler, &mut mem, 0, DATA_BASE).unwrap(), 0);
    }
}
