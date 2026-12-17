//! Syscall: brk(2)

use binb_mem::{Memory, MemoryError, Perms};

use crate::process::SyscallHandler;

pub fn sys_brk(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    addr: u64,
) -> Result<u64, MemoryError> {
    if addr == 0 || addr < handler.brk_start {
        return Ok(handler.brk_addr);
    }
    if addr > handler.brk_addr {
        let start = handler.brk_addr;
        let size = (addr - start) as usize;
        memory.mmap(start, size, Perms::RW)?;
    }
    handler.brk_addr = addr;
    Ok(handler.brk_addr)
}

#[cfg(test)]
mod tests {
    use super::sys_brk;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn brk_query_and_extend() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let cur = sys_brk(&mut handler, &mut mem, 0).unwrap();
        assert!(cur >= 0x10000);
        let new = sys_brk(&mut handler, &mut mem, cur + 4096).unwrap();
        assert_eq!(new, cur + 4096);
        mem.write_u64(cur, 0x1122334455667788).unwrap();
        assert_eq!(mem.read_u64(cur).unwrap(), 0x1122334455667788);
    }
}
