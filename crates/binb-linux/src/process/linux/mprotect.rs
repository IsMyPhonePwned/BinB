//! Syscall: mprotect(2)

use binb_mem::{Memory, MemoryError};

use super::common::prot_to_perms;
use crate::process::SyscallHandler;

pub fn sys_mprotect(
    _handler: &SyscallHandler,
    memory: &mut Memory,
    addr: u64,
    len: u64,
    prot: u64,
) -> Result<u64, MemoryError> {
    let perms = prot_to_perms(prot);
    memory.mprotect(addr, len as usize, perms)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_mprotect;
    use crate::process::linux::mmap::sys_mmap;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn mprotect_readonly() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let addr = sys_mmap(&mut handler, &mut mem, 0, 8192, 3, 0x22, -1, 0).unwrap();
        assert_eq!(sys_mprotect(&handler, &mut mem, addr, 4096, 1).unwrap(), 0);
    }
}
