//! Syscall: munmap(2)

use binb_mem::Memory;

use crate::process::SyscallHandler;

pub fn sys_munmap(_handler: &SyscallHandler, memory: &mut Memory, addr: u64, len: u64) {
    memory.munmap(addr, len as usize);
}

#[cfg(test)]
mod tests {
    use super::sys_munmap;
    use crate::process::linux::mmap::sys_mmap;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn munmap_after_mmap() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let addr = sys_mmap(&mut handler, &mut mem, 0, 4096, 3, 0x22, -1, 0).unwrap();
        sys_munmap(&handler, &mut mem, addr, 4096);
    }
}
