//! Syscall: mremap(2)

use binb_mem::{Memory, MemoryError, Perms};

use crate::process::SyscallHandler;

pub fn sys_mremap(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    old_addr: u64,
    old_size: u64,
    new_size: u64,
    flags: u64,
) -> Result<u64, MemoryError> {
    let mremap_maymove = 1u64;
    let new_len = ((new_size as usize) + 0xFFF) & !0xFFF;

    if new_size <= old_size {
        if new_size < old_size {
            memory.munmap(old_addr + new_size, (old_size - new_size) as usize);
        }
        return Ok(old_addr);
    }

    let old_end = old_addr + old_size;
    let extra = new_size - old_size;
    let can_expand = !(old_end..old_end + extra).any(|a| memory.is_mapped(a & !0xFFF));

    if can_expand {
        memory.mmap(old_end, extra as usize, Perms::RW)?;
        return Ok(old_addr);
    }

    if flags & mremap_maymove != 0 {
        let new_base = handler.next_mmap;
        handler.next_mmap += new_len as u64;
        memory.mmap(new_base, new_len, Perms::RW)?;

        for i in 0..old_size {
            if let Ok(b) = memory.read_u8(old_addr + i) {
                let _ = memory.write_u8(new_base + i, b);
            }
        }

        memory.munmap(old_addr, old_size as usize);
        Ok(new_base)
    } else {
        Ok((-12i64) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::sys_mremap;
    use crate::process::linux::mmap::sys_mmap;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn mremap_grow() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let addr = sys_mmap(&mut handler, &mut mem, 0, 4096, 3, 0x22, -1, 0).unwrap();
        let ret = sys_mremap(&mut handler, &mut mem, addr, 4096, 8192, 0).unwrap();
        assert!(ret as i64 >= 0);
    }
}
