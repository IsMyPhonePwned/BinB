//! Syscall: mmap(2)

use binb_mem::{Memory, MemoryError};

use super::common::prot_to_perms;
use crate::process::SyscallHandler;

pub fn sys_mmap(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i64,
    offset: u64,
) -> Result<u64, MemoryError> {
    let map_anonymous = 0x20u64;
    let map_fixed = 0x10u64;

    let perms = prot_to_perms(prot);
    let length = ((len as usize) + 0xFFF) & !0xFFF;
    if length == 0 {
        return Ok((-22i64) as u64);
    }

    let base = if flags & map_fixed != 0 && addr != 0 {
        addr & !0xFFF
    } else if addr != 0 && !memory.is_mapped(addr) {
        addr & !0xFFF
    } else {
        let base = handler.next_mmap;
        handler.next_mmap += length as u64;
        base
    };

    memory.mmap(base, length, binb_mem::Perms::RWX)?;

    if flags & map_anonymous == 0 && fd >= 0 {
        if let Some(data) = handler.fd_table.get_data_at(fd as u32, offset, len as usize) {
            // Use write_bytes (not unchecked) so trace / access logs see file-backed fills as W.
            memory.write_bytes(base, &data)?;
            log::debug!("mmap: file-backed fd={} offset={:#x} len={} -> {:#x}", fd, offset, data.len(), base);
        }
    }

    memory.mprotect(base, length, perms)?;
    let label = if flags & map_anonymous != 0 || fd < 0 {
        "mapped".to_string()
    } else if let Some(path) = handler.fd_table.get_path(fd as u32) {
        path.rsplit('/').next().unwrap_or(&path).to_string()
    } else {
        "mapped".to_string()
    };
    handler.push_region(base, base + length as u64, &label);
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::sys_mmap;
    use crate::process::linux::munmap::sys_munmap;
    use crate::process::linux::test_support::setup_64;

    #[test]
    fn mmap_anonymous() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let addr = sys_mmap(&mut handler, &mut mem, 0, 4096, 3, 0x22, -1, 0).unwrap();
        assert!(addr != 0 && addr != u64::MAX);
        sys_munmap(&handler, &mut mem, addr, 4096);
    }

    #[test]
    fn mmap_fixed_zeroes_region() {
        let (_cpu, mut mem, mut handler) = setup_64();
        let addr = sys_mmap(&mut handler, &mut mem, 0, 4096, 3, 0x22, -1, 0).unwrap();
        for i in 0..8 {
            mem.write_u8(addr + i, 0xAB).unwrap();
        }
        mem.write_u64(addr + 0x100, 0x7720646e61206465).unwrap();
        const MAP_FIXED: u64 = 0x10;
        const MAP_PRIVATE: u64 = 0x02;
        const MAP_ANONYMOUS: u64 = 0x20;
        let again = sys_mmap(
            &mut handler,
            &mut mem,
            addr,
            4096,
            3,
            MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
        .unwrap();
        assert_eq!(again, addr);
        assert_eq!(mem.read_u64(addr).unwrap(), 0);
        assert_eq!(mem.read_u64(addr + 0x100).unwrap(), 0);
    }
}
