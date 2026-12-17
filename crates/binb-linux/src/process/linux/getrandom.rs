//! Syscall: getrandom(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_getrandom(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    buf: u64,
    count: u64,
) -> Result<u64, MemoryError> {
    let mut val: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for i in 0..count {
        val = val
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        memory.write_u8(buf + i, (val >> 33) as u8)?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::sys_getrandom;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn getrandom_fills() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_getrandom(&handler, &mut mem, DATA_BASE, 4).unwrap(), 4);
    }
}
