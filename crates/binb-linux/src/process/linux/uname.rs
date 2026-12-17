//! Syscall: uname(2)

use binb_mem::{Memory, MemoryError};

pub fn sys_uname(
    _handler: &crate::process::SyscallHandler,
    memory: &mut Memory,
    buf: u64,
) -> Result<u64, MemoryError> {
    let field_len = 65u64;
    let write_field = |mem: &mut Memory, offset: u64, val: &[u8]| -> Result<(), MemoryError> {
        let dest = buf + offset;
        let write_len = val.len().min(field_len as usize - 1);
        mem.write_bytes(dest, &val[..write_len])?;
        mem.write_u8(dest + write_len as u64, 0)?;
        Ok(())
    };

    write_field(memory, 0, b"Linux")?;
    write_field(memory, field_len, b"binb")?;
    write_field(memory, field_len * 2, b"6.1.0-emu")?;
    write_field(memory, field_len * 3, b"#1 SMP")?;
    write_field(memory, field_len * 4, b"x86_64")?;
    write_field(memory, field_len * 5, b"(none)")?;

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_uname;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn uname_ok() {
        let (_cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_uname(&handler, &mut mem, DATA_BASE).unwrap(), 0);
    }
}
