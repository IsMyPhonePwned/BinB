//! Syscall: arch_prctl(2)
//!
//! Handles FS/GS base (0x1001–0x1004) and CET (0x3001–0x3005).
//! CET is emulated as disabled: we return success and write 0 where the kernel would write status.

use binb_x86::Cpu;
use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

// CET arch_prctl subcommands (x86-64)
const ARCH_CET_STATUS: u64 = 0x3001;
const ARCH_CET_DISABLE: u64 = 0x3002;
const ARCH_CET_LOCK: u64 = 0x3003;
const ARCH_CET_ALLOC: u64 = 0x3004;
const ARCH_CET_LEGACY_BITMAP: u64 = 0x3005;

pub fn sys_arch_prctl(
    _handler: &SyscallHandler,
    cpu: &mut Cpu,
    memory: &mut Memory,
    code: u64,
    addr: u64,
) -> Result<u64, MemoryError> {
    match code {
        // FS/GS base (existing)
        0x1001 => {
            cpu.set_gs_base(addr);
            Ok(0)
        }
        0x1002 => {
            cpu.set_fs_base(addr);
            Ok(0)
        }
        0x1003 => {
            memory.write_u64(addr, cpu.fs_base())?;
            Ok(0)
        }
        0x1004 => {
            memory.write_u64(addr, cpu.gs_base())?;
            Ok(0)
        }

        // CET: emulate as disabled so glibc/startup proceeds without CET
        ARCH_CET_STATUS => {
            // Kernel writes: addr[0] = CET feature bitmap, addr[1] = shstk base, addr[2] = shstk size.
            // We write 0 (CET disabled) so the program does not use CET.
            memory.write_u64(addr, 0)?;
            memory.write_u64(addr.wrapping_add(8), 0)?;
            memory.write_u64(addr.wrapping_add(16), 0)?;
            Ok(0)
        }
        ARCH_CET_DISABLE => Ok(0),
        ARCH_CET_LOCK => Ok(0),
        ARCH_CET_ALLOC => Ok(0),
        ARCH_CET_LEGACY_BITMAP => Ok(0),

        _ => Ok((-22i64) as u64),
    }
}

#[cfg(test)]
mod tests {
    use super::sys_arch_prctl;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn arch_prctl_set_fs_and_cet() {
        let (mut cpu, mut mem, handler) = setup_64();
        assert_eq!(sys_arch_prctl(&handler, &mut cpu, &mut mem, 0x1002, DATA_BASE).unwrap(), 0);
        assert_eq!(sys_arch_prctl(&handler, &mut cpu, &mut mem, 0x3001, DATA_BASE).unwrap(), 0);
        assert_eq!(mem.read_u64(DATA_BASE).unwrap(), 0);
    }
}
