//! Syscall: clock_gettime(2)

use binb_mem::{Memory, MemoryError};

use crate::process::SyscallHandler;

pub fn sys_clock_gettime(
    handler: &mut SyscallHandler,
    memory: &mut Memory,
    clockid: u64,
    tp: u64,
) -> Result<u64, MemoryError> {
    let (sec, nsec) = match clockid {
        0 => (1_700_000_000u64, 0u64),
        1 | 4 => {
            handler.clock_mono_ns += 1_000_000;
            (
                handler.clock_mono_ns / 1_000_000_000,
                handler.clock_mono_ns % 1_000_000_000,
            )
        }
        2 => (0, 10_000_000),
        3 => (0, 10_000_000),
        _ => (1_700_000_000, 0),
    };
    memory.write_u64(tp, sec)?;
    memory.write_u64(tp + 8, nsec)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_clock_gettime;
    use crate::process::linux::test_support::{setup_64, DATA_BASE};

    #[test]
    fn clock_gettime_realtime() {
        let (_cpu, mut mem, mut handler) = setup_64();
        assert_eq!(sys_clock_gettime(&mut handler, &mut mem, 0, DATA_BASE).unwrap(), 0);
    }
}
