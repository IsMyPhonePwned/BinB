//! Syscall: set_thread_area(2) — i386 TLS

use binb_mem::{Memory, MemoryError};
use binb_x86::cpu::{selectors, TlsDescriptor};
use binb_x86::Cpu;

use crate::process::SyscallHandler;

pub fn sys_set_thread_area(
    _handler: &SyscallHandler,
    cpu: &mut Cpu,
    memory: &mut Memory,
    u_info: u64,
) -> Result<u64, MemoryError> {
    let entry_number = memory.read_u32(u_info)? as i32;
    let base_addr = memory.read_u32(u_info + 4)?;
    let limit = memory.read_u32(u_info + 8).unwrap_or(0xffff_f000);
    // flags word at +12: bit0 seg_32bit, bit8 useable, bit7 seg_not_present, …
    let flags = memory.read_u32(u_info + 12).unwrap_or(0x51);
    let not_present = (flags >> 7) & 1 != 0;

    let idx = if entry_number == -1 {
        // Allocate the first free GDT TLS slot (matches Linux GDT_ENTRY_TLS_MIN).
        let mut found = None;
        for i in 0..selectors::TLS_ENTRIES {
            if !cpu.tls[i].present {
                found = Some(i);
                break;
            }
        }
        let i = found.unwrap_or(0);
        let entry = selectors::TLS_ENTRY_MIN as u32 + i as u32;
        memory.write_u32(u_info, entry)?;
        i
    } else if (selectors::TLS_ENTRY_MIN as i32
        ..selectors::TLS_ENTRY_MIN as i32 + selectors::TLS_ENTRIES as i32)
        .contains(&entry_number)
    {
        (entry_number as u16 - selectors::TLS_ENTRY_MIN) as usize
    } else {
        // Non-TLS GDT indices aren't writable from user mode.
        return Ok(-1i64 as u64); // -EINVAL-ish; musl only uses -1 alloc
    };

    cpu.tls[idx] = TlsDescriptor {
        base: base_addr,
        limit,
        present: !not_present,
    };
    cpu.set_gs_base(base_addr as u64);

    log::debug!(
        "set_thread_area: entry={} base={:#x} → tls[{}] gs_base={:#x}",
        memory.read_u32(u_info).unwrap_or(0),
        base_addr,
        idx,
        cpu.gs_base()
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::sys_set_thread_area;
    use crate::process::linux::test_support::{setup_32, DATA_BASE};
    use binb_x86::cpu::selectors;

    #[test]
    fn set_thread_area_alloc() {
        let (mut cpu, mut mem, handler) = setup_32();
        mem.write_u32(DATA_BASE, (-1i32) as u32).unwrap();
        mem.write_u32(DATA_BASE + 4, 0x1234_5000).unwrap();
        mem.write_u32(DATA_BASE + 8, 0xffff_f000).unwrap();
        mem.write_u32(DATA_BASE + 12, 0x51).unwrap();
        assert_eq!(
            sys_set_thread_area(&handler, &mut cpu, &mut mem, DATA_BASE).unwrap(),
            0
        );
        assert_eq!(mem.read_u32(DATA_BASE).unwrap(), selectors::TLS_ENTRY_MIN as u32);
        assert_eq!(cpu.gs_base(), 0x1234_5000);
        assert!(cpu.tls[0].present);
        assert_eq!(cpu.tls[0].base, 0x1234_5000);
    }
}
