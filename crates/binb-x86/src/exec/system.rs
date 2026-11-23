//! System-level instructions available (or faulting) in user mode.

use iced_x86::Mnemonic;

use super::ops::Ctx;
use super::R;
use crate::cpu::{reg, selectors, sreg, Mode, OF};
use crate::exception::{Event, Exception};

pub(crate) fn syscall(x: &mut Ctx) -> R<Option<Event>> {
    if x.c.mode != Mode::Bits64 {
        return Err(Exception::InvalidOpcode);
    }
    x.c.gpr[reg::RCX] = x.c.rip;
    x.c.gpr[reg::R11] = x.c.rflags & !(1 << 16);
    Ok(Some(Event::Syscall))
}

pub(crate) fn int(x: &mut Ctx) -> R<Option<Event>> {
    match x.imm(0) as u8 {
        3 => Err(Exception::Breakpoint),
        0x80 => Ok(Some(Event::Interrupt(0x80))),
        // All other gates have DPL 0 under Linux.
        v => Err(Exception::GeneralProtection(((v as u16) << 3) | 2)),
    }
}

pub(crate) fn into(x: &mut Ctx) -> R {
    if x.c.flag(OF) {
        return Err(Exception::Overflow);
    }
    Ok(())
}

pub(crate) fn cpuid(x: &mut Ctx) -> R {
    let leaf = x.c.gpr[reg::RAX] as u32;
    let sub = x.c.gpr[reg::RCX] as u32;
    let (a, b, c, d) = x.c.cpuid.query(leaf, sub);
    x.c.gpr[reg::RAX] = a as u64;
    x.c.gpr[reg::RBX] = b as u64;
    x.c.gpr[reg::RCX] = c as u64;
    x.c.gpr[reg::RDX] = d as u64;
    Ok(())
}

pub(crate) fn rdtsc(x: &mut Ctx) -> R {
    // Deterministic: one tick per retired instruction.
    let t = x.c.tsc;
    x.c.gpr[reg::RAX] = t & 0xFFFF_FFFF;
    x.c.gpr[reg::RDX] = t >> 32;
    Ok(())
}

/// Load a data segment register from a selector, using the Linux GDT layout.
pub(crate) fn load_segment(x: &mut Ctx, s: usize, sel: u16) -> R {
    if s == sreg::CS {
        return Err(Exception::InvalidOpcode);
    }
    let index = sel >> 3;
    let ldt = sel & 4 != 0;
    let gp = Err(Exception::GeneralProtection(sel & !3));
    if index == 0 && !ldt {
        if s == sreg::SS && (x.c.mode == Mode::Bits32 || sel & 3 != 3) {
            return gp;
        }
        let keep_base = x.c.mode == Mode::Bits64;
        let seg = &mut x.c.seg[s];
        seg.selector = sel;
        if !keep_base {
            seg.base = 0;
        }
        return Ok(());
    }
    if ldt || sel & 3 != 3 {
        return gp;
    }
    let base = match index {
        // __USER_DS
        5 => 0,
        // __USER32_CS / __USER_CS are readable code segments: fine for data
        // registers, never for SS.
        4 | 6 if s != sreg::SS => 0,
        i if (selectors::TLS_ENTRY_MIN..selectors::TLS_ENTRY_MIN + selectors::TLS_ENTRIES as u16).contains(&i) => {
            let d = x.c.tls[(i - selectors::TLS_ENTRY_MIN) as usize];
            if !d.present {
                return gp;
            }
            d.base as u64
        }
        _ => return gp,
    };
    x.c.seg[s] = crate::cpu::Segment { selector: sel, base };
    Ok(())
}

/// Far transfers and far-pointer loads. Returns `None` if `m` is not one.
pub(crate) fn try_segment(x: &mut Ctx, m: Mnemonic) -> Option<R> {
    use Mnemonic::*;
    Some(match m {
        Lds | Les | Lfs | Lgs | Lss => far_load(x, m),
        Retf | Jmpe | Lar | Lsl | Verr | Verw | Sldt | Str | Arpl => Err(Exception::GeneralProtection(0)),
        Sgdt | Sidt | Smsw => Err(Exception::GeneralProtection(0)),
        _ => return None,
    })
}

fn far_load(x: &mut Ctx, m: Mnemonic) -> R {
    let off_size = x.size(0);
    let a = x.ea();
    let off = x.read_mem(a, off_size)?;
    let sel = x.read_mem(x.wrap_addr(a.wrapping_add(off_size as u64)), 2)? as u16;
    let s = match m {
        Mnemonic::Lds => sreg::DS,
        Mnemonic::Les => sreg::ES,
        Mnemonic::Lfs => sreg::FS,
        Mnemonic::Lgs => sreg::GS,
        _ => sreg::SS,
    };
    load_segment(x, s, sel)?;
    x.write(0, off)
}
