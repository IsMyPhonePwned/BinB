//! String instructions with REP / REPE / REPNE.

use iced_x86::{Mnemonic, OpKind, Register};

use super::flags;
use super::ops::{mask, set_reg, Ctx};
use super::R;
use crate::cpu::{reg, DF, ZF};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Movs,
    Stos,
    Lods,
    Cmps,
    Scas,
}

fn classify(m: Mnemonic) -> (Kind, usize) {
    use Mnemonic::*;
    match m {
        Movsb => (Kind::Movs, 1),
        Movsw => (Kind::Movs, 2),
        Movsd => (Kind::Movs, 4),
        Movsq => (Kind::Movs, 8),
        Stosb => (Kind::Stos, 1),
        Stosw => (Kind::Stos, 2),
        Stosd => (Kind::Stos, 4),
        Stosq => (Kind::Stos, 8),
        Lodsb => (Kind::Lods, 1),
        Lodsw => (Kind::Lods, 2),
        Lodsd => (Kind::Lods, 4),
        Lodsq => (Kind::Lods, 8),
        Cmpsb => (Kind::Cmps, 1),
        Cmpsw => (Kind::Cmps, 2),
        Cmpsd => (Kind::Cmps, 4),
        Cmpsq => (Kind::Cmps, 8),
        Scasb => (Kind::Scas, 1),
        Scasw => (Kind::Scas, 2),
        Scasd => (Kind::Scas, 4),
        Scasq => (Kind::Scas, 8),
        _ => unreachable!(),
    }
}

fn address_size(x: &Ctx) -> usize {
    for n in 0..x.i.op_count() {
        match x.i.op_kind(n) {
            OpKind::MemorySegSI | OpKind::MemorySegDI | OpKind::MemoryESDI => return 2,
            OpKind::MemorySegESI | OpKind::MemorySegEDI | OpKind::MemoryESEDI => return 4,
            OpKind::MemorySegRSI | OpKind::MemorySegRDI | OpKind::MemoryESRDI => return 8,
            _ => {}
        }
    }
    x.ptr_size()
}

/// Write an index/count register at the given address width.
fn set_width(x: &mut Ctx, r: usize, v: u64, width: usize) {
    let g = &mut x.c.gpr[r];
    *g = match width {
        2 => (*g & !0xFFFF) | (v & 0xFFFF),
        4 => v & 0xFFFF_FFFF,
        _ => v,
    };
}

pub(crate) fn string(x: &mut Ctx, m: Mnemonic) -> R {
    let (kind, esz) = classify(m);
    let asz = address_size(x);
    let am = mask(asz);
    let rep = x.i.has_rep_prefix() || x.i.has_repne_prefix();
    // For CMPS/SCAS, F3 = REPE and F2 = REPNE; for the others both mean REP.
    let repne = x.i.has_repne_prefix();
    let src_base = x.seg_base(x.i.memory_segment());
    let dst_base = x.seg_base(Register::ES);
    let step = if x.c.flag(DF) { (esz as u64).wrapping_neg() } else { esz as u64 };
    let em = mask(esz);
    let linear = |x: &Ctx, base: u64, off: u64| x.wrap_addr(base.wrapping_add(off & am));

    loop {
        if rep && x.c.gpr[reg::RCX] & am == 0 {
            break;
        }
        let si = x.c.gpr[reg::RSI] & am;
        let di = x.c.gpr[reg::RDI] & am;
        match kind {
            Kind::Movs => {
                let v = x.read_mem(linear(x, src_base, si), esz)?;
                x.write_mem(linear(x, dst_base, di), v, esz)?;
                set_width(x, reg::RSI, si.wrapping_add(step), asz);
                set_width(x, reg::RDI, di.wrapping_add(step), asz);
            }
            Kind::Stos => {
                let v = x.c.gpr[reg::RAX] & em;
                x.write_mem(linear(x, dst_base, di), v, esz)?;
                set_width(x, reg::RDI, di.wrapping_add(step), asz);
            }
            Kind::Lods => {
                let v = x.read_mem(linear(x, src_base, si), esz)?;
                let r = match esz {
                    1 => Register::AL,
                    2 => Register::AX,
                    4 => Register::EAX,
                    _ => Register::RAX,
                };
                set_reg(x.c, r, v);
                set_width(x, reg::RSI, si.wrapping_add(step), asz);
            }
            Kind::Cmps => {
                let a = x.read_mem(linear(x, src_base, si), esz)?;
                let b = x.read_mem(linear(x, dst_base, di), esz)?;
                flags::sub(x.c, a, b, false, esz);
                set_width(x, reg::RSI, si.wrapping_add(step), asz);
                set_width(x, reg::RDI, di.wrapping_add(step), asz);
            }
            Kind::Scas => {
                let a = x.c.gpr[reg::RAX] & em;
                let b = x.read_mem(linear(x, dst_base, di), esz)?;
                flags::sub(x.c, a, b, false, esz);
                set_width(x, reg::RDI, di.wrapping_add(step), asz);
            }
        }
        if !rep {
            break;
        }
        let cx = (x.c.gpr[reg::RCX] & am).wrapping_sub(1);
        set_width(x, reg::RCX, cx, asz);
        if matches!(kind, Kind::Cmps | Kind::Scas) {
            let zf = x.c.flag(ZF);
            if repne == zf {
                break;
            }
        }
    }
    Ok(())
}
