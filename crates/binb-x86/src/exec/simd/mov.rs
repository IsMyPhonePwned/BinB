//! MMX / SSE data movement.

use iced_x86::{Mnemonic, OpKind};

use super::{lane, set_lane, width_mask};
use crate::exec::ops::Ctx;
use crate::exec::R;

pub(super) fn handles(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Movd | Movq | Movdqa | Movdqu | Movaps | Movups | Movapd | Movupd | Movss | Movsd | Movlps | Movhps
            | Movlpd | Movhpd | Movhlps | Movlhps | Movddup | Movshdup | Movsldup | Lddqu | Movntdq | Movntps
            | Movntpd | Movntdqa | Movntq | Movq2dq | Movdq2q | Maskmovdqu | Maskmovq
    )
}

const LO: u128 = u64::MAX as u128;

fn is_reg(x: &Ctx, n: u32) -> bool {
    x.i.op_kind(n) == OpKind::Register
}

fn is_xmm(x: &Ctx, n: u32) -> bool {
    is_reg(x, n) && x.i.op_register(n).is_xmm()
}

fn maskmov(x: &mut Ctx) -> R {
    let n = x.i.op_count();
    let data = x.vread(n - 2)?;
    let sel = x.vread(n - 1)?;
    let width = x.vwidth(n - 1);
    let di = match x.i.op_kind(0) {
        OpKind::MemorySegDI => x.c.gpr[7] & 0xFFFF,
        OpKind::MemorySegEDI => x.c.gpr[7] & 0xFFFF_FFFF,
        _ => x.c.gpr[7],
    };
    let mut addr = di.wrapping_add(x.seg_base(x.i.memory_segment()));
    if !x.is64() {
        addr &= 0xFFFF_FFFF;
    }
    // Check the whole range first so a fault leaves memory untouched.
    for k in 0..width {
        if lane(sel, 1, k) & 0x80 != 0 {
            x.m.check_write(addr.wrapping_add(k as u64), 1)?;
        }
    }
    for k in 0..width {
        if lane(sel, 1, k) & 0x80 != 0 {
            x.write_mem(addr.wrapping_add(k as u64), lane(data, 1, k), 1)?;
        }
    }
    Ok(())
}

pub(super) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    use Mnemonic::*;
    match m {
        Maskmovdqu | Maskmovq => maskmov(x),
        Movd | Movq => {
            let size = if m == Movd { 4 } else { 8 };
            let v = x.vread(1)? & width_mask(size);
            x.vwrite(0, v)
        }
        Movdqa | Movdqu | Movaps | Movups | Movapd | Movupd | Lddqu | Movntdq | Movntps | Movntpd | Movntdqa
        | Movntq | Movdq2q => {
            let v = x.vread(1)?;
            x.vwrite(0, v)
        }
        Movq2dq => {
            let v = x.vread(1)? & LO;
            x.vwrite(0, v)
        }
        Movss | Movsd => {
            let size = if m == Movss { 4 } else { 8 };
            let v = x.vread(1)?;
            if is_xmm(x, 0) && is_xmm(x, 1) {
                let mut d = x.vread(0)?;
                set_lane(&mut d, size, 0, lane(v, size, 0));
                x.vwrite(0, d)
            } else {
                x.vwrite(0, v & width_mask(size))
            }
        }
        Movlps | Movlpd | Movhlps => {
            if is_xmm(x, 0) {
                let mut d = x.vread(0)?;
                let s = x.vread(1)?;
                let lo = if m == Movhlps { s >> 64 } else { s & LO };
                d = (d & !LO) | lo;
                x.vwrite(0, d)
            } else {
                let s = x.vread(1)?;
                x.vwrite(0, s & LO)
            }
        }
        Movhps | Movhpd | Movlhps => {
            if is_xmm(x, 0) {
                let d = x.vread(0)?;
                let s = x.vread(1)?;
                x.vwrite(0, (d & LO) | (s << 64))
            } else {
                let s = x.vread(1)?;
                x.vwrite(0, s >> 64)
            }
        }
        Movddup => {
            let s = x.vread(1)? & LO;
            x.vwrite(0, s | (s << 64))
        }
        Movshdup | Movsldup => {
            let s = x.vread(1)?;
            let off = if m == Movshdup { 1 } else { 0 };
            let mut r = 0u128;
            for k in 0..2 {
                let v = lane(s, 4, 2 * k + off);
                set_lane(&mut r, 4, 2 * k, v);
                set_lane(&mut r, 4, 2 * k + 1, v);
            }
            x.vwrite(0, r)
        }
        _ => unreachable!("{m:?}"),
    }
}
