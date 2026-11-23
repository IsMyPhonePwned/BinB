//! Shifts and rotates.
//!
//! Follows the Intel SDM pseudocode: the count is masked to 5 bits (6 for
//! 64-bit operands); a masked count of zero leaves flags untouched. Flags the
//! SDM calls undefined are given the values Intel hardware produces where
//! that is well known (OF computed with the count-1 formula, AF cleared).

use iced_x86::Mnemonic;

use super::flags::{parity, set_status};
use super::ops::{mask, sext, sign_bit, Ctx};
use super::R;
use crate::cpu::{AF, CF, OF};

pub(crate) fn shift(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u32;
    let val = x.read(0)? & mask(size);
    let raw = if x.i.op_count() > 1 { x.read(1)? } else { 1 };
    let count = (raw as u32) & if size == 8 { 0x3F } else { 0x1F };
    if count == 0 {
        // Still a read-modify-write: a read-only destination faults.
        x.check_writable(0)?;
        return Ok(());
    }
    let msb = |v: u64| v & sign_bit(size) != 0;
    let cf_in = x.c.flag(CF);
    let (r, cf, of) = match m {
        Mnemonic::Shl | Mnemonic::Sal => {
            let r = if count >= bits { 0 } else { (val << count) & mask(size) };
            let cf = if count <= bits { (val >> (bits - count)) & 1 != 0 } else { false };
            (r, cf, msb(r) ^ cf)
        }
        Mnemonic::Shr => {
            let r = if count >= bits { 0 } else { val >> count };
            let cf = if count <= bits { (val >> (count - 1)) & 1 != 0 } else { false };
            let of = if count == 1 { msb(val) } else { msb(r) ^ (r & (sign_bit(size) >> 1) != 0) };
            (r, cf, of)
        }
        Mnemonic::Sar => {
            let s = sext(val, size) as i64;
            let c = count.min(bits - 1);
            let r = ((s >> c) as u64) & mask(size);
            let cf = if count >= bits { msb(val) } else { (s >> (count - 1)) & 1 != 0 };
            (r, cf, false)
        }
        Mnemonic::Rol => {
            let c = count % bits;
            let r = if c == 0 { val } else { ((val << c) | (val >> (bits - c))) & mask(size) };
            let cf = r & 1 != 0;
            (r, cf, msb(r) ^ cf)
        }
        Mnemonic::Ror => {
            let c = count % bits;
            let r = if c == 0 { val } else { ((val >> c) | (val << (bits - c))) & mask(size) };
            let cf = msb(r);
            (r, cf, msb(r) ^ (r & (sign_bit(size) >> 1) != 0))
        }
        Mnemonic::Rcl => {
            let c = if size <= 2 { count % (bits + 1) } else { count };
            let mut r = val;
            let mut cf = cf_in;
            for _ in 0..c {
                let out = msb(r);
                r = ((r << 1) | cf as u64) & mask(size);
                cf = out;
            }
            (r, cf, msb(r) ^ cf)
        }
        Mnemonic::Rcr => {
            let c = if size <= 2 { count % (bits + 1) } else { count };
            let of = msb(val) ^ cf_in;
            let mut r = val;
            let mut cf = cf_in;
            for _ in 0..c {
                let out = r & 1 != 0;
                r = (r >> 1) | if cf { sign_bit(size) } else { 0 };
                cf = out;
            }
            (r, cf, of)
        }
        _ => unreachable!(),
    };
    x.write(0, r)?;
    match m {
        Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
            // Rotates only affect CF and OF.
            x.c.set_flag(CF, cf);
            x.c.set_flag(OF, of);
        }
        _ => {
            set_status(x.c, cf, parity(r), false, r == 0, msb(r), of);
            let _ = AF;
        }
    }
    Ok(())
}

/// SHLD / SHRD
pub(crate) fn shiftd(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u32;
    let dst = x.read(0)? & mask(size);
    let src = x.read(1)? & mask(size);
    let count = (x.read(2)? as u32) & if size == 8 { 0x3F } else { 0x1F };
    if count == 0 {
        x.check_writable(0)?;
        return Ok(());
    }
    let msb = |v: u64| v & sign_bit(size) != 0;
    let (r, cf) = if m == Mnemonic::Shld {
        if size == 2 {
            // Intel shifts the 48-bit pattern dst:src:dst for counts > 16.
            let pat = (dst as u128) << 32 | (src as u128) << 16 | dst as u128;
            let r = ((pat << count) >> 32) as u64 & 0xFFFF;
            let cf = ((pat << (count - 1)) >> 47) & 1 != 0;
            (r, cf)
        } else {
            let pat = (dst as u128) << bits | src as u128;
            let r = ((pat << count) >> bits) as u64 & mask(size);
            let cf = (dst >> (bits - count)) & 1 != 0;
            (r, cf)
        }
    } else if size == 2 {
        let pat = (dst as u128) << 32 | (src as u128) << 16 | dst as u128;
        let r = (pat >> count) as u64 & 0xFFFF;
        let cf = (pat >> (count - 1)) & 1 != 0;
        (r, cf)
    } else {
        let pat = (src as u128) << bits | dst as u128;
        let r = (pat >> count) as u64 & mask(size);
        let cf = (dst >> (count - 1)) & 1 != 0;
        (r, cf)
    };
    x.write(0, r)?;
    let of = msb(r) != msb(dst);
    set_status(x.c, cf, parity(r), false, r == 0, msb(r), of);
    Ok(())
}

/// SARX SHLX SHRX RORX (BMI2, no flags).
pub(crate) fn bmi2_shift(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u32;
    let val = x.read(1)? & mask(size);
    let count = (x.read(2)? as u32) & (bits - 1);
    let r = match m {
        Mnemonic::Shlx => (val << count) & mask(size),
        Mnemonic::Shrx => val >> count,
        Mnemonic::Sarx => ((sext(val, size) as i64) >> count) as u64 & mask(size),
        Mnemonic::Rorx => {
            if count == 0 {
                val
            } else {
                ((val >> count) | (val << (bits - count))) & mask(size)
            }
        }
        _ => unreachable!(),
    };
    x.write(0, r)
}
