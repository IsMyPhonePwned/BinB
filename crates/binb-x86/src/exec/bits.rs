//! Bit manipulation: BT*, BSF/BSR/TZCNT/LZCNT/POPCNT, BMI1/BMI2, BSWAP,
//! MOVBE, CRC32.

use iced_x86::{Mnemonic, OpKind};

use super::flags::{parity, set_status};
use super::ops::{mask, sext, sign_bit, Ctx};
use super::R;
use crate::cpu::{reg, CF, ZF};

/// BT BTS BTR BTC
pub(crate) fn bt(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u64;
    let (val, bit, addr) = if x.i.op_kind(0) == OpKind::Memory && x.i.op_kind(1) == OpKind::Register {
        // Bit-string addressing: the signed register offset selects any bit
        // relative to the operand address.
        let off = sext(x.read(1)?, size) as i64;
        let delta = (off >> bits.trailing_zeros()).wrapping_mul(size as i64) as u64;
        let a = x.wrap_addr(x.ea().wrapping_add(delta));
        (x.read_mem(a, size)?, (off as u64) & (bits - 1), Some(a))
    } else {
        (x.read(0)?, x.read(1)? & (bits - 1), None)
    };
    let cf = (val >> bit) & 1 != 0;
    let new = match m {
        Mnemonic::Bt => None,
        Mnemonic::Bts => Some(val | (1 << bit)),
        Mnemonic::Btr => Some(val & !(1 << bit)),
        Mnemonic::Btc => Some(val ^ (1 << bit)),
        _ => unreachable!(),
    };
    if let Some(v) = new {
        match addr {
            Some(a) => x.write_mem(a, v, size)?,
            None => x.write(0, v)?,
        }
    }
    x.c.set_flag(CF, cf);
    Ok(())
}

impl Ctx<'_> {
    #[inline]
    pub(crate) fn wrap_addr(&self, a: u64) -> u64 {
        if self.is64() {
            a
        } else {
            a & 0xFFFF_FFFF
        }
    }
}

/// BSF BSR TZCNT LZCNT POPCNT
pub(crate) fn scan(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u32;
    let src = x.read(1)? & mask(size);
    let m = match m {
        Mnemonic::Tzcnt if !x.c.cpuid.bmi1 => Mnemonic::Bsf,
        Mnemonic::Lzcnt if !x.c.cpuid.lzcnt => Mnemonic::Bsr,
        m => m,
    };
    match m {
        Mnemonic::Bsf | Mnemonic::Bsr => {
            if src == 0 {
                // Destination left unchanged (both Intel and AMD).
                let f = x.c.rflags;
                x.c.rflags = f | ZF;
            } else {
                let r = if m == Mnemonic::Bsf { src.trailing_zeros() } else { 63 - src.leading_zeros() } as u64;
                x.write(0, r)?;
                // CF/OF/SF/AF/PF undefined: Intel computes them from the result.
                set_status(x.c, false, parity(r), false, false, false, false);
            }
        }
        Mnemonic::Tzcnt => {
            let r = if src == 0 { bits } else { src.trailing_zeros() } as u64;
            x.write(0, r)?;
            let f = x.c.rflags & !(CF | ZF);
            x.c.rflags = f | if src == 0 { CF } else { 0 } | if r == 0 { ZF } else { 0 };
        }
        Mnemonic::Lzcnt => {
            let r = if src == 0 { bits } else { src.leading_zeros() - (64 - bits) } as u64;
            x.write(0, r)?;
            let f = x.c.rflags & !(CF | ZF);
            x.c.rflags = f | if src == 0 { CF } else { 0 } | if r == 0 { ZF } else { 0 };
        }
        Mnemonic::Popcnt => {
            x.write(0, src.count_ones() as u64)?;
            set_status(x.c, false, false, false, src == 0, false, false);
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// ANDN BEXTR BLSI BLSMSK BLSR BZHI PDEP PEXT MULX
pub(crate) fn bmi(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let bits = (size * 8) as u64;
    let mk = mask(size);
    let msb = |v: u64| v & sign_bit(size) != 0;
    match m {
        Mnemonic::Andn => {
            let r = !x.read(1)? & x.read(2)? & mk;
            x.write(0, r)?;
            set_status(x.c, false, parity(r), false, r == 0, msb(r), false);
        }
        Mnemonic::Bextr => {
            let src = x.read(1)? & mk;
            let ctl = x.read(2)?;
            let start = ctl & 0xFF;
            let len = (ctl >> 8) & 0xFF;
            let r = if start >= bits {
                0
            } else {
                let v = src >> start;
                if len >= 64 {
                    v
                } else {
                    v & ((1u64 << len) - 1)
                }
            } & mk;
            x.write(0, r)?;
            set_status(x.c, false, parity(r), false, r == 0, false, false);
        }
        Mnemonic::Blsi | Mnemonic::Blsmsk | Mnemonic::Blsr => {
            let src = x.read(1)? & mk;
            let r = match m {
                Mnemonic::Blsi => src & src.wrapping_neg(),
                Mnemonic::Blsmsk => src ^ src.wrapping_sub(1),
                _ => src & src.wrapping_sub(1),
            } & mk;
            x.write(0, r)?;
            let cf = if m == Mnemonic::Blsi { src != 0 } else { src == 0 };
            set_status(x.c, cf, parity(r), false, r == 0, msb(r), false);
        }
        Mnemonic::Bzhi => {
            let src = x.read(1)? & mk;
            let n = x.read(2)? & 0xFF;
            let (r, cf) = if n >= bits { (src, true) } else { (src & ((1u64 << n) - 1), false) };
            x.write(0, r)?;
            set_status(x.c, cf, parity(r), false, r == 0, msb(r), false);
        }
        Mnemonic::Pdep | Mnemonic::Pext => {
            let src = x.read(1)? & mk;
            let msk = x.read(2)? & mk;
            let mut r = 0u64;
            let mut k = 0;
            for b in 0..bits {
                if msk & (1 << b) != 0 {
                    if m == Mnemonic::Pdep {
                        if src & (1 << k) != 0 {
                            r |= 1 << b;
                        }
                    } else if src & (1 << b) != 0 {
                        r |= 1 << k;
                    }
                    k += 1;
                }
            }
            x.write(0, r)?;
        }
        Mnemonic::Mulx => {
            let src = x.read(2)? & mk;
            let rdx = x.c.gpr[reg::RDX] & mk;
            let p = rdx as u128 * src as u128;
            let lo = p as u64 & mk;
            let hi = (p >> bits) as u64 & mk;
            // When both destinations are the same register the high half wins.
            x.write(1, lo)?;
            x.write(0, hi)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

pub(crate) fn bswap(x: &mut Ctx) -> R {
    let r = x.i.op_register(0);
    let v = super::ops::get_reg(x.c, r);
    let out = match r.size() {
        8 => v.swap_bytes(),
        4 => (v as u32).swap_bytes() as u64,
        _ => 0, // BSWAP r16 is undefined; Intel hardware clears the register.
    };
    super::ops::set_reg(x.c, r, out);
    Ok(())
}

pub(crate) fn movbe(x: &mut Ctx) -> R {
    let size = x.size(0);
    let v = x.read(1)?;
    let out = match size {
        2 => (v as u16).swap_bytes() as u64,
        4 => (v as u32).swap_bytes() as u64,
        _ => v.swap_bytes(),
    };
    x.write(0, out)
}

pub(crate) fn crc32(x: &mut Ctx) -> R {
    let src_size = x.size(1);
    let mut crc = x.read(0)? as u32;
    let v = x.read(1)?;
    for k in 0..src_size {
        crc ^= (v >> (8 * k)) as u8 as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
        }
    }
    super::ops::set_reg(x.c, x.i.op_register(0), crc as u64);
    Ok(())
}
