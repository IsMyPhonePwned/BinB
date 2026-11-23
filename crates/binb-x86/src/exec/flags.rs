//! Arithmetic flag computation.

use super::ops::{mask, sign_bit};
use crate::cpu::{Cpu, AF, CF, OF, PF, SF, ZF};

#[inline]
pub(crate) fn parity(v: u64) -> bool {
    (v as u8).count_ones() & 1 == 0
}

/// Replace the six status flags at once.
#[inline]
pub(crate) fn set_status(c: &mut Cpu, cf: bool, pf: bool, af: bool, zf: bool, sf: bool, of: bool) {
    let mut f = c.rflags & !(CF | PF | AF | ZF | SF | OF);
    if cf {
        f |= CF;
    }
    if pf {
        f |= PF;
    }
    if af {
        f |= AF;
    }
    if zf {
        f |= ZF;
    }
    if sf {
        f |= SF;
    }
    if of {
        f |= OF;
    }
    c.rflags = f;
}

/// `a + b + carry`, setting all six status flags.
#[inline]
pub(crate) fn add(c: &mut Cpu, a: u64, b: u64, carry: bool, size: usize) -> u64 {
    let m = mask(size);
    let (a, b) = (a & m, b & m);
    let full = a as u128 + b as u128 + carry as u128;
    let r = (full as u64) & m;
    let cf = full > m as u128;
    let of = (!(a ^ b) & (a ^ r) & sign_bit(size)) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    set_status(c, cf, parity(r), af, r == 0, r & sign_bit(size) != 0, of);
    r
}

/// `a - b - borrow`, setting all six status flags.
#[inline]
pub(crate) fn sub(c: &mut Cpu, a: u64, b: u64, borrow: bool, size: usize) -> u64 {
    let m = mask(size);
    let (a, b) = (a & m, b & m);
    let r = a.wrapping_sub(b).wrapping_sub(borrow as u64) & m;
    let cf = (a as u128) < b as u128 + borrow as u128;
    let of = ((a ^ b) & (a ^ r) & sign_bit(size)) != 0;
    let af = ((a ^ b ^ r) & 0x10) != 0;
    set_status(c, cf, parity(r), af, r == 0, r & sign_bit(size) != 0, of);
    r
}

/// Flags for AND/OR/XOR/TEST: CF=OF=0, AF cleared (architecturally undefined).
#[inline]
pub(crate) fn logic(c: &mut Cpu, r: u64, size: usize) {
    let r = r & mask(size);
    set_status(c, false, parity(r), false, r == 0, r & sign_bit(size) != 0, false);
}

/// Evaluate a condition code (the low 4 bits of a Jcc/SETcc/CMOVcc opcode).
#[inline]
pub(crate) fn cond(c: &Cpu, cc: u8) -> bool {
    let f = c.rflags;
    let cf = f & CF != 0;
    let zf = f & ZF != 0;
    let sf = f & SF != 0;
    let of = f & OF != 0;
    let pf = f & PF != 0;
    let r = match cc >> 1 {
        0 => of,
        1 => cf,
        2 => zf,
        3 => cf || zf,
        4 => sf,
        5 => pf,
        6 => sf != of,
        _ => zf || (sf != of),
    };
    r ^ (cc & 1 != 0)
}

/// Condition code index for a Jcc/SETcc/CMOVcc mnemonic.
pub(crate) fn cc_of(m: iced_x86::Mnemonic) -> u8 {
    use iced_x86::Mnemonic::*;
    match m {
        Jo | Seto | Cmovo => 0,
        Jno | Setno | Cmovno => 1,
        Jb | Setb | Cmovb => 2,
        Jae | Setae | Cmovae => 3,
        Je | Sete | Cmove => 4,
        Jne | Setne | Cmovne => 5,
        Jbe | Setbe | Cmovbe => 6,
        Ja | Seta | Cmova => 7,
        Js | Sets | Cmovs => 8,
        Jns | Setns | Cmovns => 9,
        Jp | Setp | Cmovp => 10,
        Jnp | Setnp | Cmovnp => 11,
        Jl | Setl | Cmovl => 12,
        Jge | Setge | Cmovge => 13,
        Jle | Setle | Cmovle => 14,
        Jg | Setg | Cmovg => 15,
        // x87 FCMOVcc
        Fcmovb => 2,
        Fcmovnb => 3,
        Fcmove => 4,
        Fcmovne => 5,
        Fcmovbe => 6,
        Fcmovnbe => 7,
        Fcmovu => 10,
        Fcmovnu => 11,
        _ => unreachable!("not a conditional mnemonic: {m:?}"),
    }
}
