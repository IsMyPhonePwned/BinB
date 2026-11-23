//! Integer arithmetic and logic.

use iced_x86::{Mnemonic, OpKind, Register};

use super::flags::{self, parity, set_status};
use super::ops::{get_reg, mask, set_reg, sext, sign_bit, Ctx};
use super::R;
use crate::cpu::{reg, AF, CF, OF, PF, SF, ZF};
use crate::exception::Exception;

/// ADD OR ADC SBB AND SUB XOR CMP TEST
pub(crate) fn binary(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let a = x.read(0)?;
    let b = x.read(1)? & mask(size);
    let carry = x.c.flag(CF);
    let r = match m {
        Mnemonic::Add => flags::add(x.c, a, b, false, size),
        Mnemonic::Adc => flags::add(x.c, a, b, carry, size),
        Mnemonic::Sub | Mnemonic::Cmp => flags::sub(x.c, a, b, false, size),
        Mnemonic::Sbb => flags::sub(x.c, a, b, carry, size),
        Mnemonic::And | Mnemonic::Test => {
            let r = a & b;
            flags::logic(x.c, r, size);
            r
        }
        Mnemonic::Or => {
            let r = a | b;
            flags::logic(x.c, r, size);
            r
        }
        Mnemonic::Xor => {
            let r = a ^ b;
            flags::logic(x.c, r, size);
            r
        }
        _ => unreachable!(),
    };
    if !matches!(m, Mnemonic::Cmp | Mnemonic::Test) {
        x.write(0, r & mask(size))?;
    }
    Ok(())
}

/// INC DEC NEG NOT
pub(crate) fn unary(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let a = x.read(0)? & mask(size);
    let cf = x.c.flag(CF);
    let r = match m {
        Mnemonic::Inc => {
            let r = flags::add(x.c, a, 1, false, size);
            x.c.set_flag(CF, cf);
            r
        }
        Mnemonic::Dec => {
            let r = flags::sub(x.c, a, 1, false, size);
            x.c.set_flag(CF, cf);
            r
        }
        Mnemonic::Neg => {
            let r = flags::sub(x.c, 0, a, false, size);
            x.c.set_flag(CF, a != 0);
            r
        }
        Mnemonic::Not => !a & mask(size),
        _ => unreachable!(),
    };
    x.write(0, r)
}

/// MUL / IMUL (one, two and three operand forms).
pub(crate) fn mul(x: &mut Ctx, m: Mnemonic) -> R {
    let signed = m == Mnemonic::Imul;
    if x.i.op_count() == 1 {
        let size = x.size(0);
        let src = x.read(0)? & mask(size);
        let a = x.c.gpr[reg::RAX] & mask(size);
        let (lo, hi, overflow) = if signed {
            let p = (sext(a, size) as i64 as i128) * (sext(src, size) as i64 as i128);
            let lo = (p as u64) & mask(size);
            let hi = ((p >> (size * 8)) as u64) & mask(size);
            (lo, hi, p != sext(lo, size) as i64 as i128)
        } else {
            let p = a as u128 * src as u128;
            let lo = (p as u64) & mask(size);
            let hi = ((p >> (size * 8)) as u64) & mask(size);
            (lo, hi, hi != 0)
        };
        match size {
            1 => set_reg(x.c, Register::AX, (hi << 8) | lo),
            2 => {
                set_reg(x.c, Register::AX, lo);
                set_reg(x.c, Register::DX, hi);
            }
            4 => {
                set_reg(x.c, Register::EAX, lo);
                set_reg(x.c, Register::EDX, hi);
            }
            _ => {
                x.c.gpr[reg::RAX] = lo;
                x.c.gpr[reg::RDX] = hi;
            }
        }
        mul_flags(x, lo, size, overflow);
        return Ok(());
    }
    // IMUL r, r/m [, imm]
    let size = x.size(0);
    let (a, b) = if x.i.op_count() == 2 { (x.read(0)?, x.read(1)?) } else { (x.read(1)?, x.read(2)?) };
    let p = (sext(a, size) as i64 as i128) * (sext(b, size) as i64 as i128);
    let lo = (p as u64) & mask(size);
    let overflow = p != sext(lo, size) as i64 as i128;
    mul_flags(x, lo, size, overflow);
    x.write(0, lo)
}

fn mul_flags(x: &mut Ctx, lo: u64, size: usize, overflow: bool) {
    // SF/ZF/AF/PF are architecturally undefined; mirror what recent Intel
    // cores do (SF/ZF/PF from the low half, AF cleared).
    set_status(x.c, overflow, parity(lo), false, lo == 0, lo & sign_bit(size) != 0, overflow);
}

/// DIV / IDIV with #DE on division by zero or quotient overflow.
pub(crate) fn div(x: &mut Ctx, m: Mnemonic) -> R {
    let size = x.size(0);
    let d = x.read(0)? & mask(size);
    if d == 0 {
        return Err(Exception::DivideError);
    }
    let bits = size * 8;
    let (lo, hi) = match size {
        1 => (x.c.gpr[reg::RAX] & 0xFF, (x.c.gpr[reg::RAX] >> 8) & 0xFF),
        _ => (x.c.gpr[reg::RAX] & mask(size), x.c.gpr[reg::RDX] & mask(size)),
    };
    let dividend = ((hi as u128) << bits) | lo as u128;
    let (q, r) = if m == Mnemonic::Div {
        let q = dividend / d as u128;
        if q > mask(size) as u128 {
            return Err(Exception::DivideError);
        }
        (q as u64, (dividend % d as u128) as u64)
    } else {
        // Sign-extend the double-width dividend.
        let sh = 128 - 2 * bits;
        let n = ((dividend << sh) as i128) >> sh;
        let dv = sext(d, size) as i64 as i128;
        if n == i128::MIN && dv == -1 {
            return Err(Exception::DivideError);
        }
        let q = n / dv;
        let r = n % dv;
        let min = -(1i128 << (bits - 1));
        let max = (1i128 << (bits - 1)) - 1;
        if q < min || q > max {
            return Err(Exception::DivideError);
        }
        ((q as u64) & mask(size), (r as u64) & mask(size))
    };
    match size {
        1 => set_reg(x.c, Register::AX, (r << 8) | q),
        2 => {
            set_reg(x.c, Register::AX, q);
            set_reg(x.c, Register::DX, r);
        }
        4 => {
            set_reg(x.c, Register::EAX, q);
            set_reg(x.c, Register::EDX, r);
        }
        _ => {
            x.c.gpr[reg::RAX] = q;
            x.c.gpr[reg::RDX] = r;
        }
    }
    Ok(())
}

pub(crate) fn xadd(x: &mut Ctx) -> R {
    let size = x.size(0);
    let dst = x.read(0)?;
    let src = x.read(1)?;
    x.check_writable(0)?;
    let sum = flags::add(x.c, dst, src, false, size);
    // Register-to-register XADD with the same register yields the sum.
    x.write(1, dst & mask(size))?;
    x.write(0, sum)
}

pub(crate) fn cmpxchg(x: &mut Ctx) -> R {
    let size = x.size(0);
    let dst = x.read(0)? & mask(size);
    let src = x.read(1)?;
    let acc = x.c.gpr[reg::RAX] & mask(size);
    // The destination is always written (with its old value on mismatch),
    // so a read-only destination faults even when the comparison fails.
    x.check_writable(0)?;
    flags::sub(x.c, acc, dst, false, size);
    if acc == dst {
        x.write(0, src)
    } else {
        if x.i.op_kind(0) == OpKind::Memory {
            x.write(0, dst)?;
        }
        let r = match size {
            1 => Register::AL,
            2 => Register::AX,
            4 => Register::EAX,
            _ => Register::RAX,
        };
        set_reg(x.c, r, dst);
        Ok(())
    }
}

pub(crate) fn cmpxchg_wide(x: &mut Ctx) -> R {
    let a = x.ea();
    if x.i.mnemonic() == Mnemonic::Cmpxchg16b {
        if a & 15 != 0 {
            return Err(Exception::GeneralProtection(0));
        }
        let cur = x.m.read_u128(a)?;
        x.m.check_write(a, 16)?;
        let expect = (x.c.gpr[reg::RDX] as u128) << 64 | x.c.gpr[reg::RAX] as u128;
        if cur == expect {
            let new = (x.c.gpr[reg::RCX] as u128) << 64 | x.c.gpr[reg::RBX] as u128;
            x.m.write_u128(a, new)?;
            x.c.set_flag(ZF, true);
        } else {
            x.m.write_u128(a, cur)?;
            x.c.gpr[reg::RAX] = cur as u64;
            x.c.gpr[reg::RDX] = (cur >> 64) as u64;
            x.c.set_flag(ZF, false);
        }
    } else {
        let cur = x.m.read_u64(a)?;
        x.m.check_write(a, 8)?;
        let expect = (x.c.gpr[reg::RDX] & 0xFFFF_FFFF) << 32 | (x.c.gpr[reg::RAX] & 0xFFFF_FFFF);
        if cur == expect {
            let new = (x.c.gpr[reg::RCX] & 0xFFFF_FFFF) << 32 | (x.c.gpr[reg::RBX] & 0xFFFF_FFFF);
            x.m.write_u64(a, new)?;
            x.c.set_flag(ZF, true);
        } else {
            x.m.write_u64(a, cur)?;
            x.c.gpr[reg::RAX] = cur & 0xFFFF_FFFF;
            x.c.gpr[reg::RDX] = cur >> 32;
            x.c.set_flag(ZF, false);
        }
    }
    Ok(())
}

/// DAA DAS AAA AAS AAM AAD (32-bit mode only; iced rejects them in 64-bit).
pub(crate) fn bcd(x: &mut Ctx, m: Mnemonic) -> R {
    let al = get_reg(x.c, Register::AL);
    let ah = get_reg(x.c, Register::AH);
    let cf = x.c.flag(CF);
    let af = x.c.flag(AF);
    match m {
        Mnemonic::Daa | Mnemonic::Das => {
            let mut new_al = al;
            let (mut ncf, mut naf) = (false, false);
            if (al & 0xF) > 9 || af {
                new_al = if m == Mnemonic::Daa { new_al.wrapping_add(6) } else { new_al.wrapping_sub(6) } & 0xFF;
                naf = true;
            }
            if al > 0x99 || cf {
                new_al = if m == Mnemonic::Daa { new_al.wrapping_add(0x60) } else { new_al.wrapping_sub(0x60) } & 0xFF;
                ncf = true;
            }
            set_reg(x.c, Register::AL, new_al);
            // OF is undefined; hardware computes it like an 8-bit add/sub.
            let of = if m == Mnemonic::Daa { !al & new_al & 0x80 != 0 } else { al & !new_al & 0x80 != 0 };
            set_status(x.c, ncf, parity(new_al), naf, new_al == 0, new_al & 0x80 != 0, of);
        }
        Mnemonic::Aaa | Mnemonic::Aas => {
            let ax = get_reg(x.c, Register::AX);
            let adj = (al & 0xF) > 9 || af;
            let new_ax = if adj {
                if m == Mnemonic::Aaa {
                    ax.wrapping_add(0x106)
                } else {
                    ax.wrapping_sub(6).wrapping_sub(0x100)
                }
            } else {
                ax
            };
            set_reg(x.c, Register::AX, new_ax & 0xFF0F);
            let rflags = x.c.rflags & !(CF | AF);
            x.c.rflags = rflags | if adj { CF | AF } else { 0 };
        }
        Mnemonic::Aam => {
            let base = x.imm(0) & 0xFF;
            if base == 0 {
                return Err(Exception::DivideError);
            }
            let new_ah = al / base;
            let new_al = al % base;
            set_reg(x.c, Register::AX, (new_ah << 8) | new_al);
            set_status(x.c, false, parity(new_al), false, new_al == 0, new_al & 0x80 != 0, false);
        }
        Mnemonic::Aad => {
            let base = x.imm(0) & 0xFF;
            let new_al = (al + ah * base) & 0xFF;
            set_reg(x.c, Register::AX, new_al);
            set_status(x.c, false, parity(new_al), false, new_al == 0, new_al & 0x80 != 0, false);
        }
        _ => unreachable!(),
    }
    let _ = (SF, OF, PF);
    Ok(())
}
