//! Near control transfers.

use iced_x86::{Mnemonic, OpKind};

use super::flags::{cc_of, cond};
use super::ops::{get_reg, mask, Ctx};
use super::R;
use crate::cpu::{reg, ZF};
use crate::exception::Exception;

/// Branch target of operand 0, at the instruction's operand size.
fn target(x: &Ctx) -> R<u64> {
    let i = x.i;
    let t = match i.op_kind(0) {
        OpKind::NearBranch16 => i.near_branch16() as u64,
        OpKind::NearBranch32 => i.near_branch32() as u64,
        OpKind::NearBranch64 => i.near_branch64(),
        OpKind::Register => get_reg(x.c, i.op_register(0)),
        OpKind::Memory => {
            let size = i.memory_size().size();
            if size > x.ptr_size() {
                // m16:32 / m16:64 far pointer
                return Err(Exception::GeneralProtection(0));
            }
            x.read_mem(x.ea(), size)?
        }
        _ => return Err(Exception::GeneralProtection(0)),
    };
    Ok(x.wrap_ip(t))
}

pub(crate) fn jmp(x: &mut Ctx) -> R {
    if matches!(x.i.op_kind(0), OpKind::FarBranch16 | OpKind::FarBranch32) {
        return Err(Exception::GeneralProtection(0));
    }
    x.c.rip = target(x)?;
    Ok(())
}

pub(crate) fn jcc(x: &mut Ctx, m: Mnemonic) -> R {
    if cond(x.c, cc_of(m)) {
        x.c.rip = target(x)?;
    }
    Ok(())
}

/// JCXZ/JECXZ/JRCXZ and LOOP/LOOPE/LOOPNE.
pub(crate) fn loop_(x: &mut Ctx, m: Mnemonic) -> R {
    // The counter width follows the address size (iced encodes it in the
    // mnemonic for JxCXZ and in the code for LOOP).
    use iced_x86::Code as C;
    let width = match x.i.code() {
        C::Jcxz_rel8_16 | C::Jcxz_rel8_32 => 2,
        C::Jecxz_rel8_16 | C::Jecxz_rel8_32 | C::Jecxz_rel8_64 => 4,
        C::Jrcxz_rel8_16 | C::Jrcxz_rel8_64 => 8,
        C::Loop_rel8_16_CX | C::Loop_rel8_32_CX | C::Loope_rel8_16_CX | C::Loope_rel8_32_CX
        | C::Loopne_rel8_16_CX | C::Loopne_rel8_32_CX => 2,
        C::Loop_rel8_16_ECX | C::Loop_rel8_32_ECX | C::Loop_rel8_64_ECX | C::Loope_rel8_16_ECX
        | C::Loope_rel8_32_ECX | C::Loope_rel8_64_ECX | C::Loopne_rel8_16_ECX | C::Loopne_rel8_32_ECX
        | C::Loopne_rel8_64_ECX => 4,
        _ => 8,
    };
    let cx = x.c.gpr[reg::RCX] & mask(width);
    let taken = match m {
        Mnemonic::Jcxz | Mnemonic::Jecxz | Mnemonic::Jrcxz => cx == 0,
        _ => {
            let n = cx.wrapping_sub(1) & mask(width);
            let g = &mut x.c.gpr[reg::RCX];
            *g = match width {
                2 => (*g & !0xFFFF) | n,
                4 => n,
                _ => n,
            };
            match m {
                Mnemonic::Loop => n != 0,
                Mnemonic::Loope => n != 0 && x.c.flag(ZF),
                _ => n != 0 && !x.c.flag(ZF),
            }
        }
    };
    if taken {
        x.c.rip = target(x)?;
    }
    Ok(())
}

pub(crate) fn call(x: &mut Ctx) -> R {
    if matches!(x.i.op_kind(0), OpKind::FarBranch16 | OpKind::FarBranch32) {
        return Err(Exception::GeneralProtection(0));
    }
    let t = target(x)?;
    let size = x.i.stack_pointer_increment().unsigned_abs() as usize;
    let ret = x.c.rip;
    x.push(ret & mask(size), size)?;
    x.c.rip = t;
    Ok(())
}

pub(crate) fn ret(x: &mut Ctx) -> R {
    let extra = if x.i.op_count() > 0 { x.imm(0) & 0xFFFF } else { 0 };
    let size = (x.i.stack_pointer_increment().unsigned_abs() as u64 - extra) as usize;
    let t = x.peek_stack(0, size)?;
    let sp = x.sp().wrapping_add(size as u64 + extra);
    x.set_sp(sp);
    x.c.rip = x.wrap_ip(t);
    Ok(())
}
