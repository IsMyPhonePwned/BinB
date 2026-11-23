//! Data movement, stack and flag-register instructions.

use iced_x86::{Mnemonic, OpKind, Register};

use super::flags::{cc_of, cond};
use super::ops::{get_reg, mask, set_reg, sext, sreg_index, Ctx};
use super::system::load_segment;
use super::R;
use crate::cpu::{reg, Mode, AF, CF, PF, SF, USER_FLAGS, ZF};

pub(crate) fn mov(x: &mut Ctx) -> R {
    // MOV to/from segment registers.
    if x.i.op_kind(0) == OpKind::Register {
        if let Some(s) = sreg_index(x.i.op_register(0)) {
            let sel = x.read(1)? as u16;
            return load_segment(x, s, sel);
        }
    }
    if x.i.op_kind(1) == OpKind::Register {
        if let Some(s) = sreg_index(x.i.op_register(1)) {
            let sel = x.c.seg[s].selector as u64;
            // To a 32/64-bit register the selector is zero-extended.
            return x.write(0, sel);
        }
        let r = x.i.op_register(1);
        if r.is_cr() || r.is_dr() || r.is_tr() {
            return Err(crate::Exception::GeneralProtection(0));
        }
    }
    if x.i.op_kind(0) == OpKind::Register {
        let r = x.i.op_register(0);
        if r.is_cr() || r.is_dr() || r.is_tr() {
            return Err(crate::Exception::GeneralProtection(0));
        }
    }
    let v = x.read(1)?;
    x.write(0, v & mask(x.size(0)))
}

pub(crate) fn movzx(x: &mut Ctx) -> R {
    let v = x.read(1)? & mask(x.size(1));
    x.write(0, v)
}

pub(crate) fn movsx(x: &mut Ctx) -> R {
    let v = sext(x.read(1)?, x.size(1)) & mask(x.size(0));
    x.write(0, v)
}

pub(crate) fn lea(x: &mut Ctx) -> R {
    // LEA computes the offset only (no segment base).
    let i = x.i;
    let mut a = i.memory_displacement64();
    let base = i.memory_base();
    if base == Register::RIP || base == Register::EIP {
        a = i.memory_displacement64();
    } else {
        if base != Register::None {
            a = a.wrapping_add(get_reg(x.c, base));
        }
        let index = i.memory_index();
        if index != Register::None {
            a = a.wrapping_add(get_reg(x.c, index).wrapping_mul(i.memory_index_scale() as u64));
        }
    }
    let dst = i.op_register(0);
    let addr_size = if base != Register::None && base != Register::RIP {
        base.size()
    } else if i.memory_index() != Register::None {
        i.memory_index().size()
    } else if x.is64() {
        8
    } else {
        4
    };
    set_reg(x.c, dst, a & mask(addr_size) & mask(dst.size()));
    Ok(())
}

pub(crate) fn xchg(x: &mut Ctx) -> R {
    let a = x.read(0)?;
    let b = x.read(1)?;
    // Memory operand (if any) is written first so a fault leaves registers.
    if x.i.op_kind(0) == OpKind::Memory {
        x.write(0, b)?;
        x.write(1, a)
    } else {
        x.write(1, a)?;
        x.write(0, b)
    }
}

pub(crate) fn xlat(x: &mut Ctx) -> R {
    let v = x.read_mem(x.ea(), 1)?;
    set_reg(x.c, Register::AL, v);
    Ok(())
}

pub(crate) fn cbw(x: &mut Ctx, m: Mnemonic) -> R {
    let v = x.c.gpr[reg::RAX];
    match m {
        Mnemonic::Cbw => set_reg(x.c, Register::AX, sext(v, 1)),
        Mnemonic::Cwde => set_reg(x.c, Register::EAX, sext(v, 2)),
        _ => x.c.gpr[reg::RAX] = sext(v, 4),
    }
    Ok(())
}

pub(crate) fn cwd(x: &mut Ctx, m: Mnemonic) -> R {
    let v = x.c.gpr[reg::RAX];
    let (size, dst) = match m {
        Mnemonic::Cwd => (2, Register::DX),
        Mnemonic::Cdq => (4, Register::EDX),
        _ => (8, Register::RDX),
    };
    let neg = v & super::ops::sign_bit(size) != 0;
    set_reg(x.c, dst, if neg { u64::MAX } else { 0 });
    Ok(())
}

pub(crate) fn cmov(x: &mut Ctx, m: Mnemonic) -> R {
    // The source is always read (and may fault) even if the move is skipped.
    let v = x.read(1)?;
    if cond(x.c, cc_of(m)) {
        x.write(0, v)
    } else if x.size(0) == 4 {
        // A 32-bit CMOV always zero-extends its destination in 64-bit mode.
        let r = x.i.op_register(0);
        let cur = get_reg(x.c, r);
        set_reg(x.c, r, cur);
        Ok(())
    } else {
        Ok(())
    }
}

pub(crate) fn setcc(x: &mut Ctx, m: Mnemonic) -> R {
    let v = cond(x.c, cc_of(m)) as u64;
    x.write(0, v)
}

/// Operand size of a PUSH/POP from its stack-pointer increment.
fn stack_size(x: &Ctx) -> usize {
    x.i.stack_pointer_increment().unsigned_abs() as usize
}

pub(crate) fn push(x: &mut Ctx) -> R {
    let size = stack_size(x);
    let v = if x.i.op_kind(0) == OpKind::Register {
        if let Some(s) = sreg_index(x.i.op_register(0)) {
            x.c.seg[s].selector as u64
        } else {
            x.read(0)?
        }
    } else if x.i.op_kind(0) == OpKind::Memory {
        x.read_mem(x.ea(), size)?
    } else {
        x.imm(0)
    };
    x.push(v & mask(size), size)
}

pub(crate) fn pop(x: &mut Ctx) -> R {
    let size = stack_size(x);
    let sp = x.sp();
    let v = x.peek_stack(0, size)?;
    if x.i.op_kind(0) == OpKind::Register {
        if let Some(s) = sreg_index(x.i.op_register(0)) {
            load_segment(x, s, v as u16)?;
            x.set_sp(sp.wrapping_add(size as u64));
            return Ok(());
        }
        x.set_sp(sp.wrapping_add(size as u64));
        // POP RSP: the popped value wins over the increment.
        return x.write(0, v);
    }
    // POP to memory: the address is computed with RSP already incremented.
    x.set_sp(sp.wrapping_add(size as u64));
    let a = x.ea();
    if let Err(e) = x.write_mem(a, v, size) {
        x.set_sp(sp);
        return Err(e);
    }
    Ok(())
}

const PUSHA_REGS: [usize; 8] = [reg::RAX, reg::RCX, reg::RDX, reg::RBX, reg::RSP, reg::RBP, reg::RSI, reg::RDI];

pub(crate) fn pusha(x: &mut Ctx) -> R {
    let size = if x.i.mnemonic() == Mnemonic::Pushad { 4 } else { 2 };
    let sp0 = x.sp();
    for &r in &PUSHA_REGS {
        let v = if r == reg::RSP { sp0 } else { x.c.gpr[r] };
        if let Err(e) = x.push(v & mask(size), size) {
            x.set_sp(sp0);
            return Err(e);
        }
    }
    Ok(())
}

pub(crate) fn popa(x: &mut Ctx) -> R {
    let size = if x.i.mnemonic() == Mnemonic::Popad { 4 } else { 2 };
    let mut vals = [0u64; 8];
    for (k, v) in vals.iter_mut().enumerate() {
        *v = x.peek_stack((k * size) as u64, size)?;
    }
    for (k, &r) in PUSHA_REGS.iter().rev().enumerate() {
        if r == reg::RSP {
            continue;
        }
        let dst = if size == 4 { reg32(r) } else { reg16(r) };
        set_reg(x.c, dst, vals[k]);
    }
    let sp = x.sp().wrapping_add(8 * size as u64);
    x.set_sp(sp);
    Ok(())
}

fn reg32(r: usize) -> Register {
    [Register::EAX, Register::ECX, Register::EDX, Register::EBX, Register::ESP, Register::EBP, Register::ESI, Register::EDI][r]
}

fn reg16(r: usize) -> Register {
    [Register::AX, Register::CX, Register::DX, Register::BX, Register::SP, Register::BP, Register::SI, Register::DI][r]
}

pub(crate) fn pushf(x: &mut Ctx) -> R {
    let size = stack_size(x);
    // VM and RF are never visible in the pushed image.
    let v = x.c.rflags & !((1 << 16) | (1 << 17));
    x.push(v & mask(size), size)
}

pub(crate) fn popf(x: &mut Ctx) -> R {
    let size = stack_size(x);
    let v = x.pop(size)?;
    let writable = USER_FLAGS & mask(size);
    x.c.rflags = (x.c.rflags & !writable) | (v & writable) | 2;
    Ok(())
}

pub(crate) fn lahf(x: &mut Ctx) -> R {
    let f = x.c.rflags & (SF | ZF | AF | PF | CF);
    set_reg(x.c, Register::AH, f | 2);
    Ok(())
}

pub(crate) fn sahf(x: &mut Ctx) -> R {
    let ah = get_reg(x.c, Register::AH);
    let m = SF | ZF | AF | PF | CF;
    x.c.rflags = (x.c.rflags & !m) | (ah & m);
    Ok(())
}

pub(crate) fn enter(x: &mut Ctx) -> R {
    let size = stack_size_enter(x);
    let alloc = x.imm(0) & 0xFFFF;
    let level = x.imm(1) & 31;
    let sp0 = x.sp();
    let bp = if size == 8 { x.c.gpr[reg::RBP] } else { x.c.gpr[reg::RBP] & mask(size) };
    let r = (|| -> R {
        x.push(bp, size)?;
        let frame = x.sp();
        if level > 0 {
            let mut b = bp;
            for _ in 1..level {
                b = b.wrapping_sub(size as u64);
                let v = x.read_mem(x.wrap_addr(b), size)?;
                x.push(v, size)?;
            }
            x.push(frame, size)?;
        }
        let new_sp = x.sp().wrapping_sub(alloc);
        // The final stack must be writable.
        x.m.check_write(x.wrap_addr(new_sp), 1).map_err(crate::Exception::from)?;
        set_bp(x, frame, size);
        x.set_sp(new_sp);
        Ok(())
    })();
    if r.is_err() {
        x.set_sp(sp0);
    }
    r
}

fn stack_size_enter(x: &Ctx) -> usize {
    match x.i.code() {
        iced_x86::Code::Enterw_imm16_imm8 => 2,
        _ => x.ptr_size(),
    }
}

fn set_bp(x: &mut Ctx, v: u64, size: usize) {
    let r = match size {
        2 => Register::BP,
        4 => Register::EBP,
        _ => Register::RBP,
    };
    set_reg(x.c, r, v);
}

pub(crate) fn leave(x: &mut Ctx) -> R {
    let size = match x.i.code() {
        iced_x86::Code::Leavew => 2,
        _ => x.ptr_size(),
    };
    let bp = x.c.gpr[reg::RBP];
    let saved_sp = x.c.gpr[reg::RSP];
    x.set_sp(if x.c.mode == Mode::Bits32 { bp & 0xFFFF_FFFF } else { bp });
    match x.pop(size) {
        Ok(v) => {
            set_bp(x, v, size);
            Ok(())
        }
        Err(e) => {
            x.c.gpr[reg::RSP] = saved_sp;
            Err(e)
        }
    }
}
