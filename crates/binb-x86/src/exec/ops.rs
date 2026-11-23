//! Operand access: registers, effective addresses, immediates, stack.

use binb_mem::Memory;
use iced_x86::{Instruction, OpKind, Register};

use super::R;
use crate::cpu::{sreg, Cpu, Mode};
use crate::exception::Exception;

pub(crate) struct Ctx<'a> {
    pub c: &'a mut Cpu,
    pub m: &'a mut Memory,
    pub i: &'a Instruction,
}

const AL: u32 = Register::AL as u32;
const R15L: u32 = Register::R15L as u32;
const AX: u32 = Register::AX as u32;
const R15W: u32 = Register::R15W as u32;
const EAX: u32 = Register::EAX as u32;
const R15D: u32 = Register::R15D as u32;
const RAX: u32 = Register::RAX as u32;
const R15: u32 = Register::R15 as u32;
const ES: u32 = Register::ES as u32;
const GS: u32 = Register::GS as u32;

/// Index into the GPR file and whether this is a legacy high-byte register.
#[inline]
fn byte_reg(n: u32) -> (usize, bool) {
    let k = n - AL;
    match k {
        0..=3 => (k as usize, false),
        4..=7 => ((k - 4) as usize, true),
        _ => ((k - 4) as usize, false),
    }
}

#[inline]
pub(crate) fn sreg_index(r: Register) -> Option<usize> {
    let n = r as u32;
    if (ES..=GS).contains(&n) {
        Some((n - ES) as usize)
    } else {
        None
    }
}

#[inline]
pub(crate) fn get_reg(c: &Cpu, r: Register) -> u64 {
    let n = r as u32;
    if (RAX..=R15).contains(&n) {
        c.gpr[(n - RAX) as usize]
    } else if (EAX..=R15D).contains(&n) {
        c.gpr[(n - EAX) as usize] & 0xFFFF_FFFF
    } else if (AX..=R15W).contains(&n) {
        c.gpr[(n - AX) as usize] & 0xFFFF
    } else if (AL..=R15L).contains(&n) {
        let (i, hi) = byte_reg(n);
        if hi {
            (c.gpr[i] >> 8) & 0xFF
        } else {
            c.gpr[i] & 0xFF
        }
    } else if (ES..=GS).contains(&n) {
        c.seg[(n - ES) as usize].selector as u64
    } else if r == Register::RIP {
        c.rip
    } else if r == Register::EIP {
        c.rip & 0xFFFF_FFFF
    } else {
        0
    }
}

/// Write a GPR with x86 merge semantics: 32-bit writes zero-extend, 8/16-bit
/// writes preserve the rest of the register.
#[inline]
pub(crate) fn set_reg(c: &mut Cpu, r: Register, v: u64) {
    let n = r as u32;
    if (RAX..=R15).contains(&n) {
        c.gpr[(n - RAX) as usize] = v;
    } else if (EAX..=R15D).contains(&n) {
        c.gpr[(n - EAX) as usize] = v & 0xFFFF_FFFF;
    } else if (AX..=R15W).contains(&n) {
        let g = &mut c.gpr[(n - AX) as usize];
        *g = (*g & !0xFFFF) | (v & 0xFFFF);
    } else if (AL..=R15L).contains(&n) {
        let (i, hi) = byte_reg(n);
        let g = &mut c.gpr[i];
        if hi {
            *g = (*g & !0xFF00) | ((v & 0xFF) << 8);
        } else {
            *g = (*g & !0xFF) | (v & 0xFF);
        }
    } else {
        debug_assert!(false, "set_reg on non-GPR {r:?}");
    }
}

pub(crate) fn is_string_op(i: &Instruction) -> bool {
    (0..i.op_count()).any(|n| {
        matches!(
            i.op_kind(n),
            OpKind::MemorySegSI
                | OpKind::MemorySegESI
                | OpKind::MemorySegRSI
                | OpKind::MemorySegDI
                | OpKind::MemorySegEDI
                | OpKind::MemorySegRDI
                | OpKind::MemoryESDI
                | OpKind::MemoryESEDI
                | OpKind::MemoryESRDI
        )
    })
}

#[inline]
pub(crate) fn mask(size: usize) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

#[inline]
pub(crate) fn sign_bit(size: usize) -> u64 {
    1u64 << (size * 8 - 1)
}

#[inline]
pub(crate) fn sext(v: u64, size: usize) -> u64 {
    match size {
        1 => v as u8 as i8 as i64 as u64,
        2 => v as u16 as i16 as i64 as u64,
        4 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

impl<'a> Ctx<'a> {
    #[inline]
    pub fn is64(&self) -> bool {
        self.c.mode == Mode::Bits64
    }

    /// Base address of a segment as used for linear address computation.
    #[inline]
    pub fn seg_base(&self, seg: Register) -> u64 {
        match seg {
            Register::FS => self.c.seg[sreg::FS].base,
            Register::GS => self.c.seg[sreg::GS].base,
            _ if self.c.mode == Mode::Bits64 => 0,
            _ => sreg_index(seg).map(|s| self.c.seg[s].base).unwrap_or(0),
        }
    }

    /// Linear address of the instruction's explicit memory operand.
    #[inline]
    pub fn ea(&self) -> u64 {
        let i = self.i;
        let base = i.memory_base();
        let mut addr_mask = u64::MAX;
        let mut a;
        if base == Register::RIP {
            a = i.memory_displacement64();
        } else if base == Register::EIP {
            a = i.memory_displacement64() & 0xFFFF_FFFF;
            addr_mask = 0xFFFF_FFFF;
        } else {
            a = i.memory_displacement64();
            if base != Register::None {
                a = a.wrapping_add(get_reg(self.c, base));
                addr_mask = mask(base.size());
            }
            let index = i.memory_index();
            if index != Register::None {
                let v = get_reg(self.c, index);
                a = a.wrapping_add(v.wrapping_mul(i.memory_index_scale() as u64));
                if index.size() >= 2 {
                    addr_mask = mask(index.size());
                }
            }
            if base == Register::None && index == Register::None && self.c.mode == Mode::Bits32 {
                addr_mask = 0xFFFF_FFFF;
            }
        }
        if self.c.mode == Mode::Bits32 {
            addr_mask &= 0xFFFF_FFFF;
        }
        a &= addr_mask;
        a = a.wrapping_add(self.seg_base(i.memory_segment()));
        if self.c.mode == Mode::Bits32 {
            a &= 0xFFFF_FFFF;
        }
        a
    }

    /// Operand size in bytes of operand `n`.
    #[inline]
    pub fn size(&self, n: u32) -> usize {
        match self.i.op_kind(n) {
            OpKind::Register => self.i.op_register(n).size(),
            OpKind::Memory => self.i.memory_size().size(),
            OpKind::Immediate8 | OpKind::Immediate8_2nd => 1,
            OpKind::Immediate16 | OpKind::Immediate8to16 => 2,
            OpKind::Immediate32 | OpKind::Immediate8to32 => 4,
            _ => 8,
        }
    }

    #[inline]
    pub fn imm(&self, n: u32) -> u64 {
        let i = self.i;
        match i.op_kind(n) {
            OpKind::Immediate8 => i.immediate8() as u64,
            OpKind::Immediate8_2nd => i.immediate8_2nd() as u64,
            OpKind::Immediate16 => i.immediate16() as u64,
            OpKind::Immediate32 => i.immediate32() as u64,
            OpKind::Immediate64 => i.immediate64(),
            OpKind::Immediate8to16 => i.immediate8to16() as i64 as u64,
            OpKind::Immediate8to32 => i.immediate8to32() as i64 as u64,
            OpKind::Immediate8to64 => i.immediate8to64() as u64,
            OpKind::Immediate32to64 => i.immediate32to64() as u64,
            _ => 0,
        }
    }

    /// Read operand `n` (GPR, segment register, memory or immediate),
    /// zero-extended (immediates are sign-extended to 64 bits).
    #[inline]
    pub fn read(&self, n: u32) -> R<u64> {
        match self.i.op_kind(n) {
            OpKind::Register => Ok(get_reg(self.c, self.i.op_register(n))),
            OpKind::Memory => {
                let size = self.i.memory_size().size();
                Ok(self.m.read_sized(self.ea(), size.min(8))?)
            }
            _ => Ok(self.imm(n)),
        }
    }

    #[inline]
    pub fn write(&mut self, n: u32, v: u64) -> R {
        match self.i.op_kind(n) {
            OpKind::Register => {
                set_reg(self.c, self.i.op_register(n), v);
                Ok(())
            }
            OpKind::Memory => {
                let size = self.i.memory_size().size().min(8);
                let a = self.ea();
                Ok(self.m.write_sized(a, v, size)?)
            }
            _ => Err(Exception::InvalidOpcode),
        }
    }

    /// Fail with #PF now if operand `n` is memory that is not writable.
    #[inline]
    pub fn check_writable(&self, n: u32) -> R {
        if self.i.op_kind(n) == OpKind::Memory {
            let size = self.i.memory_size().size();
            self.m.check_write(self.ea(), size)?;
        }
        Ok(())
    }

    #[inline]
    pub fn read_mem(&self, addr: u64, size: usize) -> R<u64> {
        Ok(self.m.read_sized(addr, size)?)
    }

    #[inline]
    pub fn write_mem(&mut self, addr: u64, v: u64, size: usize) -> R {
        Ok(self.m.write_sized(addr, v, size)?)
    }

    // ── Stack ───────────────────────────────────────────────────────────

    #[inline]
    pub fn sp(&self) -> u64 {
        self.c.sp()
    }

    #[inline]
    pub fn set_sp(&mut self, v: u64) {
        match self.c.mode {
            Mode::Bits64 => self.c.gpr[4] = v,
            Mode::Bits32 => self.c.gpr[4] = v & 0xFFFF_FFFF,
        }
    }

    #[inline]
    fn stack_addr(&self, sp: u64) -> u64 {
        match self.c.mode {
            Mode::Bits64 => sp,
            Mode::Bits32 => sp.wrapping_add(self.c.seg[sreg::SS].base) & 0xFFFF_FFFF,
        }
    }

    #[inline]
    fn wrap_sp(&self, v: u64) -> u64 {
        match self.c.mode {
            Mode::Bits64 => v,
            Mode::Bits32 => v & 0xFFFF_FFFF,
        }
    }

    /// Push `size` bytes. The store happens before RSP is updated so a fault
    /// leaves RSP untouched.
    #[inline]
    pub fn push(&mut self, v: u64, size: usize) -> R {
        let sp = self.wrap_sp(self.sp().wrapping_sub(size as u64));
        let a = self.stack_addr(sp);
        self.m.write_sized(a, v, size)?;
        self.set_sp(sp);
        Ok(())
    }

    #[inline]
    pub fn pop(&mut self, size: usize) -> R<u64> {
        let sp = self.sp();
        let v = self.m.read_sized(self.stack_addr(sp), size)?;
        self.set_sp(self.wrap_sp(sp.wrapping_add(size as u64)));
        Ok(v)
    }

    /// Read `size` bytes at `RSP + offset` without changing RSP.
    #[inline]
    pub fn peek_stack(&self, offset: u64, size: usize) -> R<u64> {
        let a = self.stack_addr(self.wrap_sp(self.sp().wrapping_add(offset)));
        Ok(self.m.read_sized(a, size)?)
    }

    /// Default stack operand size for near branches and push/pop of
    /// pointer-sized values.
    #[inline]
    pub fn ptr_size(&self) -> usize {
        self.c.mode.ptr_size()
    }

    /// Mask an instruction pointer to the mode's width.
    #[inline]
    pub fn wrap_ip(&self, v: u64) -> u64 {
        match self.c.mode {
            Mode::Bits64 => v,
            Mode::Bits32 => v & 0xFFFF_FFFF,
        }
    }
}
