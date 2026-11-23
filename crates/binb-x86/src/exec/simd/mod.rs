//! MMX / SSE / SSE2 / SSE3 / SSSE3 / SSE4.1 / SSE4.2.

mod float;
mod int;
mod mov;
mod pcmpstr;

use iced_x86::{Mnemonic, OpKind, Register};

use super::ops::{get_reg, mask, set_reg, Ctx};
use super::R;
use crate::cpu::MXCSR_MASK;
use crate::exception::Exception;

const XMM0: u32 = Register::XMM0 as u32;
const MM0: u32 = Register::MM0 as u32;

// ── Lanes ───────────────────────────────────────────────────────────────────

#[inline]
pub(crate) fn lane(v: u128, size: usize, k: usize) -> u64 {
    ((v >> (k * size * 8)) as u64) & mask(size)
}

#[inline]
pub(crate) fn set_lane(v: &mut u128, size: usize, k: usize, val: u64) {
    let sh = k * size * 8;
    let m = (mask(size) as u128) << sh;
    *v = (*v & !m) | (((val & mask(size)) as u128) << sh);
}

#[inline]
pub(crate) fn map2(a: u128, b: u128, size: usize, width: usize, f: impl Fn(u64, u64) -> u64) -> u128 {
    let mut r = 0u128;
    for k in 0..width / size {
        set_lane(&mut r, size, k, f(lane(a, size, k), lane(b, size, k)));
    }
    r
}

#[inline]
pub(crate) fn map1(a: u128, size: usize, width: usize, f: impl Fn(u64) -> u64) -> u128 {
    let mut r = 0u128;
    for k in 0..width / size {
        set_lane(&mut r, size, k, f(lane(a, size, k)));
    }
    r
}

#[inline]
pub(crate) fn width_mask(width: usize) -> u128 {
    if width >= 16 {
        u128::MAX
    } else {
        (1u128 << (width * 8)) - 1
    }
}

// ── Operand access ──────────────────────────────────────────────────────────

/// Legacy-SSE instructions whose 16-byte memory operand may be unaligned.
fn unaligned_ok(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Movups
            | Movupd
            | Movdqu
            | Lddqu
            | Pcmpestri
            | Pcmpestri64
            | Pcmpestrm
            | Pcmpestrm64
            | Pcmpistri
            | Pcmpistrm
            | Maskmovdqu
    )
}

impl Ctx<'_> {
    /// Address of a vector memory operand, enforcing 16-byte alignment where
    /// the architecture requires it.
    #[inline]
    pub(crate) fn vaddr(&self) -> R<u64> {
        let a = self.ea();
        if self.i.memory_size().size() == 16 && a & 15 != 0 && !unaligned_ok(self.i.mnemonic()) {
            return Err(Exception::GeneralProtection(0));
        }
        Ok(a)
    }

    /// Width in bytes of vector operand `n` (16 for XMM, 8 for MMX).
    #[inline]
    pub(crate) fn vwidth(&self, n: u32) -> usize {
        match self.i.op_kind(n) {
            OpKind::Register if self.i.op_register(n).is_mm() => 8,
            OpKind::Register if self.i.op_register(n).is_xmm() => 16,
            OpKind::Register => self.i.op_register(n).size(),
            OpKind::Memory => self.i.memory_size().size(),
            _ => 1,
        }
    }

    /// Read vector operand `n`: XMM, MMX, GPR (zero-extended), memory
    /// (`memory_size` bytes) or immediate.
    #[inline]
    pub(crate) fn vread(&self, n: u32) -> R<u128> {
        match self.i.op_kind(n) {
            OpKind::Register => Ok(read_vreg(self, self.i.op_register(n))),
            OpKind::Memory => {
                let size = self.i.memory_size().size();
                let a = self.vaddr()?;
                let mut b = [0u8; 16];
                self.m.read(a, &mut b[..size.min(16)])?;
                Ok(u128::from_le_bytes(b))
            }
            _ => Ok(self.imm(n) as u128),
        }
    }

    /// Write vector operand `n`. Registers are written in full (XMM: 128 bits,
    /// MMX: 64 bits, GPR: merge rules); memory gets `memory_size` bytes.
    #[inline]
    pub(crate) fn vwrite(&mut self, n: u32, v: u128) -> R {
        match self.i.op_kind(n) {
            OpKind::Register => {
                write_vreg(self, self.i.op_register(n), v);
                Ok(())
            }
            OpKind::Memory => {
                let size = self.i.memory_size().size();
                let a = self.vaddr()?;
                self.m.write(a, &v.to_le_bytes()[..size.min(16)])?;
                Ok(())
            }
            _ => Err(Exception::InvalidOpcode),
        }
    }

    /// Commit SIMD floating-point exception flags to MXCSR; raise #XM if any
    /// of them is unmasked (the destination must then not be written).
    #[inline]
    pub(crate) fn mxcsr_commit(&mut self, flags: u32) -> R {
        if flags == 0 {
            return Ok(());
        }
        self.c.mxcsr |= flags & 0x3F;
        let masks = (self.c.mxcsr >> 7) & 0x3F;
        if flags & !masks & 0x3F != 0 {
            return Err(Exception::SimdFp);
        }
        Ok(())
    }
}

#[inline]
pub(crate) fn read_vreg(x: &Ctx, r: Register) -> u128 {
    if r.is_xmm() {
        x.c.xmm[(r as u32 - XMM0) as usize]
    } else if r.is_mm() {
        x.c.x87.regs[(r as u32 - MM0) as usize] as u64 as u128
    } else {
        get_reg(x.c, r) as u128
    }
}

#[inline]
pub(crate) fn write_vreg(x: &mut Ctx, r: Register, v: u128) {
    if r.is_xmm() {
        x.c.xmm[(r as u32 - XMM0) as usize] = v;
    } else if r.is_mm() {
        x.c.x87.regs[(r as u32 - MM0) as usize] = (0xFFFFu128 << 64) | (v as u64 as u128);
    } else {
        set_reg(x.c, r, v as u64);
    }
}

/// Executing any MMX instruction resets TOP and marks all x87 registers valid.
fn mmx_transition(x: &mut Ctx) {
    let uses_mm = (0..x.i.op_count())
        .any(|n| x.i.op_kind(n) == OpKind::Register && x.i.op_register(n).is_mm());
    if uses_mm {
        x.c.x87.top = 0;
        x.c.x87.empty = 0;
    }
}

pub(crate) fn ldmxcsr(x: &mut Ctx) -> R {
    let v = x.read_mem(x.ea(), 4)? as u32;
    if v & !MXCSR_MASK != 0 {
        return Err(Exception::GeneralProtection(0));
    }
    x.c.mxcsr = v;
    Ok(())
}

pub(crate) fn stmxcsr(x: &mut Ctx) -> R {
    let a = x.ea();
    x.write_mem(a, x.c.mxcsr as u64, 4)
}

// ── Dispatch ────────────────────────────────────────────────────────────────

pub(crate) fn handles(m: Mnemonic) -> bool {
    int::handles(m) || float::handles(m) || mov::handles(m) || pcmpstr::handles(m)
}

pub(crate) fn exec(x: &mut Ctx, m: Mnemonic) -> R {
    mmx_transition(x);
    if mov::handles(m) {
        mov::exec(x, m)
    } else if int::handles(m) {
        int::exec(x, m)
    } else if float::handles(m) {
        float::exec(x, m)
    } else {
        pcmpstr::exec(x, m)
    }
}
