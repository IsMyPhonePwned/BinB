//! Shared helpers for ARM64 instruction decoding and execution.

use crate::cpu::{reg, Cpu};

/// Sign-extend `val` from `bits`-wide to 64-bit.
#[inline]
pub(crate) fn sign_extend(val: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    ((val as i64) << shift >> shift) as u64
}

/// Round to nearest integer; ties away from zero (ARM FCVTAS rounding).
#[allow(dead_code)]
pub(crate) fn round_ties_away_f32(x: f32) -> f32 {
    let t = x.trunc();
    let r = x.abs() - t.abs();
    if r > 0.5_f32 || (r == 0.5_f32 && t != 0.0) {
        t + x.signum()
    } else {
        t
    }
}

#[allow(dead_code)]
pub(crate) fn round_ties_away_f64(x: f64) -> f64 {
    let t = x.trunc();
    let r = x.abs() - t.abs();
    if r > 0.5_f64 || (r == 0.5_f64 && t != 0.0) {
        t + x.signum()
    } else {
        t
    }
}

/// Extract bits [hi:lo] from a 32-bit instruction word.
#[inline]
pub(crate) fn bits(insn: u32, hi: u32, lo: u32) -> u32 {
    (insn >> lo) & ((1 << (hi - lo + 1)) - 1)
}

/// Extract a single bit.
#[inline]
pub(crate) fn bit(insn: u32, pos: u32) -> u32 {
    (insn >> pos) & 1
}

/// Read register Xn (X0-X30) or XZR (index 31 reads as 0).
#[inline]
pub(crate) fn read_xreg(cpu: &Cpu, idx: u32) -> u64 {
    if idx == 31 { 0 } else { cpu.x[idx as usize] }
}

/// Read register Wn (W0-W30) or WZR (index 31 reads as 0).
#[inline]
pub(crate) fn read_wreg(cpu: &Cpu, idx: u32) -> u32 {
    if idx == 31 { 0 } else { cpu.x[idx as usize] as u32 }
}

/// Write register Xn (X0-X30). Index 31 = XZR (discard).
#[inline]
pub(crate) fn write_xreg(cpu: &mut Cpu, idx: u32, val: u64) {
    if idx != 31 {
        cpu.x[idx as usize] = val;
    }
}

/// Write register Wn (W0-W30), zero-extending to 64 bits. Index 31 = WZR.
#[inline]
pub(crate) fn write_wreg(cpu: &mut Cpu, idx: u32, val: u32) {
    if idx != 31 {
        cpu.x[idx as usize] = val as u64;
    }
}

/// Read register where index 31 means SP (not ZR).
#[inline]
pub(crate) fn read_sp_or_xreg(cpu: &Cpu, idx: u32) -> u64 {
    cpu.x[if idx == 31 { reg::SP } else { idx as usize }]
}

/// Write register where index 31 means SP (not ZR).
#[inline]
pub(crate) fn write_sp_or_xreg(cpu: &mut Cpu, idx: u32, val: u64) {
    cpu.x[if idx == 31 { reg::SP } else { idx as usize }] = val;
}

/// Read a 128-bit V register (V0–V31).
#[inline]
pub(crate) fn read_vreg(cpu: &Cpu, idx: u32) -> u128 {
    cpu.v[idx as usize]
}

/// Write a 128-bit V register.
#[inline]
pub(crate) fn write_vreg(cpu: &mut Cpu, idx: u32, val: u128) {
    cpu.v[idx as usize] = val;
}

/// Read the low 64 bits of a D register.
#[inline]
pub(crate) fn read_dreg(cpu: &Cpu, idx: u32) -> u64 {
    cpu.v[idx as usize] as u64
}

/// Write a D register (zero-extends to 128 bits).
#[inline]
pub(crate) fn write_dreg(cpu: &mut Cpu, idx: u32, val: u64) {
    cpu.v[idx as usize] = val as u128;
}

/// Read the low 32 bits of an S register.
#[inline]
pub(crate) fn read_sreg(cpu: &Cpu, idx: u32) -> u32 {
    cpu.v[idx as usize] as u32
}

/// Write an S register (zero-extends to 128 bits).
#[inline]
pub(crate) fn write_sreg(cpu: &mut Cpu, idx: u32, val: u32) {
    cpu.v[idx as usize] = val as u128;
}

/// Write an H register (zero-extends to 128 bits).
#[inline]
pub(crate) fn write_hreg(cpu: &mut Cpu, idx: u32, val: u16) {
    cpu.v[idx as usize] = val as u128;
}

/// Write a B register (zero-extends to 128 bits).
#[inline]
pub(crate) fn write_breg(cpu: &mut Cpu, idx: u32, val: u8) {
    cpu.v[idx as usize] = val as u128;
}

/// Evaluate an AArch64 condition code against current NZCV.
pub(crate) fn check_cond(cpu: &Cpu, cond: u32) -> bool {
    let n = cpu.arm64_n();
    let z = cpu.arm64_z();
    let c = cpu.arm64_c();
    let v = cpu.arm64_v();
    let result = match cond >> 1 {
        0 => z,           // EQ / NE
        1 => c,           // CS / CC
        2 => n,           // MI / PL
        3 => v,           // VS / VC
        4 => c && !z,     // HI / LS
        5 => n == v,      // GE / LT
        6 => n == v && !z,// GT / LE
        7 => true,        // AL
        _ => unreachable!(),
    };
    if (cond & 1) != 0 && cond != 0xF {
        !result
    } else {
        result
    }
}

/// Apply a shift operation (LSL, LSR, ASR, ROR) to a 64-bit value.
pub(crate) fn apply_shift_64(val: u64, shift_type: u32, amount: u32) -> u64 {
    if amount == 0 { return val; }
    match shift_type {
        0 => val << amount,                            // LSL
        1 => val >> amount,                            // LSR
        2 => ((val as i64) >> amount) as u64,          // ASR
        3 => val.rotate_right(amount),                 // ROR
        _ => val,
    }
}

/// Apply a shift operation to a 32-bit value.
pub(crate) fn apply_shift_32(val: u32, shift_type: u32, amount: u32) -> u32 {
    if amount == 0 { return val; }
    match shift_type {
        0 => val << amount,
        1 => val >> amount,
        2 => ((val as i32) >> amount) as u32,
        3 => val.rotate_right(amount),
        _ => val,
    }
}

/// Extend a value with ARM64 extend types.
pub(crate) fn extend_reg(val: u64, ext_type: u32, shift: u32) -> u64 {
    let base = match ext_type {
        0 => (val as u8) as u64,               // UXTB
        1 => (val as u16) as u64,              // UXTH
        2 => (val as u32) as u64,              // UXTW
        3 => val,                               // UXTX
        4 => (val as u8 as i8 as i64) as u64,  // SXTB
        5 => (val as u16 as i16 as i64) as u64, // SXTH
        6 => (val as u32 as i32 as i64) as u64, // SXTW
        7 => val,                               // SXTX
        _ => val,
    };
    base << shift
}

/// Decode bitmask immediate for ARM64 logical instructions.
pub(crate) fn decode_bitmask(sf: u32, n: u32, imms: u32, immr: u32) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3F);
    let len = 63 - (combined as u64).leading_zeros();
    if len < 1 { return None; }
    let len = len as u32;

    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    let esize = 1u32 << len;
    let welem: u64 = if s + 1 >= 64 { u64::MAX } else { (1u64 << (s + 1)) - 1 };

    let wmask = if r == 0 {
        welem
    } else {
        let right = welem >> r;
        let mask = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
        let left = (welem << (esize - r)) & mask;
        right | left
    };

    let regsize = if sf != 0 { 64u32 } else { 32u32 };
    let mut result = wmask;
    let mut size = esize;
    while size < regsize {
        result |= result << size;
        size *= 2;
    }

    if sf == 0 {
        result &= 0xFFFF_FFFF;
    }

    Some(result)
}

/// Decode a "move wide" immediate.
#[allow(dead_code)]
pub(crate) fn decode_mov_wide_imm(insn: u32) -> (u32, u64, u32) {
    let hw = bits(insn, 22, 21);
    let imm16 = bits(insn, 20, 5) as u64;
    let rd = bits(insn, 4, 0);
    (rd, imm16 << (hw * 16), hw)
}
