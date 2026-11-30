//! SIMD & Floating-Point data processing.
use crate::cpu::Cpu;
use binb_mem::Memory;
use super::helpers::{
    bit, bits, read_dreg, read_vreg, read_sreg, read_wreg, read_xreg,
    sign_extend, write_dreg, write_vreg, write_sreg, write_wreg, write_xreg,
};
use super::StepOut;

pub(crate) fn exec_simd_fp(cpu: &mut Cpu, _mem: &mut Memory, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    // Vector FP three-same (FADD/FMUL/…) — try before integer three-same.
    if let Some(r) = super::neon_ext::try_vector_fp(cpu, insn, pc) {
        return r;
    }

    // ── Advanced SIMD three same (vector ops) ──
    // 0|Q|U|01110|size|1|Rm|opcode|1|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 24) == 0b01110 && bit(insn, 21) == 1 && bit(insn, 10) == 1 {
        return exec_simd_three_same(cpu, insn, pc);
    }

    // ── Advanced SIMD modified immediate (MOVI, MVNI, etc.) ──
    // 0|Q|op|0111100000|a:b:c|cmode|o2|1|d:e:f:g:h|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 19) == 0b0111100000 && bit(insn, 10) == 1 {
        return exec_simd_modified_imm(cpu, insn, pc);
    }

    // ── Advanced SIMD copy (DUP, INS, SMOV, UMOV) ──
    // 0|Q|op|01110000|imm5|0|imm4|1|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 21) == 0b01110000 && bit(insn, 15) == 0 && bit(insn, 10) == 1 {
        return exec_simd_copy(cpu, insn, pc);
    }

    // ── Advanced SIMD two-reg misc ──
    // 0|Q|U|01110|size|10000|opcode|10|Rn|Rd   (bits[21:17]=10000)
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 24) == 0b01110 && bits(insn, 21, 17) == 0b10000 && bits(insn, 11, 10) == 0b10 {
        return exec_simd_two_reg_misc(cpu, insn, pc);
    }

    // ── Advanced SIMD across lanes ──
    // 0|Q|U|01110|size|11000|opcode|10|Rn|Rd   (bits[21:17]=11000)
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 24) == 0b01110 && bits(insn, 21, 17) == 0b11000 && bits(insn, 11, 10) == 0b10 {
        return exec_simd_across_lanes(cpu, insn, pc);
    }

    // ── Advanced SIMD shift by immediate ──
    // 0|Q|U|011110|immh|immb|opcode|1|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 23) == 0b011110 && bit(insn, 10) == 1 {
        let immh = bits(insn, 22, 19);
        if immh != 0 {
            return exec_simd_shift_imm(cpu, insn, pc);
        }
    }

    // ── Advanced SIMD TBL/TBX ──
    // 0|Q|001110|op2|0|Rm|0|len|op|00|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 29, 24) == 0b001110 && bit(insn, 21) == 0 && bit(insn, 15) == 0 && bits(insn, 11, 10) == 0b00 {
        return exec_simd_tbl(cpu, insn, pc);
    }

    // ── Advanced SIMD permute (ZIP/UZP/TRN) ──
    // 0|Q|001110|size|0|Rm|0|opcode|10|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 29, 24) == 0b001110 && bit(insn, 21) == 0 && bits(insn, 11, 10) == 0b10 {
        return exec_simd_permute(cpu, insn, pc);
    }

    // ── Advanced SIMD EXT ──
    // 0|Q|101110|op2|0|Rm|0|imm4|0|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 29, 24) == 0b101110 && bit(insn, 21) == 0 && bit(insn, 15) == 0 && bit(insn, 10) == 0 {
        return exec_simd_ext(cpu, insn, pc);
    }

    // ── Scalar FP data processing (FMOV, FCVT int↔fp, etc.) ──
    // 0|S|0|11110|type|1|rmode|opcode|000000|Rn|Rd
    if bits(insn, 30, 24) == 0b0011110 && bits(insn, 15, 10) == 0b000000 {
        return exec_fp_conversion(cpu, insn, pc);
    }

    // ── Scalar FP data processing (2 source): FADD, FSUB, FMUL, FDIV ──
    // M=0 S=0: 0001 1110 xx1 xxxx opcode 10 Rn Rd  with opcode in [15:12]
    if bits(insn, 30, 24) == 0b0011110 && bit(insn, 21) == 1 && bits(insn, 11, 10) == 0b10 {
        let opcode = bits(insn, 15, 12);
        if (8..=11).contains(&opcode) {
            return exec_fp_2source(cpu, insn, pc);
        }
    }

    // ── Scalar FP 1-source: FMOV/FABS/FNEG/FSQRT/FCVT ──
    // 0001 1110 xx1 0000 opcode 10000 Rn Rd
    if bits(insn, 30, 24) == 0b0011110 && bit(insn, 21) == 1 && bits(insn, 20, 15) == 0 && bits(insn, 14, 10) == 0b10000
    {
        return exec_fp_1source(cpu, insn, pc);
    }

    // ── FCMP / FCMPE ──
    // 0001 1110 xx1 Rm 001000 Rn op|10|opc2
    if bits(insn, 30, 24) == 0b0011110 && bit(insn, 21) == 1 && bits(insn, 13, 10) == 0b1000 {
        return exec_fcmp(cpu, insn, pc);
    }

    // ── FCSEL ──
    // 0001 1110 xx1 Rm cond 11 Rn Rd
    if bits(insn, 30, 24) == 0b0011110 && bit(insn, 21) == 1 && bits(insn, 11, 10) == 0b11 {
        return exec_fcsel(cpu, insn, pc);
    }

    // ── FMADD / FMSUB / FNMADD / FNMSUB ──
    // 0001 1111 xx o1 Rm o0 Ra Rn Rd
    if bits(insn, 30, 24) == 0b0011111 {
        return exec_fmadd(cpu, insn, pc);
    }

    // ── Advanced SIMD three different (SADDL, UADDL, etc.) ──
    // 0|Q|U|01110|size|1|Rm|opcode|00|Rn|Rd
    if bits(insn, 31, 31) == 0 && bits(insn, 28, 24) == 0b01110 && bit(insn, 21) == 1 && bits(insn, 11, 10) == 0b00 {
        return super::neon_ext::exec_three_different(cpu, insn, pc);
    }

    // Crypto AES/SHA also live in SIMD space — already tried at top-level.
    if let Some(r) = super::crypto::try_exec(cpu, insn, pc) {
        return r;
    }

    Err(crate::Exception::Unimplemented {
        name: format!("SIMD/FP {:#010x}", insn),
        addr: pc,
    })
}

// ── Advanced SIMD three same ────────────────────────────────────────────────

fn exec_simd_three_same(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let opcode = bits(insn, 15, 11);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let esize = 8u32 << size;
    let lanes = if q != 0 { 128 / esize } else { 64 / esize };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);
    let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };

    let mut result: u128 = 0;

    for i in 0..lanes {
        let shift = i * esize;
        let ea = ((a >> shift) & emask) as u64;
        let eb = ((b >> shift) & emask) as u64;

        let er: u64 = match (u, opcode) {
            // ADD (0, 10000)
            (0, 0b10000) => ea.wrapping_add(eb) & (emask as u64),
            // SUB (1, 10000)
            (1, 0b10000) => ea.wrapping_sub(eb) & (emask as u64),
            // MUL (0, 10011)
            (0, 0b10011) if size < 3 => ea.wrapping_mul(eb) & (emask as u64),
            // AND (0, 00011)
            (0, 0b00011) => ea & eb,
            // BIC (0, 00011) — wait, AND is (0,00011). Let me check encodings...
            // For logic ops, the actual encoding is:
            // AND=00, BIC=01, ORR=10, ORN=11 in size field (not the regular size field)
            // When opcode=00011, the operation depends on the size field:
            //   size=00: AND, size=01: BIC, size=10: ORR, size=11: ORN
            // Actually for Advanced SIMD three same, the logic operations are:
            // U=0, opcode=00011: AND(size=00), BIC(size=01), ORR(size=10), ORN(size=11)
            // U=1, opcode=00011: EOR(size=00), BSL(size=01), BIT(size=10), BIF(size=11)
            // So let me handle them differently...
            // But wait — this function is called with the standard encoding. Let me re-check.
            // Actually for these bitwise ops the per-element approach isn't right;
            // they operate on the entire 128-bit vector. Let me handle them separately.
            _ => {
                // Fall through to whole-vector operations below
                return exec_simd_three_same_logic(cpu, insn, pc);
            }
        };
        result |= ((er as u128) & emask) << shift;
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

/// Handle SIMD three-same logic operations (AND, ORR, EOR, BIC, etc.) and other vector ops
/// that need special handling.
fn exec_simd_three_same_logic(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let opcode = bits(insn, 15, 11);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);

    let mut result: u128 = match (u, opcode, size) {
        // Bitwise ops (opcode=00011)
        (0, 0b00011, 0b00) => a & b,         // AND
        (0, 0b00011, 0b01) => a & !b,        // BIC
        (0, 0b00011, 0b10) => a | b,         // ORR (alias: MOV when Rm=Rn)
        (0, 0b00011, 0b11) => a | !b,        // ORN
        (1, 0b00011, 0b00) => a ^ b,         // EOR
        (1, 0b00011, 0b01) => {              // BSL: Vd = (Vn & Vd) | (!Vd & Vm)
            let d = read_vreg(cpu, rd);
            (a & d) | (b & !d)
        }
        (1, 0b00011, 0b10) => {              // BIT: Vd = (Vn & Vm) | (Vd & !Vm)
            let d = read_vreg(cpu, rd);
            (a & b) | (d & !b)
        }
        (1, 0b00011, 0b11) => {              // BIF: Vd = (Vn & !Vm) | (Vd & Vm)
            let d = read_vreg(cpu, rd);
            (a & !b) | (d & b)
        }
        _ => {
            // Element-wise operations that need size-dependent processing
            let esize = 8u32 << size;
            let lanes = if q != 0 { 128 / esize } else { 64 / esize };
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut res: u128 = 0;

            for i in 0..lanes {
                let shift = i * esize;
                let ea = ((a >> shift) & emask) as u64;
                let eb = ((b >> shift) & emask) as u64;

                let er: u64 = match (u, opcode) {
                    // CMHI (1,00110)
                    (1, 0b00110) => if ea > eb { emask as u64 } else { 0 },
                    // CMHS (1,00111)
                    (1, 0b00111) => if ea >= eb { emask as u64 } else { 0 },
                    // CMEQ (1,10001)
                    (1, 0b10001) => if ea == eb { emask as u64 } else { 0 },
                    // CMGE (0, 00110)
                    (0, 0b00110) => {
                        let sa = sign_extend(ea, esize) as i64;
                        let sb = sign_extend(eb, esize) as i64;
                        if sa >= sb { emask as u64 } else { 0 }
                    }
                    // CMGT (0, 00111)
                    (0, 0b00111) => {
                        let sa = sign_extend(ea, esize) as i64;
                        let sb = sign_extend(eb, esize) as i64;
                        if sa > sb { emask as u64 } else { 0 }
                    }
                    // SMAX (0, 01100)
                    (0, 0b01100) if size < 3 => {
                        let sa = sign_extend(ea, esize) as i64;
                        let sb = sign_extend(eb, esize) as i64;
                        (if sa > sb { ea } else { eb }) & (emask as u64)
                    }
                    // SMIN (0, 01101)
                    (0, 0b01101) if size < 3 => {
                        let sa = sign_extend(ea, esize) as i64;
                        let sb = sign_extend(eb, esize) as i64;
                        (if sa < sb { ea } else { eb }) & (emask as u64)
                    }
                    // UMAX (1, 01100)
                    (1, 0b01100) if size < 3 => (if ea > eb { ea } else { eb }) & (emask as u64),
                    // UMIN (1, 01101)
                    (1, 0b01101) if size < 3 => (if ea < eb { ea } else { eb }) & (emask as u64),
                    // ADDP — pairwise add
                    (0, 0b10111) => {
                        return super::neon_ext::exec_addp(cpu, insn, pc);
                    }
                    // SSHL (0, 01000) / USHL (1, 01000)
                    (_, 0b01000) => {
                        let shift_amt = sign_extend(eb & 0xFF, 8) as i64;
                        if u == 0 {
                            let se = sign_extend(ea, esize) as i64;
                            if shift_amt >= 0 {
                                ((se << (shift_amt.min(esize as i64 - 1))) as u64) & (emask as u64)
                            } else {
                                ((se >> (-shift_amt).min(esize as i64 - 1)) as u64) & (emask as u64)
                            }
                        } else {
                            if shift_amt >= 0 {
                                (ea << (shift_amt as u32).min(esize - 1)) & (emask as u64)
                            } else {
                                ea >> ((-shift_amt) as u32).min(esize - 1)
                            }
                        }
                    }
                    _ => {
                        return Err(crate::Exception::Unimplemented {
                            name: format!("simd_3same U={} op={:#07b} sz={}", u, opcode, size),
                            addr: pc,
                        });
                    }
                };
                res |= ((er as u128) & emask) << shift;
            }
            res
        }
    };

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Advanced SIMD modified immediate (MOVI, MVNI, ORR, BIC) ────────────────

fn exec_simd_modified_imm(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let op = bit(insn, 29);
    let abc = bits(insn, 18, 16);
    let cmode = bits(insn, 15, 12);
    let _o2 = bit(insn, 11);
    let defgh = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let imm8 = (abc << 5) | defgh;

    // Decode the immediate based on cmode
    let (element, esize): (u64, u32) = match cmode >> 1 {
        0b000 => (imm8 as u64, 32),
        0b001 => ((imm8 as u64) << 8, 32),
        0b010 => ((imm8 as u64) << 16, 32),
        0b011 => ((imm8 as u64) << 24, 32),
        0b100 => (imm8 as u64, 16),
        0b101 => ((imm8 as u64) << 8, 16),
        0b110 => {
            if (cmode & 1) == 0 {
                ((imm8 as u64) << 8 | 0xFF, 32)
            } else {
                ((imm8 as u64) << 16 | 0xFFFF, 32)
            }
        }
        0b111 => {
            if (cmode & 1) == 0 {
                (imm8 as u64, 8)
            } else {
                // 64-bit: each bit of imm8 maps to a byte of 0xFF or 0x00
                let mut val64 = 0u64;
                for i in 0..8u32 {
                    if (imm8 >> i) & 1 != 0 {
                        val64 |= 0xFF << (i * 8);
                    }
                }
                (val64, 64)
            }
        }
        _ => unreachable!(),
    };

    let emask: u64 = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let lanes = if q != 0 { 128 / esize } else { 64 / esize };

    // Check if this is ORR/BIC (immediate) vs MOVI/MVNI
    let is_logic = (cmode & 1) == 1 && (cmode >> 1) < 0b110 && (cmode >> 1) >= 0b001;

    let mut result: u128 = 0;

    if is_logic {
        let old = read_vreg(cpu, rd);
        for i in 0..lanes {
            let shift = i * esize;
            let old_e = ((old >> shift) as u64) & emask;
            let e = element & emask;
            let new_e = if op == 0 { old_e | e } else { old_e & !e };
            result |= ((new_e & emask) as u128) << shift;
        }
    } else {
        for i in 0..lanes {
            let shift = i * esize;
            let e = if op == 0 { element & emask } else { !element & emask };
            result |= (e as u128) << shift;
        }
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Advanced SIMD copy (DUP, INS, SMOV, UMOV) ──────────────────────────────

fn exec_simd_copy(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let op = bit(insn, 29);
    let imm5 = bits(insn, 20, 16);
    let imm4 = bits(insn, 14, 11);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    match (op, imm4) {
        // DUP (general): Vd.T = Xn/Wn replicated
        (0, 0b0001) => {
            let (esize, _) = decode_simd_size_from_imm5(imm5)?;
            let lanes = if q != 0 { 128 / esize } else { 64 / esize };
            let val = read_xreg(cpu, rn);
            let emask: u64 = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
            let e = val & emask;
            let mut result: u128 = 0;
            for i in 0..lanes {
                result |= (e as u128) << (i * esize);
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // DUP (element): Vd.T = Vn[index] replicated
        (0, 0b0000) => {
            let (esize, index) = decode_simd_size_from_imm5(imm5)?;
            let src = read_vreg(cpu, rn);
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let e = (src >> (index * esize)) & emask;
            let lanes = if q != 0 { 128 / esize } else { 64 / esize };
            let mut result: u128 = 0;
            for i in 0..lanes {
                result |= e << (i * esize);
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // INS (general): Vd[index] = Xn/Wn
        (0, 0b0011) => {
            let (esize, index) = decode_simd_size_from_imm5(imm5)?;
            let val = read_xreg(cpu, rn);
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut vd = read_vreg(cpu, rd);
            vd &= !(emask << (index * esize));
            vd |= ((val as u128) & emask) << (index * esize);
            write_vreg(cpu, rd, vd);
        }
        // UMOV: Xd/Wd = Vn[index]
        (0, 0b0111) => {
            let (esize, index) = decode_simd_size_from_imm5(imm5)?;
            let src = read_vreg(cpu, rn);
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let val = ((src >> (index * esize)) & emask) as u64;
            if esize == 64 { write_xreg(cpu, rd, val); } else { write_wreg(cpu, rd, val as u32); }
        }
        // SMOV: sign-extend element to Xd/Wd
        (0, 0b0101) => {
            let (esize, index) = decode_simd_size_from_imm5(imm5)?;
            let src = read_vreg(cpu, rn);
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let val = ((src >> (index * esize)) & emask) as u64;
            let extended = sign_extend(val, esize);
            write_xreg(cpu, rd, extended);
        }
        // INS (element): Vd[dst_idx] = Vn[src_idx]
        (1, _) => {
            let (esize, dst_index) = decode_simd_size_from_imm5(imm5)?;
            let tz = imm5.trailing_zeros();
            let src_index = if tz < 4 { imm4 >> tz } else { 0 };
            let src = read_vreg(cpu, rn);
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let e = (src >> (src_index * esize)) & emask;
            let mut vd = read_vreg(cpu, rd);
            vd &= !(emask << (dst_index * esize));
            vd |= e << (dst_index * esize);
            write_vreg(cpu, rd, vd);
        }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("simd_copy op={} imm4={:#06b}", op, imm4),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}

/// Decode element size and index from imm5 in SIMD copy instructions.
fn decode_simd_size_from_imm5(imm5: u32) -> Result<(u32, u32), crate::Exception> {
    if imm5 & 0b00001 != 0 {
        Ok((8, imm5 >> 1))
    } else if imm5 & 0b00010 != 0 {
        Ok((16, imm5 >> 2))
    } else if imm5 & 0b00100 != 0 {
        Ok((32, imm5 >> 3))
    } else if imm5 & 0b01000 != 0 {
        Ok((64, imm5 >> 4))
    } else {
        Err(crate::Exception::Unimplemented {
            name: format!("simd_copy: invalid imm5={:#07b}", imm5),
            addr: 0,
        })
    }
}

// ── Advanced SIMD two-reg misc ──────────────────────────────────────────────

fn exec_simd_two_reg_misc(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let opcode = bits(insn, 16, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let lanes = if q != 0 { 16u32 } else { 8u32 };
    let a = read_vreg(cpu, rn);

    match (u, size, opcode) {
        // NOT (1,00,00101)
        (1, 0b00, 0b00101) => {
            let mut result = !a;
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // REV64 (0,size,00000)
        (0, _, 0b00000) if size < 3 => {
            let esize = 8u32 << size;
            let elems_per_dw = 64 / esize;
            let dwords = if q != 0 { 2u32 } else { 1u32 };
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for d in 0..dwords {
                for i in 0..elems_per_dw {
                    let src_pos = d * 64 + i * esize;
                    let dst_pos = d * 64 + (elems_per_dw - 1 - i) * esize;
                    result |= ((a >> src_pos) & emask) << dst_pos;
                }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // CNT (0,00,00101)
        (0, 0b00, 0b00101) => {
            let mut result: u128 = 0;
            for i in 0..lanes {
                let byte = ((a >> (i * 8)) as u8).count_ones() as u128;
                result |= byte << (i * 8);
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // ABS (0,size,01011)
        (0, _, 0b01011) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let s = sign_extend(e, esize) as i64;
                result |= ((s.unsigned_abs() & emask as u64) as u128) << (i * esize);
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // NEG (1,size,01011)
        (1, _, 0b01011) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let neg = 0u64.wrapping_sub(e) & (emask as u64);
                result |= (neg as u128) << (i * esize);
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // XTN, XTN2 (0, size, 10010) — narrow
        (0, _, 0b10010) if size < 3 => {
            let esize = 8u32 << size;
            let narrow = esize; // destination element size
            let wide = esize * 2; // source element size
            let src_lanes = if q != 0 { 128 / wide } else { 64 / wide };
            // XTN takes the lower narrow bits of each wide element
            let src = read_vreg(cpu, rn);
            let narrow_mask: u128 = (1u128 << narrow) - 1;
            let mut result: u128 = if q != 0 { read_vreg(cpu, rd) & 0xFFFF_FFFF_FFFF_FFFF } else { 0 };
            let offset = if q != 0 { 64u32 } else { 0u32 };
            for i in 0..src_lanes {
                let e = (src >> (i * wide)) & narrow_mask;
                result |= e << (offset + i * narrow);
            }
            write_vreg(cpu, rd, result);
        }
        // CMGT #0 (U=0, opcode=01000): signed greater than zero
        (0, _, 0b01000) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let s = sign_extend(e, esize) as i64;
                if s > 0 { result |= emask << (i * esize); }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // CMEQ #0 (U=0, opcode=01001): equal to zero
        (0, _, 0b01001) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = (a >> (i * esize)) & emask;
                if e == 0 { result |= emask << (i * esize); }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // CMLT #0 (U=0, opcode=01010): signed less than zero
        (0, _, 0b01010) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let s = sign_extend(e, esize) as i64;
                if s < 0 { result |= emask << (i * esize); }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // CMGE #0 (U=1, opcode=01000): signed greater than or equal to zero
        (1, _, 0b01000) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let s = sign_extend(e, esize) as i64;
                if s >= 0 { result |= emask << (i * esize); }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        // CMLE #0 (U=1, opcode=01001): signed less than or equal to zero
        (1, _, 0b01001) => {
            let esize = 8u32 << size;
            let elems = (lanes * 8) / esize;
            let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
            let mut result: u128 = 0;
            for i in 0..elems {
                let e = ((a >> (i * esize)) & emask) as u64;
                let s = sign_extend(e, esize) as i64;
                if s <= 0 { result |= emask << (i * esize); }
            }
            if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
            write_vreg(cpu, rd, result);
        }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("simd_2misc U={} sz={} op={:#07b}", u, size, opcode),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}

// ── Advanced SIMD across lanes ──────────────────────────────────────────────
// 0|Q|U|01110|size|11000|opcode|10|Rn|Rd

fn exec_simd_across_lanes(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let size = bits(insn, 23, 22);
    let opcode = bits(insn, 16, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let esize = 8u32 << size;
    let lanes_bits = if q != 0 { 128u32 } else { 64u32 };
    let elems = lanes_bits / esize;
    let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
    let src = read_vreg(cpu, rn);

    match (u, opcode) {
        // ADDV (0, 11011): add across vector
        (_, 0b11011) => {
            let mut sum: u64 = 0;
            for i in 0..elems {
                let e = ((src >> (i * esize)) & emask) as u64;
                sum = sum.wrapping_add(e) & (emask as u64);
            }
            write_vreg(cpu, rd, sum as u128);
        }
        // SMAXV (0, 01010): signed max across
        (0, 0b01010) => {
            let mut max_val = sign_extend(((src >> 0) & emask) as u64, esize) as i64;
            for i in 1..elems {
                let e = sign_extend(((src >> (i * esize)) & emask) as u64, esize) as i64;
                if e > max_val { max_val = e; }
            }
            write_vreg(cpu, rd, (max_val as u64 & emask as u64) as u128);
        }
        // UMAXV (1, 01010): unsigned max across
        (1, 0b01010) => {
            let mut max_val: u64 = 0;
            for i in 0..elems {
                let e = ((src >> (i * esize)) & emask) as u64;
                if e > max_val { max_val = e; }
            }
            write_vreg(cpu, rd, max_val as u128);
        }
        // SMINV (0, 11010): signed min across
        (0, 0b11010) => {
            let mut min_val = sign_extend(((src >> 0) & emask) as u64, esize) as i64;
            for i in 1..elems {
                let e = sign_extend(((src >> (i * esize)) & emask) as u64, esize) as i64;
                if e < min_val { min_val = e; }
            }
            write_vreg(cpu, rd, (min_val as u64 & emask as u64) as u128);
        }
        // UMINV (1, 11010): unsigned min across
        (1, 0b11010) => {
            let mut min_val: u64 = emask as u64;
            for i in 0..elems {
                let e = ((src >> (i * esize)) & emask) as u64;
                if e < min_val { min_val = e; }
            }
            write_vreg(cpu, rd, min_val as u128);
        }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("simd_across U={} sz={} op={:#07b}", u, size, opcode),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}

// ── Advanced SIMD shift by immediate ────────────────────────────────────────

fn exec_simd_shift_imm(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let u = bit(insn, 29);
    let immh = bits(insn, 22, 19);
    let immb = bits(insn, 18, 16);
    let opcode = bits(insn, 15, 11);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let (esize, full_imm) = if immh & 0b1000 != 0 {
        (64u32, ((immh as u32) << 3) | immb)
    } else if immh & 0b0100 != 0 {
        (32u32, ((immh as u32) << 3) | immb)
    } else if immh & 0b0010 != 0 {
        (16u32, ((immh as u32) << 3) | immb)
    } else {
        (8u32, ((immh as u32) << 3) | immb)
    };

    let lanes = if q != 0 { 128 / esize } else { 64 / esize };
    let a = read_vreg(cpu, rn);
    let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };
    let mut result: u128 = 0;

    for i in 0..lanes {
        let e = ((a >> (i * esize)) & emask) as u64;
        let er: u64 = match (u, opcode) {
            // SHL (0, 01010)
            (0, 0b01010) => {
                let sh = full_imm - esize;
                if sh < esize { (e << sh) & (emask as u64) } else { 0 }
            }
            // USHR (1, 00000)
            (1, 0b00000) => {
                let sh = 2 * esize - full_imm;
                if sh < esize && sh > 0 { e >> sh } else if sh == 0 { e } else { 0 }
            }
            // SSHR (0, 00000)
            (0, 0b00000) => {
                let sh = 2 * esize - full_imm;
                if sh < esize && sh > 0 {
                    ((sign_extend(e, esize) as i64) >> sh) as u64 & (emask as u64)
                } else if sh == 0 {
                    e
                } else {
                    if (e >> (esize - 1)) & 1 != 0 { emask as u64 } else { 0 }
                }
            }
            // USRA (1, 00010) — unsigned shift right and accumulate
            (1, 0b00010) => {
                let sh = 2 * esize - full_imm;
                let shifted = if sh < esize && sh > 0 { e >> sh } else if sh == 0 { e } else { 0 };
                let old = ((read_vreg(cpu, rd) >> (i * esize)) & emask) as u64;
                old.wrapping_add(shifted) & (emask as u64)
            }
            // SLI (1, 01010)
            (1, 0b01010) => {
                let sh = full_imm - esize;
                let old = ((read_vreg(cpu, rd) >> (i * esize)) & emask) as u64;
                if sh < esize {
                    let shifted = (e << sh) & (emask as u64);
                    let insert_mask = if sh == 0 { emask as u64 } else { !((1u64 << sh) - 1) & (emask as u64) };
                    (old & !insert_mask) | (shifted & insert_mask)
                } else {
                    old
                }
            }
            _ => {
                return Err(crate::Exception::Unimplemented {
                    name: format!("simd_shift U={} op={:#07b} immh={}", u, opcode, immh),
                    addr: pc,
                });
            }
        };
        result |= ((er as u128) & emask) << (i * esize);
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Advanced SIMD TBL/TBX ──────────────────────────────────────────────────

fn exec_simd_tbl(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let rm = bits(insn, 20, 16);
    let len = bits(insn, 14, 13);
    let op = bit(insn, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let bytes = if q != 0 { 16u32 } else { 8u32 };
    let table_len = (len as usize + 1) * 16;
    let mut table = [0u8; 64];
    for r in 0..=len {
        let reg = (rn + r) & 0x1F;
        let v = read_vreg(cpu, reg);
        for b in 0..16usize {
            table[r as usize * 16 + b] = (v >> (b * 8)) as u8;
        }
    }

    let indices = read_vreg(cpu, rm);
    let old = if op != 0 { read_vreg(cpu, rd) } else { 0u128 };

    let mut result: u128 = 0;
    for i in 0..bytes {
        let idx = ((indices >> (i * 8)) & 0xFF) as usize;
        let byte = if idx < table_len { table[idx] } else { ((old >> (i * 8)) & 0xFF) as u8 };
        result |= (byte as u128) << (i * 8);
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Advanced SIMD permute ──────────────────────────────────────────────────

fn exec_simd_permute(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let size = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let opcode = bits(insn, 14, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let esize = 8u32 << size;
    let lanes = if q != 0 { 128 / esize } else { 64 / esize };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);
    let emask: u128 = if esize >= 64 { u64::MAX as u128 } else { (1u128 << esize) - 1 };

    let mut result: u128 = 0;

    match opcode {
        0b001 => { // UZP1
            for i in 0..lanes {
                let e = if i < lanes / 2 {
                    (a >> (i * 2 * esize)) & emask
                } else {
                    (b >> ((i - lanes / 2) * 2 * esize)) & emask
                };
                result |= e << (i * esize);
            }
        }
        0b101 => { // UZP2
            for i in 0..lanes {
                let e = if i < lanes / 2 {
                    (a >> (i * 2 * esize + esize)) & emask
                } else {
                    (b >> ((i - lanes / 2) * 2 * esize + esize)) & emask
                };
                result |= e << (i * esize);
            }
        }
        0b011 => { // ZIP1
            let half = lanes / 2;
            for i in 0..half {
                result |= ((a >> (i * esize)) & emask) << (i * 2 * esize);
                result |= ((b >> (i * esize)) & emask) << (i * 2 * esize + esize);
            }
        }
        0b111 => { // ZIP2
            let half = lanes / 2;
            for i in 0..half {
                result |= ((a >> ((half + i) * esize)) & emask) << (i * 2 * esize);
                result |= ((b >> ((half + i) * esize)) & emask) << (i * 2 * esize + esize);
            }
        }
        0b010 => { // TRN1
            for i in 0..lanes {
                let e = if i % 2 == 0 {
                    (a >> ((i & !1) * esize)) & emask
                } else {
                    (b >> ((i & !1) * esize)) & emask
                };
                result |= e << (i * esize);
            }
        }
        0b110 => { // TRN2
            for i in 0..lanes {
                let e = if i % 2 == 0 {
                    (a >> (((i & !1) + 1) * esize)) & emask
                } else {
                    (b >> (((i & !1) + 1) * esize)) & emask
                };
                result |= e << (i * esize);
            }
        }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("simd_permute op={:#05b}", opcode),
            addr: pc,
        }),
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Advanced SIMD EXT ──────────────────────────────────────────────────────

fn exec_simd_ext(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let q = bit(insn, 30);
    let rm = bits(insn, 20, 16);
    let imm4 = bits(insn, 14, 11);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let bytes = if q != 0 { 16u32 } else { 8u32 };
    let a = read_vreg(cpu, rn);
    let b = read_vreg(cpu, rm);

    let mut result: u128 = 0;
    for i in 0..bytes {
        let idx = imm4 + i;
        let byte = if idx < bytes {
            ((a >> (idx * 8)) & 0xFF) as u8
        } else {
            ((b >> ((idx - bytes) * 8)) & 0xFF) as u8
        };
        result |= (byte as u128) << (i * 8);
    }

    if q == 0 { result &= 0xFFFF_FFFF_FFFF_FFFF; }
    write_vreg(cpu, rd, result);
    Ok(StepOut::default())
}

// ── Scalar FP (softfloat) ───────────────────────────────────────────────────

fn fp_env(cpu: &Cpu) -> crate::fp::Env {
    crate::fp::Env::from_fpcr(cpu.fpcr)
}

fn exec_fp_2source(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    use crate::fp::{self, Op, F32, F64};
    let ftype = bits(insn, 23, 22);
    let opcode = bits(insn, 15, 12);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let env = fp_env(cpu);
    let op = match opcode {
        8 => Op::Add,
        9 => Op::Sub,
        10 => Op::Mul,
        11 => Op::Div,
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fp_2source opcode {opcode}"),
                addr: pc,
            })
        }
    };
    match ftype {
        0b00 => {
            let r = fp::arith::<F32>(
                op,
                read_sreg(cpu, rn) as u128,
                read_sreg(cpu, rm) as u128,
                env,
                &mut cpu.fpsr,
            );
            write_sreg(cpu, rd, r as u32);
        }
        0b01 => {
            let r = fp::arith::<F64>(
                op,
                read_dreg(cpu, rn) as u128,
                read_dreg(cpu, rm) as u128,
                env,
                &mut cpu.fpsr,
            );
            write_dreg(cpu, rd, r as u64);
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fp_2source ftype={ftype}"),
                addr: pc,
            })
        }
    }
    Ok(StepOut::default())
}

fn exec_fp_1source(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    use crate::fp::{self};
    let ftype = bits(insn, 23, 22);
    let opcode = bits(insn, 20, 15);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let env = fp_env(cpu);
    let is_d = ftype == 0b01;
    match (ftype, opcode) {
        (0b00, 0b000000) | (0b01, 0b000000) => {
            // FMOV
            if is_d {
                write_dreg(cpu, rd, read_dreg(cpu, rn));
            } else {
                write_sreg(cpu, rd, read_sreg(cpu, rn));
            }
        }
        (0b00, 0b000001) | (0b01, 0b000001) => {
            // FABS
            if is_d {
                write_dreg(cpu, rd, fp::abs_bits(read_dreg(cpu, rn) as u128, true) as u64);
            } else {
                write_sreg(cpu, rd, fp::abs_bits(read_sreg(cpu, rn) as u128, false) as u32);
            }
        }
        (0b00, 0b000010) | (0b01, 0b000010) => {
            // FNEG
            if is_d {
                write_dreg(cpu, rd, fp::neg_bits(read_dreg(cpu, rn) as u128, true) as u64);
            } else {
                write_sreg(cpu, rd, fp::neg_bits(read_sreg(cpu, rn) as u128, false) as u32);
            }
        }
        (0b00, 0b000011) | (0b01, 0b000011) => {
            // FSQRT
            if is_d {
                let src = read_dreg(cpu, rn);
                let r = fp::sqrt_f64(src, &mut cpu.fpsr);
                write_dreg(cpu, rd, r);
            } else {
                let src = read_sreg(cpu, rn);
                let r = fp::sqrt_f32(src, &mut cpu.fpsr);
                write_sreg(cpu, rd, r);
            }
        }
        (0b00, 0b000101) => {
            // FCVT Dd, Sn
            let src = read_sreg(cpu, rn);
            let r = fp::fcvt_s_to_d(src, &mut cpu.fpsr);
            write_dreg(cpu, rd, r);
        }
        (0b01, 0b000100) => {
            // FCVT Sd, Dn
            let src = read_dreg(cpu, rn);
            let r = fp::fcvt_d_to_s(src, env, &mut cpu.fpsr);
            write_sreg(cpu, rd, r);
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fp_1source ftype={ftype} op={opcode:#08b}"),
                addr: pc,
            })
        }
    }
    Ok(StepOut::default())
}

fn exec_fcmp(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    use crate::fp::{self, F32, F64};
    let ftype = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    // opc2 in bits[4:0]: 00000=FCMP, 01000=FCMP #0, 10000=FCMPE, 11000=FCMPE #0
    let (signal, compare_zero) = match bits(insn, 4, 0) {
        0b00000 => (false, false),
        0b01000 => (false, true),
        0b10000 => (true, false),
        0b11000 => (true, true),
        other => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fcmp opc={other:#07b}"),
                addr: pc,
            })
        }
    };
    let (n, z, c, v) = match ftype {
        0b00 => {
            let a = read_sreg(cpu, rn) as u128;
            let b = if compare_zero {
                0u128
            } else {
                read_sreg(cpu, rm) as u128
            };
            fp::compare::<F32>(a, b, signal, &mut cpu.fpsr)
        }
        0b01 => {
            let a = read_dreg(cpu, rn) as u128;
            let b = if compare_zero {
                0u128
            } else {
                read_dreg(cpu, rm) as u128
            };
            fp::compare::<F64>(a, b, signal, &mut cpu.fpsr)
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fcmp ftype={ftype}"),
                addr: pc,
            })
        }
    };
    cpu.set_nzcv_fp(n, z, c, v);
    Ok(StepOut::default())
}

fn exec_fcsel(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    use super::helpers::check_cond;
    let ftype = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let cond = bits(insn, 15, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let take_n = check_cond(cpu, cond);
    match ftype {
        0b00 => {
            let v = if take_n {
                read_sreg(cpu, rn)
            } else {
                read_sreg(cpu, rm)
            };
            write_sreg(cpu, rd, v);
        }
        0b01 => {
            let v = if take_n {
                read_dreg(cpu, rn)
            } else {
                read_dreg(cpu, rm)
            };
            write_dreg(cpu, rd, v);
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fcsel ftype={ftype}"),
                addr: _pc,
            })
        }
    }
    Ok(StepOut::default())
}

fn exec_fmadd(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    use crate::fp::{self, F32, F64};
    let ftype = bits(insn, 23, 22);
    let o1 = bit(insn, 21); // 0=FMADD/FMSUB, 1=FNMADD/FNMSUB
    let o0 = bit(insn, 15); // 0=ADD, 1=SUB
    let rm = bits(insn, 20, 16);
    let ra = bits(insn, 14, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let env = fp_env(cpu);
    // FMADD:  a*b + c          negate_prod=0 negate_c=0
    // FMSUB:  a*b + (-c)       negate_prod=0 negate_c=1
    // FNMADD: (-a)*b + (-c)    negate_prod=1 negate_c=1
    // FNMSUB: (-a)*b + c       negate_prod=1 negate_c=0
    let negate_prod = o1 != 0;
    let negate_c = (o1 ^ o0) != 0;
    match ftype {
        0b00 => {
            let r = fp::muladd::<F32>(
                read_sreg(cpu, rn) as u128,
                read_sreg(cpu, rm) as u128,
                read_sreg(cpu, ra) as u128,
                negate_prod,
                negate_c,
                env,
                &mut cpu.fpsr,
            );
            write_sreg(cpu, rd, r as u32);
        }
        0b01 => {
            let r = fp::muladd::<F64>(
                read_dreg(cpu, rn) as u128,
                read_dreg(cpu, rm) as u128,
                read_dreg(cpu, ra) as u128,
                negate_prod,
                negate_c,
                env,
                &mut cpu.fpsr,
            );
            write_dreg(cpu, rd, r as u64);
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fmadd ftype={ftype}"),
                addr: pc,
            })
        }
    }
    Ok(StepOut::default())
}

// ── FP conversion / FMOV (between GPR and FP/SIMD) ─────────────────────────

fn exec_fp_conversion(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    use crate::fp::{self, F32, F64};
    let sf = bit(insn, 31);
    let ftype = bits(insn, 23, 22);
    let rmode = bits(insn, 20, 19);
    let opcode = bits(insn, 18, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let env = fp_env(cpu);

    match (sf, ftype, rmode, opcode) {
        (0, 0b00, 0b00, 0b111) => write_sreg(cpu, rd, read_wreg(cpu, rn)),
        (0, 0b00, 0b00, 0b110) => write_wreg(cpu, rd, read_sreg(cpu, rn)),
        (1, 0b01, 0b00, 0b111) => write_dreg(cpu, rd, read_xreg(cpu, rn)),
        (1, 0b01, 0b00, 0b110) => write_xreg(cpu, rd, read_dreg(cpu, rn)),
        (1, 0b10, 0b01, 0b111) => {
            let val = read_xreg(cpu, rn);
            let v = (read_vreg(cpu, rd) & 0xFFFF_FFFF_FFFF_FFFF) | ((val as u128) << 64);
            write_vreg(cpu, rd, v);
        }
        (1, 0b10, 0b01, 0b110) => write_xreg(cpu, rd, (read_vreg(cpu, rn) >> 64) as u64),
        (0, 0b00, 0b00, 0b010) => {
            let r = fp::from_i64::<F32>(read_wreg(cpu, rn) as i32 as i64, env, &mut cpu.fpsr);
            write_sreg(cpu, rd, r as u32);
        }
        (1, 0b01, 0b00, 0b010) => {
            let r = fp::from_i64::<F64>(read_xreg(cpu, rn) as i64, env, &mut cpu.fpsr);
            write_dreg(cpu, rd, r as u64);
        }
        (0, 0b00, 0b00, 0b011) => {
            let r = fp::from_u64::<F32>(read_wreg(cpu, rn) as u64, env, &mut cpu.fpsr);
            write_sreg(cpu, rd, r as u32);
        }
        (1, 0b01, 0b00, 0b011) => {
            let r = fp::from_u64::<F64>(read_xreg(cpu, rn), env, &mut cpu.fpsr);
            write_dreg(cpu, rd, r as u64);
        }
        (0, 0b00, 0b11, 0b000) => {
            let r = fp::to_i64_rz::<F32>(read_sreg(cpu, rn) as u128, &mut cpu.fpsr);
            write_wreg(cpu, rd, r as i32 as u32);
        }
        (1, 0b01, 0b11, 0b000) => {
            let r = fp::to_i64_rz::<F64>(read_dreg(cpu, rn) as u128, &mut cpu.fpsr);
            write_xreg(cpu, rd, r as u64);
        }
        (0, 0b00, 0b11, 0b001) => {
            let r = fp::to_u64_rz::<F32>(read_sreg(cpu, rn) as u128, &mut cpu.fpsr);
            write_wreg(cpu, rd, r as u32);
        }
        (1, 0b01, 0b11, 0b001) => {
            let r = fp::to_u64_rz::<F64>(read_dreg(cpu, rn) as u128, &mut cpu.fpsr);
            write_xreg(cpu, rd, r);
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("fp_conv sf={sf} ftype={ftype} rmode={rmode} op={opcode}"),
                addr: pc,
            })
        }
    }
    Ok(StepOut::default())
}
