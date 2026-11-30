//! Data processing — immediate (ADR, ADRP, add/sub, logical, move wide, bitfield, extract).

use crate::cpu::Cpu;
use binb_mem::Memory;

use super::helpers::{
    bit, bits, decode_bitmask, read_sp_or_xreg, read_wreg, read_xreg, sign_extend, write_sp_or_xreg,
    write_wreg, write_xreg,
};
use super::StepOut;

pub(crate) fn exec_dp_imm(
    cpu: &mut Cpu,
    _mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let op0_hi = bits(insn, 25, 23);

    match op0_hi {
        0b000 | 0b001 => {
            let rd = bits(insn, 4, 0);
            let immlo = bits(insn, 30, 29) as u64;
            let immhi = bits(insn, 23, 5) as u64;
            let imm = (immhi << 2) | immlo;
            let op = bit(insn, 31);
            if op == 0 {
                let offset = sign_extend(imm, 21);
                write_xreg(cpu, rd, pc.wrapping_add(offset));
            } else {
                let offset = sign_extend(imm, 21) << 12;
                write_xreg(cpu, rd, (pc & !0xFFF).wrapping_add(offset));
            }
            Ok(StepOut::default())
        }
        0b010 => exec_add_sub_imm(cpu, insn, pc),
        0b100 => exec_logical_imm(cpu, insn, pc),
        0b101 => exec_move_wide(cpu, insn, pc),
        0b110 => exec_bitfield(cpu, insn, pc),
        0b111 => exec_extract(cpu, insn, pc),
        _ => Err(crate::Exception::Unimplemented {
            name: format!("dp_imm op={:#x} {:#010x}", op0_hi, insn),
            addr: pc,
        }),
    }
}

fn exec_add_sub_imm(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let op = bit(insn, 30);
    let s = bit(insn, 29);
    let sh = bit(insn, 22);
    let imm12 = bits(insn, 21, 10) as u64;
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let imm = if sh != 0 { imm12 << 12 } else { imm12 };

    if sf != 0 {
        let a = read_sp_or_xreg(cpu, rn);
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(imm);
            let ov = ((a ^ !imm) & (a ^ r)) >> 63 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(imm);
            let ov = ((a ^ imm) & (a ^ r)) >> 63 != 0;
            (r, !c, ov)
        };
        if s != 0 {
            cpu.arm64_set_nzcv_64(result, carry, overflow);
            write_xreg(cpu, rd, result);
        } else {
            write_sp_or_xreg(cpu, rd, result);
        }
    } else {
        let a = read_sp_or_xreg(cpu, rn) as u32;
        let imm32 = imm as u32;
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(imm32);
            let ov = ((a ^ !imm32) & (a ^ r)) >> 31 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(imm32);
            let ov = ((a ^ imm32) & (a ^ r)) >> 31 != 0;
            (r, !c, ov)
        };
        if s != 0 {
            cpu.arm64_set_nzcv_32(result, carry, overflow);
            write_wreg(cpu, rd, result);
        } else {
            write_sp_or_xreg(cpu, rd, result as u64);
        }
    }
    Ok(StepOut::default())
}

fn exec_logical_imm(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opc = bits(insn, 30, 29);
    let n = bit(insn, 22);
    let immr = bits(insn, 21, 16);
    let imms = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let imm = decode_bitmask(sf, n, imms, immr).ok_or_else(|| crate::Exception::Undefined {
        insn,
        addr: pc,
    })?;

    if sf != 0 {
        let src = read_xreg(cpu, rn);
        let result = match opc {
            0b00 => src & imm,
            0b01 => src | imm,
            0b10 => src ^ imm,
            0b11 => {
                let r = src & imm;
                cpu.arm64_set_nzcv_64(r, false, false);
                r
            }
            _ => unreachable!(),
        };
        if opc == 0b11 {
            write_xreg(cpu, rd, result);
        } else {
            write_sp_or_xreg(cpu, rd, result);
        }
    } else {
        let src = read_wreg(cpu, rn) as u64;
        let result32 = match opc {
            0b00 => (src & imm) as u32,
            0b01 => (src | imm) as u32,
            0b10 => (src ^ imm) as u32,
            0b11 => {
                let r = (src & imm) as u32;
                cpu.arm64_set_nzcv_32(r, false, false);
                r
            }
            _ => unreachable!(),
        };
        if opc == 0b11 {
            write_wreg(cpu, rd, result32);
        } else {
            write_sp_or_xreg(cpu, rd, result32 as u64);
        }
    }
    Ok(StepOut::default())
}

fn exec_move_wide(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opc = bits(insn, 30, 29);
    let hw = bits(insn, 22, 21);
    let imm16 = bits(insn, 20, 5) as u64;
    let rd = bits(insn, 4, 0);
    let shift = hw * 16;
    let shifted = imm16 << shift;

    match opc {
        0b00 => {
            let val = !shifted;
            if sf != 0 {
                write_xreg(cpu, rd, val);
            } else {
                write_wreg(cpu, rd, val as u32);
            }
        }
        0b10 => {
            if sf != 0 {
                write_xreg(cpu, rd, shifted);
            } else {
                write_wreg(cpu, rd, shifted as u32);
            }
        }
        0b11 => {
            let mask = 0xFFFFu64 << shift;
            if sf != 0 {
                let old = read_xreg(cpu, rd);
                write_xreg(cpu, rd, (old & !mask) | shifted);
            } else {
                let old = read_wreg(cpu, rd) as u64;
                write_wreg(cpu, rd, ((old & !mask) | shifted) as u32);
            }
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("movwide opc={}", opc),
                addr: pc,
            });
        }
    }
    Ok(StepOut::default())
}

fn exec_bitfield(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opc = bits(insn, 30, 29);
    let immr = bits(insn, 21, 16);
    let imms = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let regsize = if sf != 0 { 64u32 } else { 32u32 };

    let src = if sf != 0 { read_xreg(cpu, rn) } else { read_wreg(cpu, rn) as u64 };

    match opc {
        0b00 => {
            let bot = if imms >= immr {
                (src >> immr) & ((1u64 << (imms - immr + 1)) - 1)
            } else {
                let low = src & ((1u64 << (imms + 1)) - 1);
                low << (regsize - immr)
            };
            let topbit = (bot >> imms) & 1;
            let result = if topbit != 0 {
                bot | !((1u64 << (imms + 1)) - 1)
            } else {
                bot
            };
            if sf != 0 {
                write_xreg(cpu, rd, result);
            } else {
                write_wreg(cpu, rd, result as u32);
            }
        }
        0b01 => {
            let dst = if sf != 0 { read_xreg(cpu, rd) } else { read_wreg(cpu, rd) as u64 };
            let result = if imms >= immr {
                let width = imms - immr + 1;
                let extracted = (src >> immr) & ((1u64 << width) - 1);
                let mask = (1u64 << width) - 1;
                (dst & !mask) | extracted
            } else {
                let lsb = regsize - immr;
                let width = imms + 1;
                let mask = ((1u64 << width) - 1) << lsb;
                let inserted = (src & ((1u64 << width) - 1)) << lsb;
                (dst & !mask) | inserted
            };
            if sf != 0 {
                write_xreg(cpu, rd, result);
            } else {
                write_wreg(cpu, rd, result as u32);
            }
        }
        0b10 => {
            let result = if imms >= immr {
                (src >> immr) & ((1u64 << (imms - immr + 1)) - 1)
            } else {
                let low = src & ((1u64 << (imms + 1)) - 1);
                low << (regsize - immr)
            };
            if sf != 0 {
                write_xreg(cpu, rd, result);
            } else {
                write_wreg(cpu, rd, result as u32);
            }
        }
        _ => {
            return Err(crate::Exception::Unimplemented {
                name: format!("bitfield opc={}", opc),
                addr: pc,
            });
        }
    }
    Ok(StepOut::default())
}

fn exec_extract(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let rm = bits(insn, 20, 16);
    let imms = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let hi = read_xreg(cpu, rn);
        let lo = read_xreg(cpu, rm);
        let result = if imms == 0 {
            hi
        } else {
            (hi << (64 - imms)) | (lo >> imms)
        };
        write_xreg(cpu, rd, result);
    } else {
        let hi = read_wreg(cpu, rn);
        let lo = read_wreg(cpu, rm);
        let result = if imms == 0 {
            hi
        } else {
            (hi << (32 - imms)) | (lo >> imms)
        };
        write_wreg(cpu, rd, result);
    }
    Ok(StepOut::default())
}
