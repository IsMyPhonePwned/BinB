//! Data processing — register (logical, add/sub, conditional, 2-source, 1-source, 3-source).

use crate::cpu::Cpu;
use binb_mem::Memory;

use super::helpers::{
    apply_shift_32, apply_shift_64, bit, bits, check_cond, extend_reg, read_sp_or_xreg, read_wreg,
    read_xreg, write_sp_or_xreg, write_wreg, write_xreg,
};
use super::StepOut;

pub(crate) fn exec_dp_reg(
    cpu: &mut Cpu,
    _mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    if bits(insn, 28, 24) == 0b01010 {
        return exec_logical_shifted(cpu, insn, pc);
    }

    if bits(insn, 28, 24) == 0b01011 && bit(insn, 21) == 0 {
        return exec_add_sub_shifted(cpu, insn, pc);
    }

    if bits(insn, 28, 24) == 0b01011 && bit(insn, 21) == 1 {
        return exec_add_sub_extended(cpu, insn, pc);
    }

    // CCMP / CCMN (conditional compare): bits[28:21] = 11010010
    // Must NOT match CSEL/CSINC (bits[28:21] = 11010100).
    if bits(insn, 28, 21) == 0b11010010 {
        let sf = bit(insn, 31);
        let op = bit(insn, 30);
        let rn = bits(insn, 9, 5);
        let nzcv = bits(insn, 3, 0) as u64;
        let cond = bits(insn, 15, 12);
        let is_imm = bit(insn, 11);

        if check_cond(cpu, cond) {
            let a = if sf != 0 { read_xreg(cpu, rn) } else { read_wreg(cpu, rn) as u64 };
            let b = if is_imm != 0 {
                bits(insn, 20, 16) as u64
            } else {
                let rm = bits(insn, 20, 16);
                if sf != 0 { read_xreg(cpu, rm) } else { read_wreg(cpu, rm) as u64 }
            };

            if sf != 0 {
                let (result, carry, overflow) = if op == 0 {
                    let (r, c) = a.overflowing_add(b);
                    let ov = ((a ^ !b) & (a ^ r)) >> 63 != 0;
                    (r, c, ov)
                } else {
                    let (r, c) = a.overflowing_sub(b);
                    let ov = ((a ^ b) & (a ^ r)) >> 63 != 0;
                    (r, !c, ov)
                };
                cpu.arm64_set_nzcv_64(result, carry, overflow);
            } else {
                let a32 = a as u32;
                let b32 = b as u32;
                let (result, carry, overflow) = if op == 0 {
                    let (r, c) = a32.overflowing_add(b32);
                    let ov = ((a32 ^ !b32) & (a32 ^ r)) >> 31 != 0;
                    (r, c, ov)
                } else {
                    let (r, c) = a32.overflowing_sub(b32);
                    let ov = ((a32 ^ b32) & (a32 ^ r)) >> 31 != 0;
                    (r, !c, ov)
                };
                cpu.arm64_set_nzcv_32(result, carry, overflow);
            }
        } else {
            cpu.pstate = (nzcv & 0xF) << 28;
        }
        return Ok(StepOut::default());
    }

    // CSEL / CSINC / CSINV / CSNEG: bits[28:21] = 11010100
    if bits(insn, 28, 21) == 0b11010100 {
        let sf = bit(insn, 31);
        let op = bit(insn, 30);
        let op2 = bit(insn, 10);
        let rm = bits(insn, 20, 16);
        let cond = bits(insn, 15, 12);
        let rn = bits(insn, 9, 5);
        let rd = bits(insn, 4, 0);

        let cond_met = check_cond(cpu, cond);
        let val = if sf != 0 {
            let a = read_xreg(cpu, rn);
            let b = read_xreg(cpu, rm);
            if cond_met {
                a
            } else {
                match (op, op2) {
                    (0, 0) => b,
                    (0, 1) => b.wrapping_add(1),
                    (1, 0) => !b,
                    (1, 1) => (!b).wrapping_add(1),
                    _ => b,
                }
            }
        } else {
            let a = read_wreg(cpu, rn) as u64;
            let b = read_wreg(cpu, rm) as u64;
            let r = if cond_met {
                a
            } else {
                match (op, op2) {
                    (0, 0) => b,
                    (0, 1) => b.wrapping_add(1),
                    (1, 0) => !b & 0xFFFF_FFFF,
                    (1, 1) => ((!b).wrapping_add(1)) & 0xFFFF_FFFF,
                    _ => b,
                }
            };
            r & 0xFFFF_FFFF
        };

        if sf != 0 {
            write_xreg(cpu, rd, val);
        } else {
            write_wreg(cpu, rd, val as u32);
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 28, 21) == 0b11010110 {
        return exec_dp_2src(cpu, insn, pc);
    }

    if bits(insn, 30, 21) == 0b1101011001 {
        return exec_dp_1src(cpu, insn, pc);
    }

    if bits(insn, 28, 24) == 0b11011 {
        return exec_dp_3src(cpu, insn, pc);
    }

    Err(crate::Exception::Unimplemented {
        name: format!("dp_reg {:#010x}", insn),
        addr: pc,
    })
}

fn exec_logical_shifted(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opc = bits(insn, 30, 29);
    let shift_type = bits(insn, 23, 22);
    let n = bit(insn, 21);
    let rm = bits(insn, 20, 16);
    let imm6 = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let a = read_xreg(cpu, rn);
        let mut b = read_xreg(cpu, rm);
        b = apply_shift_64(b, shift_type, imm6);
        if n != 0 { b = !b; }

        let result = match opc {
            0b00 => a & b,
            0b01 => a | b,
            0b10 => a ^ b,
            0b11 => {
                let r = a & b;
                cpu.arm64_set_nzcv_64(r, false, false);
                r
            }
            _ => unreachable!(),
        };
        write_xreg(cpu, rd, result);
    } else {
        let a = read_wreg(cpu, rn);
        let mut b = read_wreg(cpu, rm);
        b = apply_shift_32(b, shift_type, imm6);
        if n != 0 { b = !b; }

        let result = match opc {
            0b00 => a & b,
            0b01 => a | b,
            0b10 => a ^ b,
            0b11 => {
                let r = a & b;
                cpu.arm64_set_nzcv_32(r, false, false);
                r
            }
            _ => unreachable!(),
        };
        write_wreg(cpu, rd, result);
    }
    Ok(StepOut::default())
}

fn exec_add_sub_shifted(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let op = bit(insn, 30);
    let s = bit(insn, 29);
    let shift_type = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let imm6 = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let a = read_xreg(cpu, rn);
        let b = apply_shift_64(read_xreg(cpu, rm), shift_type, imm6);
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(b);
            let ov = ((a ^ !b) & (a ^ r)) >> 63 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(b);
            let ov = ((a ^ b) & (a ^ r)) >> 63 != 0;
            (r, !c, ov)
        };
        if s != 0 {
            cpu.arm64_set_nzcv_64(result, carry, overflow);
        }
        write_xreg(cpu, rd, result);
    } else {
        let a = read_wreg(cpu, rn);
        let b = apply_shift_32(read_wreg(cpu, rm), shift_type, imm6);
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(b);
            let ov = ((a ^ !b) & (a ^ r)) >> 31 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(b);
            let ov = ((a ^ b) & (a ^ r)) >> 31 != 0;
            (r, !c, ov)
        };
        if s != 0 {
            cpu.arm64_set_nzcv_32(result, carry, overflow);
        }
        write_wreg(cpu, rd, result);
    }
    Ok(StepOut::default())
}

fn exec_add_sub_extended(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let op = bit(insn, 30);
    let s = bit(insn, 29);
    let rm = bits(insn, 20, 16);
    let option = bits(insn, 15, 13);
    let imm3 = bits(insn, 12, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let a = read_sp_or_xreg(cpu, rn);
        let b = extend_reg(read_xreg(cpu, rm), option, imm3);
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(b);
            let ov = ((a ^ !b) & (a ^ r)) >> 63 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(b);
            let ov = ((a ^ b) & (a ^ r)) >> 63 != 0;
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
        let b = extend_reg(read_xreg(cpu, rm), option, imm3) as u32;
        let (result, carry, overflow) = if op == 0 {
            let (r, c) = a.overflowing_add(b);
            let ov = ((a ^ !b) & (a ^ r)) >> 31 != 0;
            (r, c, ov)
        } else {
            let (r, c) = a.overflowing_sub(b);
            let ov = ((a ^ b) & (a ^ r)) >> 31 != 0;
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

fn exec_dp_2src(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opcode = bits(insn, 15, 10);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let a = read_xreg(cpu, rn);
        let b = read_xreg(cpu, rm);
        let result = match opcode {
            0b000010 => if b == 0 { 0 } else { a / b },
            0b000011 => if b == 0 { 0 } else { ((a as i64).wrapping_div(b as i64)) as u64 },
            0b001000 => a << (b & 63),
            0b001001 => a >> (b & 63),
            0b001010 => ((a as i64) >> (b & 63)) as u64,
            0b001011 => a.rotate_right((b & 63) as u32),
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("dp2src opcode={:#x}", opcode),
                addr: pc,
            }),
        };
        write_xreg(cpu, rd, result);
    } else {
        let a = read_wreg(cpu, rn);
        let b = read_wreg(cpu, rm);
        let result = match opcode {
            0b000010 => if b == 0 { 0 } else { a / b },
            0b000011 => if b == 0 { 0 } else { ((a as i32).wrapping_div(b as i32)) as u32 },
            0b001000 => a << (b & 31),
            0b001001 => a >> (b & 31),
            0b001010 => ((a as i32) >> (b & 31)) as u32,
            0b001011 => a.rotate_right(b & 31),
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("dp2src opcode={:#x}", opcode),
                addr: pc,
            }),
        };
        write_wreg(cpu, rd, result);
    }
    Ok(StepOut::default())
}

fn exec_dp_1src(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let opcode = bits(insn, 15, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    if sf != 0 {
        let val = read_xreg(cpu, rn);
        let result = match opcode {
            0b000000 => val.reverse_bits(),
            0b000001 => val.swap_bytes(),
            0b000010 => {
                let mut r = 0u64;
                for i in 0..4 {
                    let hw = (val >> (i * 16)) & 0xFFFF;
                    r |= ((hw >> 8) | ((hw & 0xFF) << 8)) << (i * 16);
                }
                r
            }
            0b000011 => {
                let lo = (val as u32).swap_bytes() as u64;
                let hi = ((val >> 32) as u32).swap_bytes() as u64;
                (hi << 32) | lo
            }
            0b000100 => val.leading_zeros() as u64,
            0b000101 => {
                if val == 0 || val == u64::MAX {
                    63
                } else {
                    let lz = if (val as i64) < 0 {
                        (!val).leading_zeros()
                    } else {
                        val.leading_zeros()
                    };
                    (lz - 1) as u64
                }
            }
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("dp1src opcode={:#x}", opcode),
                addr: pc,
            }),
        };
        write_xreg(cpu, rd, result);
    } else {
        let val = read_wreg(cpu, rn);
        let result = match opcode {
            0b000000 => val.reverse_bits(),
            0b000001 => val.swap_bytes(),
            0b000010 => {
                let lo = ((val & 0xFF) << 8) | ((val >> 8) & 0xFF);
                let hi = (((val >> 16) & 0xFF) << 8) | ((val >> 24) & 0xFF);
                (hi << 16) | lo
            }
            0b000100 => val.leading_zeros(),
            0b000101 => {
                if val == 0 || val == u32::MAX {
                    31
                } else {
                    let lz = if (val as i32) < 0 {
                        (!val).leading_zeros()
                    } else {
                        val.leading_zeros()
                    };
                    lz - 1
                }
            }
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("dp1src opcode={:#x}", opcode),
                addr: pc,
            }),
        };
        write_wreg(cpu, rd, result);
    }
    Ok(StepOut::default())
}

fn exec_dp_3src(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, crate::Exception> {
    let sf = bit(insn, 31);
    let op31 = bits(insn, 23, 21);
    let o0 = bit(insn, 15);
    let rm = bits(insn, 20, 16);
    let ra = bits(insn, 14, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    match (sf, op31, o0) {
        (1, 0b000, 0) => {
            let a = read_xreg(cpu, ra);
            let n = read_xreg(cpu, rn);
            let m = read_xreg(cpu, rm);
            write_xreg(cpu, rd, a.wrapping_add(n.wrapping_mul(m)));
        }
        (1, 0b000, 1) => {
            let a = read_xreg(cpu, ra);
            let n = read_xreg(cpu, rn);
            let m = read_xreg(cpu, rm);
            write_xreg(cpu, rd, a.wrapping_sub(n.wrapping_mul(m)));
        }
        (0, 0b000, 0) => {
            let a = read_wreg(cpu, ra);
            let n = read_wreg(cpu, rn);
            let m = read_wreg(cpu, rm);
            write_wreg(cpu, rd, a.wrapping_add(n.wrapping_mul(m)));
        }
        (0, 0b000, 1) => {
            let a = read_wreg(cpu, ra);
            let n = read_wreg(cpu, rn);
            let m = read_wreg(cpu, rm);
            write_wreg(cpu, rd, a.wrapping_sub(n.wrapping_mul(m)));
        }
        (1, 0b001, 0) => {
            let a = read_xreg(cpu, ra) as i64;
            let n = read_wreg(cpu, rn) as i32 as i64;
            let m = read_wreg(cpu, rm) as i32 as i64;
            write_xreg(cpu, rd, a.wrapping_add(n.wrapping_mul(m)) as u64);
        }
        (1, 0b001, 1) => {
            let a = read_xreg(cpu, ra) as i64;
            let n = read_wreg(cpu, rn) as i32 as i64;
            let m = read_wreg(cpu, rm) as i32 as i64;
            write_xreg(cpu, rd, a.wrapping_sub(n.wrapping_mul(m)) as u64);
        }
        (1, 0b010, 0) => {
            let n = read_xreg(cpu, rn) as i64 as i128;
            let m = read_xreg(cpu, rm) as i64 as i128;
            write_xreg(cpu, rd, ((n * m) >> 64) as u64);
        }
        (1, 0b101, 0) => {
            let a = read_xreg(cpu, ra);
            let n = read_wreg(cpu, rn) as u64;
            let m = read_wreg(cpu, rm) as u64;
            write_xreg(cpu, rd, a.wrapping_add(n.wrapping_mul(m)));
        }
        (1, 0b101, 1) => {
            let a = read_xreg(cpu, ra);
            let n = read_wreg(cpu, rn) as u64;
            let m = read_wreg(cpu, rm) as u64;
            write_xreg(cpu, rd, a.wrapping_sub(n.wrapping_mul(m)));
        }
        (1, 0b110, 0) => {
            let n = read_xreg(cpu, rn) as u128;
            let m = read_xreg(cpu, rm) as u128;
            write_xreg(cpu, rd, ((n * m) >> 64) as u64);
        }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("dp3src sf={} op31={:#x} o0={}", sf, op31, o0),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}
