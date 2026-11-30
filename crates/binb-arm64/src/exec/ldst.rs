//! Load/store instructions (LDR, STR, LDP, STP, exclusive, SIMD/FP).

use crate::cpu::Cpu;
use binb_mem::Memory;

use super::helpers::{
    bit, bits, extend_reg, read_dreg, read_sp_or_xreg, read_vreg, read_wreg, read_xreg,
    read_sreg, sign_extend, write_breg, write_dreg, write_hreg, write_sp_or_xreg, write_sreg,
    write_vreg, write_wreg, write_xreg,
};
use super::{lse, StepOut};

pub(crate) fn exec_ldst(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    // ARMv8.1 LSE before exclusive / generic LDR/STR.
    if lse::is_atomic_rmw(insn) {
        return lse::exec_atomic_rmw(cpu, mem, insn, pc);
    }
    if lse::is_cas(insn) {
        return lse::exec_cas(cpu, mem, insn, pc);
    }

    if bits(insn, 29, 27) == 0b101 && bit(insn, 26) == 1 {
        let opc = bits(insn, 31, 30);
        let is_load = bit(insn, 22) != 0;
        let mode = bits(insn, 24, 23);
        let imm7 = bits(insn, 21, 15);
        let rt2 = bits(insn, 14, 10);
        let rn = bits(insn, 9, 5);
        let rt = bits(insn, 4, 0);

        let scale = match opc {
            0b00 => 2u32,
            0b01 => 3,
            0b10 => 4,
            _ => return Err(crate::Exception::Unimplemented { name: format!("ldp_stp_simd opc={}", opc), addr: pc }),
        };
        let size = 1u64 << scale;
        let offset = sign_extend((imm7 as u64) << scale, 7 + scale) as i64;
        let base = read_sp_or_xreg(cpu, rn);
        let addr = match mode {
            0b01 => base,
            0b11 => (base as i64 + offset) as u64,
            0b10 => (base as i64 + offset) as u64,
            _ => return Err(crate::Exception::Unimplemented { name: format!("ldp_stp_simd mode={}", mode), addr: pc }),
        };

        if is_load {
            match scale {
                2 => { let v1 = mem.read_u32(addr)?; let v2 = mem.read_u32(addr + size)?; write_sreg(cpu, rt, v1); write_sreg(cpu, rt2, v2); }
                3 => { let v1 = mem.read_u64(addr)?; let v2 = mem.read_u64(addr + size)?; write_dreg(cpu, rt, v1); write_dreg(cpu, rt2, v2); }
                4 => { let v1 = mem.read_u128(addr)?; let v2 = mem.read_u128(addr + size)?; write_vreg(cpu, rt, v1); write_vreg(cpu, rt2, v2); }
                _ => unreachable!(),
            }
        } else {
            match scale {
                2 => { let v1 = read_sreg(cpu, rt); let v2 = read_sreg(cpu, rt2); mem.write_u32(addr, v1)?; mem.write_u32(addr + size, v2)?; }
                3 => { let v1 = read_dreg(cpu, rt); let v2 = read_dreg(cpu, rt2); mem.write_u64(addr, v1)?; mem.write_u64(addr + size, v2)?; }
                4 => { let v1 = read_vreg(cpu, rt); let v2 = read_vreg(cpu, rt2); mem.write_u128(addr, v1)?; mem.write_u128(addr + size, v2)?; }
                _ => unreachable!(),
            }
        }
        if mode == 0b01 || mode == 0b11 {
            write_sp_or_xreg(cpu, rn, (base as i64 + offset) as u64);
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 29, 27) == 0b101 && bit(insn, 26) == 0 {
        let opc = bits(insn, 31, 30);
        let is_load = bit(insn, 22) != 0;
        let mode = bits(insn, 24, 23);
        let imm7 = bits(insn, 21, 15);
        let rt2 = bits(insn, 14, 10);
        let rn = bits(insn, 9, 5);
        let rt = bits(insn, 4, 0);

        let (scale, is_signed) = match opc {
            0b00 => (2u32, false),
            0b01 => (2, true),
            0b10 => (3, false),
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("ldst_pair opc={}", opc),
                addr: pc,
            }),
        };

        let size = 1u64 << scale;
        let offset = sign_extend((imm7 as u64) << scale, 7 + scale) as i64;
        let base = read_sp_or_xreg(cpu, rn);

        let addr = match mode {
            0b01 => base,
            0b11 => (base as i64 + offset) as u64,
            0b10 => (base as i64 + offset) as u64,
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("ldst_pair mode={}", mode),
                addr: pc,
            }),
        };

        if is_load {
            if scale == 3 {
                let v1 = mem.read_u64(addr)?;
                let v2 = mem.read_u64(addr + size)?;
                write_xreg(cpu, rt, v1);
                write_xreg(cpu, rt2, v2);
            } else {
                let v1 = mem.read_u32(addr)?;
                let v2 = mem.read_u32(addr + size)?;
                if is_signed {
                    write_xreg(cpu, rt, v1 as i32 as i64 as u64);
                    write_xreg(cpu, rt2, v2 as i32 as i64 as u64);
                } else {
                    write_wreg(cpu, rt, v1);
                    write_wreg(cpu, rt2, v2);
                }
            }
        } else {
            if scale == 3 {
                let v1 = read_xreg(cpu, rt);
                let v2 = read_xreg(cpu, rt2);
                mem.write_u64(addr, v1)?;
                mem.write_u64(addr + size, v2)?;
            } else {
                let v1 = read_wreg(cpu, rt);
                let v2 = read_wreg(cpu, rt2);
                mem.write_u32(addr, v1)?;
                mem.write_u32(addr + size, v2)?;
            }
        }

        if mode == 0b01 || mode == 0b11 {
            let wb = (base as i64 + offset) as u64;
            write_sp_or_xreg(cpu, rn, wb);
        }
        return Ok(StepOut::default());
    }

    // Load/store register (unsigned immediate): bit[24]=1
    // (both V=0 GPR and V=1 SIMD/FP)
    if bits(insn, 29, 27) == 0b111 && bit(insn, 24) == 1 {
        return exec_ldst_unsigned_imm(cpu, mem, insn, pc);
    }

    // V=1 (SIMD/FP) with bit[24]=0:
    //   bit[21]=1 → register offset, bit[21]=0 → pre/post/unscaled
    if bits(insn, 29, 27) == 0b111 && bit(insn, 26) == 1 && bit(insn, 24) == 0 && bit(insn, 21) == 1 {
        return exec_ldst_simd_reg(cpu, mem, insn, pc);
    }

    if bits(insn, 29, 27) == 0b111 && bit(insn, 26) == 1 && bit(insn, 24) == 0 && bit(insn, 21) == 0 {
        return exec_ldst_simd_prepost(cpu, mem, insn, pc);
    }

    // V=0 (GPR) with bit[24]=0:
    //   bit[21]=0 → pre/post/unscaled, bit[21]=1 → register offset
    if bits(insn, 29, 27) == 0b111 && bit(insn, 26) == 0 && bit(insn, 24) == 0 && bit(insn, 21) == 0 {
        return exec_ldst_imm_prepost(cpu, mem, insn, pc);
    }

    if bits(insn, 29, 27) == 0b111 && bit(insn, 26) == 0 && bit(insn, 24) == 0 && bit(insn, 21) == 1 {
        return exec_ldst_reg(cpu, mem, insn, pc);
    }

    if bits(insn, 29, 27) == 0b011 && bit(insn, 26) == 1 {
        let opc = bits(insn, 31, 30);
        let imm19 = bits(insn, 23, 5) as u64;
        let rt = bits(insn, 4, 0);
        let offset = sign_extend(imm19 << 2, 21);
        let addr = pc.wrapping_add(offset);
        match opc {
            0b00 => { let val = mem.read_u32(addr)?; write_sreg(cpu, rt, val); }
            0b01 => { let val = mem.read_u64(addr)?; write_dreg(cpu, rt, val); }
            0b10 => { let val = mem.read_u128(addr)?; write_vreg(cpu, rt, val); }
            _ => return Err(crate::Exception::Unimplemented { name: format!("ldr_literal_simd opc={}", opc), addr: pc }),
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 29, 27) == 0b011 && bit(insn, 26) == 0 {
        let opc = bits(insn, 31, 30);
        let imm19 = bits(insn, 23, 5) as u64;
        let rt = bits(insn, 4, 0);
        let offset = sign_extend(imm19 << 2, 21);
        let addr = pc.wrapping_add(offset);

        match opc {
            0b00 => { let val = mem.read_u32(addr)?; write_wreg(cpu, rt, val); }
            0b01 => { let val = mem.read_u64(addr)?; write_xreg(cpu, rt, val); }
            0b10 => { let val = mem.read_u32(addr)? as i32 as i64 as u64; write_xreg(cpu, rt, val); }
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("ldr_literal opc={}", opc),
                addr: pc,
            }),
        }
        return Ok(StepOut::default());
    }

    if bits(insn, 29, 24) == 0b001000 {
        return exec_ldst_exclusive(cpu, mem, insn, pc);
    }

    Err(crate::Exception::Unimplemented {
        name: format!("ldst {:#010x}", insn),
        addr: pc,
    })
}

fn exec_ldst_unsigned_imm(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let size = bits(insn, 31, 30);
    let v = bit(insn, 26);
    let opc = bits(insn, 23, 22);
    let imm12 = bits(insn, 21, 10) as u64;
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    if v != 0 {
        let scale = if opc == 0b00 || opc == 0b01 {
            match size {
                0b00 => 0u32,
                0b01 => 1,
                0b10 => 2,
                0b11 => 3,
                _ => unreachable!(),
            }
        } else {
            4u32
        };
        let offset = imm12 << scale;
        let base = read_sp_or_xreg(cpu, rn);
        let addr = base.wrapping_add(offset as u64);

        match (size, opc) {
            (0b00, 0b00) => { let val = read_vreg(cpu, rt) as u8; mem.write_u8(addr, val)?; }
            (0b01, 0b00) => { let val = read_vreg(cpu, rt) as u16; mem.write_u16(addr, val)?; }
            (0b10, 0b00) => { let val = read_sreg(cpu, rt); mem.write_u32(addr, val)?; }
            (0b11, 0b00) => { let val = read_dreg(cpu, rt); mem.write_u64(addr, val)?; }
            (0b00, 0b01) => { let val = mem.read_u8(addr)?; write_breg(cpu, rt, val); }
            (0b01, 0b01) => { let val = mem.read_u16(addr)?; write_hreg(cpu, rt, val); }
            (0b10, 0b01) => { let val = mem.read_u32(addr)?; write_sreg(cpu, rt, val); }
            (0b11, 0b01) => { let val = mem.read_u64(addr)?; write_dreg(cpu, rt, val); }
            (0b00, 0b10) => { let val = read_vreg(cpu, rt); mem.write_u128(addr, val)?; }
            (0b00, 0b11) => { let val = mem.read_u128(addr)?; write_vreg(cpu, rt, val); }
            _ => return Err(crate::Exception::Unimplemented {
                name: format!("ldst_simd_uimm sz={} opc={}", size, opc),
                addr: pc,
            }),
        }
        return Ok(StepOut::default());
    }

    let scale = size;
    let offset = imm12 << scale;
    let base = read_sp_or_xreg(cpu, rn);
    let addr = base.wrapping_add(offset as u64);

    match (size, opc) {
        (0, 0b00) => { let v = read_wreg(cpu, rt) as u8; mem.write_u8(addr, v)?; }
        (0, 0b01) => { let v = mem.read_u8(addr)?; write_wreg(cpu, rt, v as u32); }
        (0, 0b10) => { let v = mem.read_u8(addr)? as i8 as i64 as u64; write_xreg(cpu, rt, v); }
        (0, 0b11) => { let v = mem.read_u8(addr)? as i8 as i32 as u32; write_wreg(cpu, rt, v); }
        (1, 0b00) => { let v = read_wreg(cpu, rt) as u16; mem.write_u16(addr, v)?; }
        (1, 0b01) => { let v = mem.read_u16(addr)?; write_wreg(cpu, rt, v as u32); }
        (1, 0b10) => { let v = mem.read_u16(addr)? as i16 as i64 as u64; write_xreg(cpu, rt, v); }
        (1, 0b11) => { let v = mem.read_u16(addr)? as i16 as i32 as u32; write_wreg(cpu, rt, v); }
        (2, 0b00) => { let v = read_wreg(cpu, rt); mem.write_u32(addr, v)?; }
        (2, 0b01) => { let v = mem.read_u32(addr)?; write_wreg(cpu, rt, v); }
        (2, 0b10) => { let v = mem.read_u32(addr)? as i32 as i64 as u64; write_xreg(cpu, rt, v); }
        (3, 0b00) => { let v = read_xreg(cpu, rt); mem.write_u64(addr, v)?; }
        (3, 0b01) => { let v = mem.read_u64(addr)?; write_xreg(cpu, rt, v); }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("ldst_uimm sz={} opc={}", size, opc),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}

fn exec_ldst_imm_prepost(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let size = bits(insn, 31, 30);
    let opc = bits(insn, 23, 22);
    let imm9 = bits(insn, 20, 12);
    let mode = bits(insn, 11, 10);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    let offset = sign_extend(imm9 as u64, 9) as i64;
    let base = read_sp_or_xreg(cpu, rn);

    let addr = match mode {
        0b00 => (base as i64 + offset) as u64,
        0b01 => base,
        0b11 => (base as i64 + offset) as u64,
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("ldst_imm mode={}", mode),
            addr: pc,
        }),
    };

    match (size, opc) {
        (0, 0b00) => { let v = read_wreg(cpu, rt) as u8; mem.write_u8(addr, v)?; }
        (0, 0b01) => { let v = mem.read_u8(addr)?; write_wreg(cpu, rt, v as u32); }
        (0, 0b10) => { let v = mem.read_u8(addr)? as i8 as i64 as u64; write_xreg(cpu, rt, v); }
        (0, 0b11) => { let v = mem.read_u8(addr)? as i8 as i32 as u32; write_wreg(cpu, rt, v); }
        (1, 0b00) => { let v = read_wreg(cpu, rt) as u16; mem.write_u16(addr, v)?; }
        (1, 0b01) => { let v = mem.read_u16(addr)?; write_wreg(cpu, rt, v as u32); }
        (1, 0b10) => { let v = mem.read_u16(addr)? as i16 as i64 as u64; write_xreg(cpu, rt, v); }
        (1, 0b11) => { let v = mem.read_u16(addr)? as i16 as i32 as u32; write_wreg(cpu, rt, v); }
        (2, 0b00) => { let v = read_wreg(cpu, rt); mem.write_u32(addr, v)?; }
        (2, 0b01) => { let v = mem.read_u32(addr)?; write_wreg(cpu, rt, v); }
        (2, 0b10) => { let v = mem.read_u32(addr)? as i32 as i64 as u64; write_xreg(cpu, rt, v); }
        (3, 0b00) => { let v = read_xreg(cpu, rt); mem.write_u64(addr, v)?; }
        (3, 0b01) => { let v = mem.read_u64(addr)?; write_xreg(cpu, rt, v); }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("ldst_prepost sz={} opc={}", size, opc),
            addr: pc,
        }),
    }

    if mode == 0b01 || mode == 0b11 {
        let wb = (base as i64 + offset) as u64;
        write_sp_or_xreg(cpu, rn, wb);
    }
    Ok(StepOut::default())
}

fn exec_ldst_reg(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let size = bits(insn, 31, 30);
    let opc = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let option = bits(insn, 15, 13);
    let s = bit(insn, 12);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    let base = read_sp_or_xreg(cpu, rn);
    let index_val = read_xreg(cpu, rm);
    let extended = extend_reg(index_val, option, if s != 0 { size } else { 0 });
    let addr = base.wrapping_add(extended);

    match (size, opc) {
        (0, 0b00) => { let v = read_wreg(cpu, rt) as u8; mem.write_u8(addr, v)?; }
        (0, 0b01) => { let v = mem.read_u8(addr)?; write_wreg(cpu, rt, v as u32); }
        (0, 0b10) => { let v = mem.read_u8(addr)? as i8 as i64 as u64; write_xreg(cpu, rt, v); }
        (1, 0b00) => { let v = read_wreg(cpu, rt) as u16; mem.write_u16(addr, v)?; }
        (1, 0b01) => { let v = mem.read_u16(addr)?; write_wreg(cpu, rt, v as u32); }
        (1, 0b10) => { let v = mem.read_u16(addr)? as i16 as i64 as u64; write_xreg(cpu, rt, v); }
        (2, 0b00) => { let v = read_wreg(cpu, rt); mem.write_u32(addr, v)?; }
        (2, 0b01) => { let v = mem.read_u32(addr)?; write_wreg(cpu, rt, v); }
        (2, 0b10) => { let v = mem.read_u32(addr)? as i32 as i64 as u64; write_xreg(cpu, rt, v); }
        (3, 0b00) => { let v = read_xreg(cpu, rt); mem.write_u64(addr, v)?; }
        (3, 0b01) => { let v = mem.read_u64(addr)?; write_xreg(cpu, rt, v); }
        _ => return Err(crate::Exception::Unimplemented {
            name: format!("ldst_reg sz={} opc={}", size, opc),
            addr: pc,
        }),
    }
    Ok(StepOut::default())
}

fn exec_ldst_exclusive(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let size = bits(insn, 31, 30);
    let l = bit(insn, 22);
    let rs = bits(insn, 20, 16);
    let o0 = bit(insn, 15); // 1 = pair (LDXP/STXP)
    let rt2 = bits(insn, 14, 10);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    let addr = read_sp_or_xreg(cpu, rn);
    let bytes: u8 = if o0 != 0 {
        // Pair: 2×32 or 2×64
        if size < 2 {
            return Err(crate::Exception::Unimplemented {
                name: format!("exclusive pair size={size}"),
                addr: pc,
            });
        }
        (1u8 << size) * 2
    } else {
        1u8 << size
    };

    if l != 0 {
        // LDXR / LDAXR / LDXP / LDAXP — mark exclusive monitor.
        if o0 != 0 {
            if size == 2 {
                let lo = mem.read_u32(addr)?;
                let hi = mem.read_u32(addr.wrapping_add(4))?;
                write_wreg(cpu, rt, lo);
                write_wreg(cpu, rt2, hi);
            } else {
                let lo = mem.read_u64(addr)?;
                let hi = mem.read_u64(addr.wrapping_add(8))?;
                write_xreg(cpu, rt, lo);
                write_xreg(cpu, rt2, hi);
            }
        } else {
            match size {
                0 => {
                    let v = mem.read_u8(addr)?;
                    write_wreg(cpu, rt, v as u32);
                }
                1 => {
                    let v = mem.read_u16(addr)?;
                    write_wreg(cpu, rt, v as u32);
                }
                2 => {
                    let v = mem.read_u32(addr)?;
                    write_wreg(cpu, rt, v);
                }
                3 => {
                    let v = mem.read_u64(addr)?;
                    write_xreg(cpu, rt, v);
                }
                _ => {}
            }
        }
        cpu.mark_exclusive(addr, bytes);
    } else {
        // STXR / STLXR / STXP / STLXP — succeed only if monitor matches.
        let ok = cpu.check_exclusive(addr, bytes);
        if ok {
            if o0 != 0 {
                if size == 2 {
                    mem.write_u32(addr, read_wreg(cpu, rt))?;
                    mem.write_u32(addr.wrapping_add(4), read_wreg(cpu, rt2))?;
                } else {
                    mem.write_u64(addr, read_xreg(cpu, rt))?;
                    mem.write_u64(addr.wrapping_add(8), read_xreg(cpu, rt2))?;
                }
            } else {
                match size {
                    0 => mem.write_u8(addr, read_wreg(cpu, rt) as u8)?,
                    1 => mem.write_u16(addr, read_wreg(cpu, rt) as u16)?,
                    2 => mem.write_u32(addr, read_wreg(cpu, rt))?,
                    3 => mem.write_u64(addr, read_xreg(cpu, rt))?,
                    _ => {}
                }
            }
            write_wreg(cpu, rs, 0);
        } else {
            write_wreg(cpu, rs, 1);
        }
    }
    Ok(StepOut::default())
}

fn exec_ldst_simd_reg(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    // LDR/STR (SIMD, register offset):
    // size|opc|111|V=1|00|1|Rm|option|S|10|Rn|Rt
    let size = bits(insn, 31, 30);
    let opc = bits(insn, 23, 22);
    let rm = bits(insn, 20, 16);
    let option = bits(insn, 15, 13);
    let s = bit(insn, 12);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    // Determine register width (scale) for shift
    let scale = if opc & 0b10 != 0 { 4u32 } else { size };

    let base = read_sp_or_xreg(cpu, rn);
    let index_val = read_xreg(cpu, rm);
    let offset = extend_reg(index_val, option, if s != 0 { scale } else { 0 });
    let addr = base.wrapping_add(offset);

    match (size, opc) {
        (0b00, 0b00) => { let v = read_vreg(cpu, rt) as u8; mem.write_u8(addr, v)?; }
        (0b01, 0b00) => { let v = read_vreg(cpu, rt) as u16; mem.write_u16(addr, v)?; }
        (0b10, 0b00) => { let v = read_sreg(cpu, rt); mem.write_u32(addr, v)?; }
        (0b11, 0b00) => { let v = read_dreg(cpu, rt); mem.write_u64(addr, v)?; }
        (0b00, 0b01) => { let v = mem.read_u8(addr)?; write_breg(cpu, rt, v); }
        (0b01, 0b01) => { let v = mem.read_u16(addr)?; write_hreg(cpu, rt, v); }
        (0b10, 0b01) => { let v = mem.read_u32(addr)?; write_sreg(cpu, rt, v); }
        (0b11, 0b01) => { let v = mem.read_u64(addr)?; write_dreg(cpu, rt, v); }
        (0b00, 0b10) => { let v = read_vreg(cpu, rt); mem.write_u128(addr, v)?; }
        (0b00, 0b11) => { let v = mem.read_u128(addr)?; write_vreg(cpu, rt, v); }
        _ => return Err(crate::Exception::Unimplemented { name: format!("ldst_simd_reg sz={} opc={}", size, opc), addr: pc }),
    }
    Ok(StepOut::default())
}

fn exec_ldst_simd_prepost(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, crate::Exception> {
    let size = bits(insn, 31, 30);
    let opc = bits(insn, 23, 22);
    let imm9 = bits(insn, 20, 12);
    let mode = bits(insn, 11, 10);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);

    let offset = sign_extend(imm9 as u64, 9) as i64;
    let base = read_sp_or_xreg(cpu, rn);

    let addr = match mode {
        0b00 => (base as i64 + offset) as u64,
        0b01 => base,
        0b11 => (base as i64 + offset) as u64,
        _ => return Err(crate::Exception::Unimplemented { name: format!("ldst_simd_prepost mode={}", mode), addr: pc }),
    };

    match (size, opc) {
        (0b00, 0b00) => { let v = read_vreg(cpu, rt) as u8; mem.write_u8(addr, v)?; }
        (0b01, 0b00) => { let v = read_vreg(cpu, rt) as u16; mem.write_u16(addr, v)?; }
        (0b10, 0b00) => { let v = read_sreg(cpu, rt); mem.write_u32(addr, v)?; }
        (0b11, 0b00) => { let v = read_dreg(cpu, rt); mem.write_u64(addr, v)?; }
        (0b00, 0b01) => { let v = mem.read_u8(addr)?; write_breg(cpu, rt, v); }
        (0b01, 0b01) => { let v = mem.read_u16(addr)?; write_hreg(cpu, rt, v); }
        (0b10, 0b01) => { let v = mem.read_u32(addr)?; write_sreg(cpu, rt, v); }
        (0b11, 0b01) => { let v = mem.read_u64(addr)?; write_dreg(cpu, rt, v); }
        (0b00, 0b10) => { let v = read_vreg(cpu, rt); mem.write_u128(addr, v)?; }
        (0b00, 0b11) => { let v = mem.read_u128(addr)?; write_vreg(cpu, rt, v); }
        _ => return Err(crate::Exception::Unimplemented { name: format!("ldst_simd_prepost sz={} opc={}", size, opc), addr: pc }),
    }

    if mode == 0b01 || mode == 0b11 {
        write_sp_or_xreg(cpu, rn, (base as i64 + offset) as u64);
    }
    Ok(StepOut::default())
}
