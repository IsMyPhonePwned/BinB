//! ARMv8.1 LSE atomics: LDADD/LDCLR/LDEOR/LDSET, SWP, CAS.
//!
//! Single-threaded user-mode: acquire/release bits are ignored; RMW is plain
//! load/modify/store on [`binb_mem::Memory`].

use binb_mem::Memory;

use crate::cpu::Cpu;
use crate::Exception;

use super::helpers::{bit, bits, read_sp_or_xreg, read_wreg, read_xreg, write_wreg, write_xreg};
use super::StepOut;

/// Atomic memory ops (LDADD*/SWP*): `size|111|V=0|00|A|R|1|Rs|o3|opc|00|Rn|Rt`.
/// Verified against `llvm-mc -arch=aarch64 -mattr=+lse`.
pub(crate) fn is_atomic_rmw(insn: u32) -> bool {
    bits(insn, 29, 27) == 0b111
        && bit(insn, 26) == 0
        && bits(insn, 25, 24) == 0b00
        && bit(insn, 21) == 1
        && bits(insn, 11, 10) == 0b00
}

/// CAS*: `size|001000|1|A|1|Rs|R|11111|Rn|Rt`.
///
/// bit23 is fixed `1` (distinguishes from LDXR/STXR); bit22 = acquire, bit15 =
/// release. Encodings checked with llvm-mc (`cas` = `0xc8a07c41` for
/// `cas x0, x1, [x2]`).
pub(crate) fn is_cas(insn: u32) -> bool {
    bits(insn, 29, 24) == 0b001000
        && bit(insn, 23) == 1
        && bit(insn, 21) == 1
        && bits(insn, 14, 10) == 0b11111
}

pub(crate) fn exec_atomic_rmw(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    pc: u64,
) -> Result<StepOut, Exception> {
    let size = bits(insn, 31, 30);
    let rs = bits(insn, 20, 16);
    let o3 = bit(insn, 15);
    let opc = bits(insn, 14, 12);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);
    let addr = read_sp_or_xreg(cpu, rn);

    if size > 3 {
        return Err(Exception::Unimplemented {
            name: format!("lse size={size}"),
            addr: pc,
        });
    }

    let old = load_sized(mem, addr, size)?;
    let src = read_src(cpu, rs, size);

    let new = if o3 != 0 {
        src // SWP*
    } else {
        match opc {
            0b000 => old.wrapping_add(src),      // LDADD
            0b001 => old & !src,                 // LDCLR
            0b010 => old ^ src,                  // LDEOR
            0b011 => old | src,                  // LDSET
            0b100 => max_signed(old, src, size), // LDSMAX
            0b101 => min_signed(old, src, size), // LDSMIN
            0b110 => (old & mask(size)).max(src & mask(size)), // LDUMAX
            0b111 => (old & mask(size)).min(src & mask(size)), // LDUMIN
            _ => unreachable!(),
        }
    };

    store_sized(mem, addr, size, new & mask(size))?;
    write_sized(cpu, rt, size, old);
    Ok(StepOut::default())
}

pub(crate) fn exec_cas(
    cpu: &mut Cpu,
    mem: &mut Memory,
    insn: u32,
    _pc: u64,
) -> Result<StepOut, Exception> {
    let size = bits(insn, 31, 30);
    let rs = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rt = bits(insn, 4, 0);
    let addr = read_sp_or_xreg(cpu, rn);

    let old = load_sized(mem, addr, size)?;
    let cmp = read_src(cpu, rs, size) & mask(size);
    let newdata = read_src(cpu, rt, size) & mask(size);
    let old_masked = old & mask(size);

    if old_masked == cmp {
        store_sized(mem, addr, size, newdata)?;
    }
    // Rs receives the value originally observed in memory.
    write_sized(cpu, rs, size, old);
    Ok(StepOut::default())
}

fn read_src(cpu: &Cpu, idx: u32, size: u32) -> u64 {
    if size == 3 {
        read_xreg(cpu, idx)
    } else {
        read_wreg(cpu, idx) as u64
    }
}

fn mask(size: u32) -> u64 {
    match size {
        0 => 0xFF,
        1 => 0xFFFF,
        2 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

fn load_sized(mem: &Memory, addr: u64, size: u32) -> Result<u64, Exception> {
    Ok(match size {
        0 => mem.read_u8(addr)? as u64,
        1 => mem.read_u16(addr)? as u64,
        2 => mem.read_u32(addr)? as u64,
        3 => mem.read_u64(addr)?,
        _ => 0,
    })
}

fn store_sized(mem: &mut Memory, addr: u64, size: u32, val: u64) -> Result<(), Exception> {
    match size {
        0 => mem.write_u8(addr, val as u8)?,
        1 => mem.write_u16(addr, val as u16)?,
        2 => mem.write_u32(addr, val as u32)?,
        3 => mem.write_u64(addr, val)?,
        _ => {}
    }
    Ok(())
}

fn write_sized(cpu: &mut Cpu, idx: u32, size: u32, val: u64) {
    if size == 3 {
        write_xreg(cpu, idx, val);
    } else {
        write_wreg(cpu, idx, (val & mask(size)) as u32);
    }
}

fn max_signed(a: u64, b: u64, size: u32) -> u64 {
    let sa = sign_ext(a, size);
    let sb = sign_ext(b, size);
    if sa >= sb {
        a & mask(size)
    } else {
        b & mask(size)
    }
}

fn min_signed(a: u64, b: u64, size: u32) -> u64 {
    let sa = sign_ext(a, size);
    let sb = sign_ext(b, size);
    if sa <= sb {
        a & mask(size)
    } else {
        b & mask(size)
    }
}

fn sign_ext(val: u64, size: u32) -> i64 {
    let width = 8u32 << size;
    let shift = 64 - width;
    ((val as i64) << shift) >> shift
}
