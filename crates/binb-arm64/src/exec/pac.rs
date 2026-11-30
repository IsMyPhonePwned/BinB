//! Pointer authentication (PAC) — user-mode soft model.
//!
//! Deterministic non-QARMA mixer for tests. Keys live on [`Cpu`].

use crate::cpu::Cpu;
use crate::Exception;

use super::helpers::{bits, read_xreg, write_xreg};
use super::StepOut;

const PAC_MASK: u64 = 0x007F_FFFF_0000_0000;
const PAC_SHIFT: u32 = 32;

/// `PAC*` / `AUT*` / `XPAC*` in the `1101101011000001` group (llvm-mc +pauth).
pub(crate) fn try_exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Option<Result<StepOut, Exception>> {
    if bits(insn, 31, 16) != 0b1101_1010_1100_0001 {
        return None;
    }
    Some(exec(cpu, insn, pc))
}

fn exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    let op = bits(insn, 15, 10);
    let rd = bits(insn, 4, 0);
    let rn = bits(insn, 9, 5);
    let src = if rn == 31 {
        read_xreg(cpu, rd)
    } else {
        read_xreg(cpu, rn)
    };

    let key = match op {
        0b001001 | 0b001101 => cpu.apib_key[0] ^ cpu.apib_key[1],
        0b001010 | 0b001110 => cpu.apda_key[0] ^ cpu.apda_key[1],
        0b001011 | 0b001111 => cpu.apdb_key[0] ^ cpu.apdb_key[1],
        _ => cpu.apia_key[0] ^ cpu.apia_key[1],
    };

    let out = match op {
        // PACIZA / PACIAZ / PACIA / PACIB / PACDA / PACDB …
        0b001000 | 0b001001 | 0b001010 | 0b001011 | 0b000100 | 0b000101 | 0b000110 | 0b000111 => {
            pac_insert(src, key)
        }
        // AUTIZA / AUTIA / …
        0b001100 | 0b001101 | 0b001110 | 0b001111 | 0b010010 | 0b010011 => pac_auth(src, key),
        // XPACI / XPACD
        0b010000 | 0b010001 => xpac(src),
        _ => {
            return Err(Exception::Unimplemented {
                name: format!("pac op={op:#08b}"),
                addr: pc,
            })
        }
    };
    write_xreg(cpu, rd, out);
    Ok(StepOut::default())
}

fn pac_code(ptr: u64, key: u64) -> u64 {
    ptr.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(key)
        .rotate_left(17)
        ^ key.wrapping_mul(0xC2B2_AE3D_27D4_EB4F)
}

fn pac_insert(ptr: u64, key: u64) -> u64 {
    let code = (pac_code(ptr & !PAC_MASK, key) << PAC_SHIFT) & PAC_MASK;
    (ptr & !PAC_MASK) | code
}

fn pac_auth(ptr: u64, key: u64) -> u64 {
    let stripped = ptr & !PAC_MASK;
    let expect = (pac_code(stripped, key) << PAC_SHIFT) & PAC_MASK;
    if (ptr & PAC_MASK) == expect {
        stripped
    } else {
        stripped | (1 << 55)
    }
}

fn xpac(ptr: u64) -> u64 {
    ptr & !PAC_MASK
}
