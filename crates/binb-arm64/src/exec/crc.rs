//! CRC32 / CRC32C (ARMv8 CRC extension).
//! Encodings verified with `llvm-mc -mattr=+crc`.

use crate::cpu::Cpu;
use crate::Exception;

use super::helpers::{bit, bits, read_wreg, read_xreg, write_wreg};
use super::StepOut;

/// `sf 0 0 11010110 Rm 0100 C sz Rn Rd`
pub(crate) fn try_exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Option<Result<StepOut, Exception>> {
    if bit(insn, 30) != 0 || bits(insn, 28, 21) != 0b1101_0110 {
        return None;
    }
    if bits(insn, 15, 13) != 0b010 {
        return None;
    }
    Some(exec(cpu, insn, pc))
}

fn exec(cpu: &mut Cpu, insn: u32, _pc: u64) -> Result<StepOut, Exception> {
    let sf = bit(insn, 31);
    let rm = bits(insn, 20, 16);
    let c = bit(insn, 12);
    let sz = bits(insn, 11, 10);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    let acc = read_wreg(cpu, rn);
    let data = if sz == 0b11 || sf != 0 {
        read_xreg(cpu, rm)
    } else {
        u64::from(read_wreg(cpu, rm))
    };

    let out = match sz {
        0b00 => crc32_update(acc, &[data as u8], c != 0),
        0b01 => crc32_update(acc, &(data as u16).to_le_bytes(), c != 0),
        0b10 => crc32_update(acc, &(data as u32).to_le_bytes(), c != 0),
        0b11 => crc32_update(acc, &data.to_le_bytes(), c != 0),
        _ => acc,
    };
    write_wreg(cpu, rd, out);
    Ok(StepOut::default())
}

fn crc32_update(mut crc: u32, data: &[u8], castagnoli: bool) -> u32 {
    let poly = if castagnoli { 0x82F6_3B78u32 } else { 0xEDB8_8320u32 };
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc32_differs_from_c() {
        let a = crc32_update(0xFFFF_FFFF, b"123456789", false);
        let b = crc32_update(0xFFFF_FFFF, b"123456789", true);
        assert_ne!(a, b);
    }
}
