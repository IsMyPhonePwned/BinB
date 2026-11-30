//! AES and SHA1/SHA256 crypto extensions (Advanced SIMD).

use crate::cpu::Cpu;
use crate::Exception;

use super::helpers::{bit, bits, read_vreg, write_vreg};
use super::StepOut;

pub(crate) fn try_exec(cpu: &mut Cpu, insn: u32, pc: u64) -> Option<Result<StepOut, Exception>> {
    // AESE/AESD/AESMC/AESIMC: 0100 1110 0010 1000 0xxx 10 Rn Rd
    if bits(insn, 31, 16) == 0b0100_1110_0010_1000 && bits(insn, 11, 10) == 0b10 {
        return Some(exec_aes(cpu, insn, pc));
    }
    // SHA1 / SHA256 three-reg / two-reg crypto
    if bits(insn, 31, 24) == 0b0101_1110 {
        return Some(exec_sha(cpu, insn, pc));
    }
    None
}

fn exec_aes(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    let opcode = bits(insn, 15, 12);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);
    let d = read_vreg(cpu, rd).to_le_bytes();
    let n = read_vreg(cpu, rn).to_le_bytes();
    // AESE/AESD: Vd = AES*(Vd, Vn) — operate on 16-byte state with round key Vn.
    let mut state = d;
    match opcode {
        0b0100 => {
            // AESE: AddRoundKey(Vn) then SubBytes+ShiftRows
            for i in 0..16 {
                state[i] ^= n[i];
            }
            sub_bytes(&mut state);
            shift_rows(&mut state);
        }
        0b0101 => {
            // AESD: AddRoundKey then InvShiftRows+InvSubBytes
            for i in 0..16 {
                state[i] ^= n[i];
            }
            inv_shift_rows(&mut state);
            inv_sub_bytes(&mut state);
        }
        0b0110 => {
            // AESMC — MixColumns on Vn → Vd (Vd ignored as source)
            state = n;
            mix_columns(&mut state);
        }
        0b0111 => {
            state = n;
            inv_mix_columns(&mut state);
        }
        _ => {
            return Err(Exception::Unimplemented {
                name: format!("aes op={opcode:#06b}"),
                addr: pc,
            })
        }
    }
    write_vreg(cpu, rd, u128::from_le_bytes(state));
    Ok(StepOut::default())
}

fn exec_sha(cpu: &mut Cpu, insn: u32, pc: u64) -> Result<StepOut, Exception> {
    let opcode = bits(insn, 15, 12);
    let rm = bits(insn, 20, 16);
    let rn = bits(insn, 9, 5);
    let rd = bits(insn, 4, 0);

    // Two-reg SHA1H: bits[31:16]==0101111000101000, bits[15:10]==000010
    if bits(insn, 31, 16) == 0b0101_1110_0010_1000 && bits(insn, 15, 10) == 0b000010 {
        let n = read_vreg(cpu, rn) as u32;
        write_vreg(cpu, rd, u32::rotate_right(n, 2) as u128);
        return Ok(StepOut::default());
    }

    // Three-reg SHA family — soft model that updates Qd using 32-bit lanes.
    let mut d = v4s(read_vreg(cpu, rd));
    let n = v4s(read_vreg(cpu, rn));
    let m = v4s(read_vreg(cpu, rm));
    match opcode {
        0b0000 => {
            // SHA1C
            let t = sha1_choose(d[1], d[2], d[3])
                .wrapping_add(d[0])
                .wrapping_add(m[0])
                .wrapping_add(n[0]);
            d = [t.rotate_left(5), d[0], d[1].rotate_left(30), d[2]];
        }
        0b0001 => {
            // SHA1P
            let t = sha1_parity(d[1], d[2], d[3])
                .wrapping_add(d[0])
                .wrapping_add(m[0])
                .wrapping_add(n[0]);
            d = [t.rotate_left(5), d[0], d[1].rotate_left(30), d[2]];
        }
        0b0010 => {
            // SHA1M
            let t = sha1_maj(d[1], d[2], d[3])
                .wrapping_add(d[0])
                .wrapping_add(m[0])
                .wrapping_add(n[0]);
            d = [t.rotate_left(5), d[0], d[1].rotate_left(30), d[2]];
        }
        0b0011 => {
            // SHA1SU0
            d[0] = d[0] ^ n[1] ^ m[2];
            d[1] = d[1] ^ n[2] ^ m[3];
            d[2] = d[2] ^ n[3] ^ m[0];
            d[3] = d[3] ^ n[0] ^ m[1];
        }
        0b0100 => {
            // SHA256H — simplified compression step into Qd
            let t1 = d[3]
                .wrapping_add(sigma1(d[0]))
                .wrapping_add(sha1_choose(d[0], d[1], d[2]))
                .wrapping_add(m[0])
                .wrapping_add(n[0]);
            let t2 = sigma0(d[0]).wrapping_add(sha1_maj(d[0], d[1], d[2]));
            d = [
                t1.wrapping_add(t2),
                d[0],
                d[1],
                d[2].wrapping_add(t1),
            ];
        }
        0b0101 => {
            // SHA256H2
            let t1 = d[3]
                .wrapping_add(sigma1(n[0]))
                .wrapping_add(sha1_choose(n[0], n[1], n[2]))
                .wrapping_add(m[0]);
            d = [d[0].wrapping_add(t1), d[1], d[2], d[3]];
        }
        0b0110 => {
            // SHA256SU0
            d[0] = d[0].wrapping_add(sigma0(d[1]));
            d[1] = d[1].wrapping_add(sigma0(d[2]));
            d[2] = d[2].wrapping_add(sigma0(d[3]));
            d[3] = d[3].wrapping_add(sigma0(n[0]));
        }
        0b0111 => {
            // SHA256SU1
            d[0] = d[0].wrapping_add(sigma1(m[2])).wrapping_add(n[1]);
            d[1] = d[1].wrapping_add(sigma1(m[3])).wrapping_add(n[2]);
            d[2] = d[2].wrapping_add(sigma1(d[0])).wrapping_add(n[3]);
            d[3] = d[3].wrapping_add(sigma1(d[1])).wrapping_add(m[0]);
        }
        _ => {
            return Err(Exception::Unimplemented {
                name: format!("sha op={opcode:#06b}"),
                addr: pc,
            })
        }
    }
    write_vreg(cpu, rd, from_v4s(d));
    let _ = bit(insn, 29);
    Ok(StepOut::default())
}

fn v4s(v: u128) -> [u32; 4] {
    [
        v as u32,
        (v >> 32) as u32,
        (v >> 64) as u32,
        (v >> 96) as u32,
    ]
}
fn from_v4s(w: [u32; 4]) -> u128 {
    w[0] as u128 | ((w[1] as u128) << 32) | ((w[2] as u128) << 64) | ((w[3] as u128) << 96)
}
fn sha1_choose(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}
fn sha1_parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}
fn sha1_maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}
fn sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
fn sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

// ── AES tables ─────────────────────────────────────────────────────────────

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}
fn inv_sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = INV_SBOX[*b as usize];
    }
}
fn shift_rows(s: &mut [u8; 16]) {
    // column-major AES state
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}
fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
}
fn xtime(x: u8) -> u8 {
    let hi = x & 0x80;
    let y = x << 1;
    if hi != 0 {
        y ^ 0x1b
    } else {
        y
    }
}
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3;
        s[i + 1] = a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
        s[i + 2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3;
        s[i + 3] = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
    }
}
fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = mul(a0, 0x0e) ^ mul(a1, 0x0b) ^ mul(a2, 0x0d) ^ mul(a3, 0x09);
        s[i + 1] = mul(a0, 0x09) ^ mul(a1, 0x0e) ^ mul(a2, 0x0b) ^ mul(a3, 0x0d);
        s[i + 2] = mul(a0, 0x0d) ^ mul(a1, 0x09) ^ mul(a2, 0x0e) ^ mul(a3, 0x0b);
        s[i + 3] = mul(a0, 0x0b) ^ mul(a1, 0x0d) ^ mul(a2, 0x09) ^ mul(a3, 0x0e);
    }
}
