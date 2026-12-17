//! Little-endian hex helpers for GDB RSP payloads.

/// Encode a value as little-endian hex (GDB expects target byte order).
pub fn le_hex(val: u64, size: usize) -> String {
    let bytes = val.to_le_bytes();
    let mut s = String::with_capacity(size * 2);
    for &b in &bytes[..size] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let chars: Vec<u8> = hex.bytes().collect();
    let mut i = 0;
    while i + 1 < chars.len() {
        let hi = hex_digit(chars[i]);
        let lo = hex_digit(chars[i + 1]);
        bytes.push((hi << 4) | lo);
        i += 2;
    }
    bytes
}

fn hex_digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

pub fn le_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().take(8).enumerate() {
        val |= (b as u64) << (i * 8);
    }
    val
}

pub fn le_u32(bytes: &[u8]) -> u32 {
    let mut val = 0u32;
    for (i, &b) in bytes.iter().take(4).enumerate() {
        val |= (b as u32) << (i * 8);
    }
    val
}
