//! Disassemble AArch64 hex bytes with the interpreter's decoder.
//!
//!     cargo run -p binb-arm64 --example disasm
//!     cargo run -p binb-arm64 --example disasm -- a80b80d2 010000d4

use binb_arm64::disasm_at;
use binb_mem::{Memory, Perms};

const BASE: u64 = 0x40_1000;

/// Sample: mov x0,#0 ; mov x8,#93 ; svc #0 ; fmov d0,xzr ; fadd d0,d0,d0
const SAMPLE: &str = "
    00 00 80 d2             mov  x0, #0
    a8 0b 80 d2             mov  x8, #93
    01 00 00 d4             svc  #0
    00 00 67 9e             fmov d0, xzr
    00 28 60 1e             fadd d0, d0, d0
";

fn parse_hex(s: &str) -> Vec<u8> {
    let digits: String = s
        .lines()
        .map(|l| l.trim().split("  ").next().unwrap_or(""))
        .flat_map(|l| l.chars())
        .filter(char::is_ascii_hexdigit)
        .collect();
    assert!(digits.len() & 1 == 0, "odd number of hex digits");
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sample = args.is_empty();
    let bytes = parse_hex(&if sample {
        SAMPLE.to_string()
    } else {
        args.join(" ")
    });

    let mut mem = Memory::new();
    mem.map(BASE, (bytes.len() as u64 + 0xFFF) & !0xFFF, Perms::RX);
    mem.poke(BASE, &bytes).unwrap();

    let mut addr = BASE;
    let mut n = 0;
    while addr < BASE + bytes.len() as u64 {
        let text = disasm_at(&mem, addr);
        let raw = &bytes[(addr - BASE) as usize..]
            [..4.min(bytes.len() - (addr - BASE) as usize)];
        let hex: Vec<String> = raw.iter().map(|b| format!("{b:02x}")).collect();
        println!("{addr:#x}  {:<12}{text}", hex.join(" "));
        addr += 4;
        n += 1;
    }
    if sample {
        assert!(n >= 3);
    }
}
