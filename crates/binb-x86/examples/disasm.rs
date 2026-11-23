//! Disassemble hex bytes with the interpreter's decoder, showing which
//! CPUID feature each instruction needs and whether the baseline (SSE2-only)
//! CPU model would run it.
//!
//!     cargo run -p binb-x86 --example disasm
//!     cargo run -p binb-x86 --example disasm -- 660f3a63c108 f30fb8c1
//!     cargo run -p binb-x86 --example disasm -- --32 cd80

use binb_mem::{Memory, Perms};
use binb_x86::iced_x86::{CpuidFeature, Formatter, IntelFormatter};
use binb_x86::{decode_at, step, Cpu, CpuidModel, Exception, Mode};

const BASE: u64 = 0x40_1000;

/// A few lines of glibc-style string code using every SSE level.
const SAMPLE: &str = "
    66 0f ef c0             pxor xmm0, xmm0
    66 0f 74 0f             pcmpeqb xmm1, [rdi]
    66 0f d7 c1             pmovmskb eax, xmm1
    66 0f 38 00 c1          pshufb xmm0, xmm1
    66 0f 3a 63 07 08       pcmpistri xmm0, [rdi], 8
    f3 0f b8 c1             popcnt eax, ecx
    f2 0f 51 c0             sqrtsd xmm0, xmm0
    f3 48 0f bc c7          tzcnt rax, rdi
    0f 05                   syscall
";

fn parse_hex(s: &str) -> Vec<u8> {
    let digits: String = s
        .lines()
        .map(|l| l.trim().split("  ").next().unwrap_or(""))
        .flat_map(|l| l.chars())
        .filter(char::is_ascii_hexdigit)
        .collect();
    assert!(digits.len() & 1 == 0, "odd number of hex digits");
    (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap()).collect()
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mode = if args.first().is_some_and(|a| a == "--32") {
        args.remove(0);
        Mode::Bits32
    } else {
        Mode::Bits64
    };
    let sample = args.is_empty();
    let bytes = parse_hex(&if sample { SAMPLE.to_string() } else { args.join(" ") });

    let mut mem = Memory::new();
    mem.map(BASE, (bytes.len() as u64 + 15 + 0xFFF) & !0xFFF, Perms::RX);
    mem.poke(BASE, &bytes).unwrap();
    let mut cpu = Cpu::new(mode);
    let mut fmt = IntelFormatter::new();
    fmt.options_mut().set_hex_prefix("0x");
    fmt.options_mut().set_hex_suffix("");
    fmt.options_mut().set_uppercase_hex(false);
    fmt.options_mut().set_space_after_operand_separator(true);

    let mut addr = BASE;
    let mut lines = Vec::new();
    while addr < BASE + bytes.len() as u64 {
        let insn = match decode_at(&mut cpu, &mut mem, addr) {
            Ok(i) => i,
            Err(e) => {
                println!("{addr:#x}  <{e:?}>");
                break;
            }
        };
        let mut text = String::new();
        fmt.format(&insn, &mut text);
        let raw = &bytes[(addr - BASE) as usize..][..insn.len()];
        let features: Vec<String> = insn
            .cpuid_features()
            .iter()
            .filter(|f| !matches!(f, CpuidFeature::INTEL8086 | CpuidFeature::INTEL386 | CpuidFeature::X64))
            .map(|f| format!("{f:?}"))
            .collect();

        // Would an SSE2-only CPU execute it? Run it on a scratch copy.
        let mut old = Cpu::new(mode);
        old.cpuid = CpuidModel::BASELINE;
        old.rip = addr;
        let baseline = match step(&mut old, &mut mem.clone()) {
            Err(Exception::InvalidOpcode) => "#UD on baseline",
            _ => "",
        };
        let hex: Vec<String> = raw.iter().map(|b| format!("{b:02x}")).collect();
        println!("{addr:#x}  {:<24}{text:<32}{:<10}{baseline}", hex.join(" "), features.join(","));
        lines.push((text, baseline));
        addr += insn.len() as u64;
    }

    if sample {
        assert_eq!(lines.len(), 9);
        assert_eq!(lines[4].0, "pcmpistri xmm0, [rdi], 8");
        let ud: Vec<&str> = lines.iter().filter(|l| !l.1.is_empty()).map(|l| l.0.as_str()).collect();
        // TZCNT is REP BSF, so an old CPU runs it (as BSF) instead of faulting.
        assert_eq!(ud, ["pshufb xmm0, xmm1", "pcmpistri xmm0, [rdi], 8", "popcnt eax, ecx"]);
    }
}
