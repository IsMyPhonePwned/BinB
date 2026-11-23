#![allow(dead_code)]
//! Shared harness for the reference-model tests: assemble with iced's
//! encoder, run on a fresh-ish CPU, compare against an independent model.

use std::collections::HashMap;
use std::sync::OnceLock;

use binb_mem::{Memory, Perms};
use binb_x86::iced_x86::{Code, Encoder, Instruction, RflagsBits};
use binb_x86::{step, Cpu, Event, Exception, Mode};

pub const CODE: u64 = 0x40_0000;
pub const DATA: u64 = 0x50_0000;

pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
pub const STATUS: u64 = CF | PF | AF | ZF | SF | OF;

/// xorshift64*, seeded per test so failures are reproducible.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn bool(&mut self) -> bool {
        self.next() & 1 != 0
    }

    /// Operand values biased towards flag edge cases for a `bits`-wide op.
    pub fn operand(&mut self, bits: u32) -> u64 {
        let m = mask(bits);
        let sign = 1u64 << (bits - 1);
        let v = match self.below(12) {
            0 => 0,
            1 => 1,
            2 => m,
            3 => sign,
            4 => sign - 1,
            5 => sign + 1,
            6 => self.below(16),
            7 => m - self.below(16),
            8 => 1u64 << self.below(bits as u64),
            9 => 0xF | (self.next() & !0xF),
            _ => self.next(),
        };
        v & m
    }
}

pub fn mask(bits: u32) -> u64 {
    if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

pub fn code(name: &str) -> Code {
    static MAP: OnceLock<HashMap<String, Code>> = OnceLock::new();
    *MAP.get_or_init(|| Code::values().map(|c| (format!("{c:?}"), c)).collect())
        .get(name)
        .unwrap_or_else(|| panic!("no iced Code named {name}"))
}

/// iced's `RflagsBits` layout to the architectural RFLAGS layout.
pub fn arch_flags(iced: u32) -> u64 {
    [(RflagsBits::OF, OF), (RflagsBits::SF, SF), (RflagsBits::ZF, ZF), (RflagsBits::AF, AF),
     (RflagsBits::CF, CF), (RflagsBits::PF, PF), (RflagsBits::DF, DF)]
        .iter()
        .filter(|(i, _)| iced & i != 0)
        .fold(0, |acc, (_, a)| acc | a)
}

pub fn parity(v: u64) -> bool {
    (v as u8).count_ones() & 1 == 0
}

/// ZF, SF and PF of a `bits`-wide result.
pub fn szp(r: u64, bits: u32) -> u64 {
    let r = r & mask(bits);
    let mut f = 0;
    if r == 0 {
        f |= ZF;
    }
    if r >> (bits - 1) & 1 != 0 {
        f |= SF;
    }
    if parity(r) {
        f |= PF;
    }
    f
}

pub struct Machine {
    pub cpu: Cpu,
    pub mem: Memory,
    pub len: usize,
}

impl Machine {
    pub fn new(mode: Mode) -> Self {
        let mut mem = Memory::new();
        mem.map(CODE, 0x1000, Perms::RX);
        mem.map(DATA, 0x2000, Perms::RW);
        let mut cpu = Cpu::new(mode);
        cpu.cpuid.lzcnt = true;
        cpu.cpuid.bmi1 = true;
        Machine { cpu, mem, len: 0 }
    }

    /// Assemble `instrs` at `CODE`; returns the instruction count.
    pub fn load(&mut self, instrs: &[Instruction]) -> usize {
        let mut enc = Encoder::new(self.cpu.mode.bitness());
        let mut ip = CODE;
        for i in instrs {
            ip += enc.encode(i, ip).unwrap_or_else(|e| panic!("encode {:?}: {e}", i.code())) as u64;
        }
        let bytes = enc.take_buffer();
        self.mem.poke(CODE, &bytes).unwrap();
        self.len = instrs.len();
        self.len
    }

    /// Run the loaded instructions from the start; stops at the first event
    /// or exception.
    pub fn run(&mut self) -> Result<Option<Event>, Exception> {
        self.cpu.rip = CODE;
        for _ in 0..self.len {
            if let Some(ev) = step(&mut self.cpu, &mut self.mem)? {
                return Ok(Some(ev));
            }
        }
        Ok(None)
    }
}
