//! CPUID model: which ISA extensions the virtual CPU advertises.
//!
//! The interpreter implements everything up to SSE4.2 plus a handful of GPR
//! extensions (POPCNT, MOVBE, BMI1, BMI2, LZCNT). It has no AVX register file,
//! so AVX/XSAVE are never advertised and VEX-encoded vector instructions raise
//! #UD. glibc and musl therefore select their SSE2..SSE4.2 code paths.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuidModel {
    pub sse3: bool,
    pub ssse3: bool,
    pub sse4_1: bool,
    pub sse4_2: bool,
    pub popcnt: bool,
    pub cx16: bool,
    pub movbe: bool,
    pub bmi1: bool,
    pub bmi2: bool,
    /// LZCNT (ABM). When absent, `F3 0F BD` executes as BSR, like on real
    /// CPUs that predate the extension.
    pub lzcnt: bool,
}

impl Default for CpuidModel {
    fn default() -> Self {
        Self::V2
    }
}

impl CpuidModel {
    /// x86-64 baseline: SSE2 only.
    pub const BASELINE: CpuidModel = CpuidModel {
        sse3: false,
        ssse3: false,
        sse4_1: false,
        sse4_2: false,
        popcnt: false,
        cx16: false,
        movbe: false,
        bmi1: false,
        bmi2: false,
        lzcnt: false,
    };

    /// x86-64-v2 (SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CX16) plus MOVBE and
    /// BMI1/BMI2 — the default.
    pub const V2: CpuidModel = CpuidModel {
        sse3: true,
        ssse3: true,
        sse4_1: true,
        sse4_2: true,
        popcnt: true,
        cx16: true,
        movbe: true,
        bmi1: true,
        bmi2: true,
        lzcnt: false,
    };

    pub fn by_name(name: &str) -> Option<CpuidModel> {
        match name {
            "baseline" | "sse2" | "x86-64" => Some(Self::BASELINE),
            "v2" | "x86-64-v2" | "sse4.2" | "default" => Some(Self::V2),
            _ => None,
        }
    }

    pub fn leaf1_edx(&self) -> u32 {
        const FPU: u32 = 1 << 0;
        const TSC: u32 = 1 << 4;
        const CX8: u32 = 1 << 8;
        const CMOV: u32 = 1 << 15;
        const CLFSH: u32 = 1 << 19;
        const MMX: u32 = 1 << 23;
        const FXSR: u32 = 1 << 24;
        const SSE: u32 = 1 << 25;
        const SSE2: u32 = 1 << 26;
        FPU | TSC | CX8 | CMOV | CLFSH | MMX | FXSR | SSE | SSE2
    }

    pub fn leaf1_ecx(&self) -> u32 {
        let mut ecx = 0u32;
        if self.sse3 {
            ecx |= 1 << 0;
        }
        if self.ssse3 {
            ecx |= 1 << 9;
        }
        if self.cx16 {
            ecx |= 1 << 13;
        }
        if self.sse4_1 {
            ecx |= 1 << 19;
        }
        if self.sse4_2 {
            ecx |= 1 << 20;
        }
        if self.movbe {
            ecx |= 1 << 22;
        }
        if self.popcnt {
            ecx |= 1 << 23;
        }
        ecx
    }

    pub fn leaf7_ebx(&self) -> u32 {
        let mut ebx = 0u32;
        if self.bmi1 {
            ebx |= 1 << 3;
        }
        if self.bmi2 {
            ebx |= 1 << 8;
        }
        ebx
    }

    /// Execute CPUID for `leaf`/`subleaf`, returning (EAX, EBX, ECX, EDX).
    pub fn query(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        match leaf {
            // Max basic leaf + "GenuineIntel".
            0 => (0x0d, 0x756e_6547, 0x6c65_746e, 0x4965_6e69),
            // Family 6, model 0x2c (Westmere-class), stepping 2.
            1 => (0x0002_06c2, 0x0001_0800, self.leaf1_ecx(), self.leaf1_edx()),
            // Deterministic cache parameters.
            4 => cache_leaf(subleaf),
            7 if subleaf == 0 => (0, self.leaf7_ebx(), 0, 0),
            0x8000_0000 => (0x8000_0008, 0, 0, 0),
            0x8000_0001 => {
                let mut ecx = 1u32; // LAHF/SAHF in 64-bit mode
                if self.lzcnt {
                    ecx |= 1 << 5;
                }
                // SYSCALL, NX, LM
                let edx = (1 << 11) | (1 << 20) | (1 << 29);
                (0, 0, ecx, edx)
            }
            0x8000_0002..=0x8000_0004 => brand_leaf(leaf - 0x8000_0002),
            // 48-bit virtual, 40-bit physical addresses.
            0x8000_0008 => (0x3028, 0, 0, 0),
            _ => (0, 0, 0, 0),
        }
    }
}

fn cache_leaf(subleaf: u32) -> (u32, u32, u32, u32) {
    // (type, level, ways, line, sets)
    let (ty, level, ways, sets): (u32, u32, u32, u32) = match subleaf {
        0 => (1, 1, 8, 64),    // L1d 32 KiB
        1 => (2, 1, 8, 64),    // L1i 32 KiB
        2 => (3, 2, 8, 512),   // L2 256 KiB
        3 => (3, 3, 16, 8192), // L3 8 MiB
        _ => return (0, 0, 0, 0),
    };
    let line = 64u32;
    let mut eax = ty | (level << 5) | (1 << 8);
    if level == 3 {
        eax |= 1 << 14; // shared by 2 threads
    }
    // Bits 12..21 (physical line partitions - 1) are 0.
    let ebx = (line - 1) | ((ways - 1) << 22);
    (eax, ebx, sets - 1, if level == 3 { 2 } else { 0 })
}

fn brand_leaf(idx: u32) -> (u32, u32, u32, u32) {
    const BRAND: &[u8; 48] = b"BinB Virtual x86-64 CPU\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let chunk = &BRAND[(idx as usize) * 16..(idx as usize) * 16 + 16];
    let w = |o: usize| u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
    (w(0), w(4), w(8), w(12))
}
