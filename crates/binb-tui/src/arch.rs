//! Guest architecture selection for the TUI.

use std::str::FromStr;

/// Which interpreter backend drives the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    X86_32,
    Arm64,
}

impl Arch {
    pub fn bitness(self) -> u32 {
        match self {
            Self::X86_64 | Self::Arm64 => 64,
            Self::X86_32 => 32,
        }
    }

    pub fn ptr_size(self) -> usize {
        match self {
            Self::X86_64 | Self::Arm64 => 8,
            Self::X86_32 => 4,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86-64",
            Self::X86_32 => "i386",
            Self::Arm64 => "arm64",
        }
    }

    pub fn pc_name(self) -> &'static str {
        match self {
            Self::X86_64 | Self::X86_32 => "RIP",
            Self::Arm64 => "PC",
        }
    }

    pub fn sp_name(self) -> &'static str {
        match self {
            Self::X86_64 => "rsp",
            Self::X86_32 => "esp",
            Self::Arm64 => "sp",
        }
    }

    pub fn flags_name(self) -> &'static str {
        match self {
            Self::X86_64 | Self::X86_32 => "rflags",
            Self::Arm64 => "pstate",
        }
    }
}

impl FromStr for Arch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "x86" | "x86-64" | "x86_64" | "amd64" | "x64" => Ok(Self::X86_64),
            "i386" | "x86-32" | "x86_32" | "ia32" => Ok(Self::X86_32),
            "arm64" | "aarch64" | "arm" => Ok(Self::Arm64),
            other => Err(format!(
                "unknown arch {other:?}; expected x86-64, i386, or arm64"
            )),
        }
    }
}
