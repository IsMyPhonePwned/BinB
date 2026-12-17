//! Load a shellcode blob or ELF from hex text, raw bytes, or a file / stdin.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobFormat {
    /// Auto-detect: ELF magic, else hex text if content looks like hex, else raw bytes.
    Auto,
    /// Only hex digits (and ignored whitespace / `\x` / comments).
    Hex,
    /// Exact file bytes.
    Raw,
}

#[derive(Debug, Clone)]
pub struct LoadedBlob {
    pub bytes: Vec<u8>,
    pub source: String,
    pub format: &'static str,
}

/// True if `data` starts with the ELF magic (`\\x7fELF`).
pub fn is_elf(data: &[u8]) -> bool {
    data.len() >= 4 && data[0..4] == [0x7f, b'E', b'L', b'F']
}

/// Parse hex from free-form text: spaces, commas, `0xNN`, `\xNN`, `#` / `//` comments.
pub fn parse_hex_text(text: &str) -> Result<Vec<u8>, String> {
    let mut hex = String::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let line = line.split("//").next().unwrap_or("");
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            // Skip `\x` / `\X` escapes and `0x` / `0X` prefixes so only the
            // following hex digits are collected (keeps pairs even).
            if c == '\\' && matches!(chars.peek(), Some('x' | 'X')) {
                chars.next();
                continue;
            }
            if c == '0' && matches!(chars.peek(), Some('x' | 'X')) {
                chars.next();
                continue;
            }
            if c.is_ascii_hexdigit() {
                hex.push(c);
            }
        }
    }
    if hex.is_empty() {
        return Err("no hex digits found".into());
    }
    if hex.len() % 2 != 0 {
        return Err(format!("odd number of hex digits ({})", hex.len()));
    }
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn looks_like_hex_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    // Reject obvious binaries early.
    if data.iter().any(|&b| b == 0 || (b > 0x7f && !b.is_ascii())) {
        // allow UTF-8? keep it simple: high bytes → raw unless valid utf-8 hex later
        if std::str::from_utf8(data).is_err() {
            return false;
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    // Strip comments, then require the remainder to be hex-ish.
    let mut hex_digits = 0usize;
    let mut junk = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let line = line.split("//").next().unwrap_or("");
        for c in line.chars() {
            match c {
                '0'..='9' | 'a'..='f' | 'A'..='F' => hex_digits += 1,
                ' ' | '\t' | ',' | '\\' | 'x' | 'X' | ':' | '(' | ')' | '[' | ']' | '"' | '\''
                | '=' | '+' | '-' | '_' | '.' => {}
                _ if c.is_ascii_whitespace() => {}
                _ => junk += 1,
            }
        }
    }
    hex_digits >= 4 && hex_digits > junk * 2
}

pub fn decode_bytes(data: &[u8], format: BlobFormat) -> Result<(Vec<u8>, &'static str), String> {
    match format {
        BlobFormat::Raw => Ok((data.to_vec(), "raw")),
        BlobFormat::Hex => {
            let text = std::str::from_utf8(data).map_err(|e| format!("hex file is not utf-8: {e}"))?;
            Ok((parse_hex_text(text)?, "hex"))
        }
        BlobFormat::Auto => {
            if is_elf(data) {
                Ok((data.to_vec(), "elf"))
            } else if looks_like_hex_text(data) {
                let text = std::str::from_utf8(data).map_err(|e| e.to_string())?;
                match parse_hex_text(text) {
                    Ok(bytes) if !bytes.is_empty() => Ok((bytes, "hex")),
                    _ => Ok((data.to_vec(), "raw")),
                }
            } else {
                Ok((data.to_vec(), "raw"))
            }
        }
    }
}

fn format_hint_from_path(path: &Path) -> Option<BlobFormat> {
    match path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()) {
        Some(ext) if matches!(ext.as_str(), "hex" | "txt" | "sc") => Some(BlobFormat::Hex),
        Some(ext) if matches!(ext.as_str(), "bin" | "raw" | "shellcode" | "blob") => Some(BlobFormat::Raw),
        _ => None,
    }
}

pub fn load_path(path: &Path, format: BlobFormat) -> Result<LoadedBlob, String> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let format = match format {
        BlobFormat::Auto => format_hint_from_path(path).unwrap_or(BlobFormat::Auto),
        other => other,
    };
    let (bytes, fmt) = decode_bytes(&data, format)?;
    if bytes.is_empty() {
        return Err("blob is empty".into());
    }
    Ok(LoadedBlob {
        bytes,
        source: path.display().to_string(),
        format: fmt,
    })
}

pub fn load_stdin(format: BlobFormat) -> Result<LoadedBlob, String> {
    let mut data = Vec::new();
    io::stdin()
        .read_to_end(&mut data)
        .map_err(|e| format!("stdin: {e}"))?;
    let (bytes, fmt) = decode_bytes(&data, format)?;
    if bytes.is_empty() {
        return Err("stdin blob is empty".into());
    }
    Ok(LoadedBlob {
        bytes,
        source: "<stdin>".into(),
        format: fmt,
    })
}

pub fn load_hex_args(args: &[String]) -> Result<LoadedBlob, String> {
    let text = args.join(" ");
    let bytes = parse_hex_text(&text)?;
    if bytes.is_empty() {
        return Err("no bytes from arguments".into());
    }
    Ok(LoadedBlob {
        bytes,
        source: "<args>".into(),
        format: "hex",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_c_style_and_comments() {
        let text = r#"
            // prologue
            \x48\x31\xff   # xor rdi, rdi
            0x90
            b8 3c 00 00 00
            0f 05
        "#;
        let b = parse_hex_text(text).unwrap();
        assert_eq!(b, vec![0x48, 0x31, 0xff, 0x90, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05]);
    }

    #[test]
    fn auto_detects_raw() {
        let raw = [0x00u8, 0xff, 0x90, 0x0f, 0x05];
        let (b, fmt) = decode_bytes(&raw, BlobFormat::Auto).unwrap();
        assert_eq!(fmt, "raw");
        assert_eq!(b, raw);
    }

    #[test]
    fn auto_detects_elf_magic() {
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
        elf.resize(64, 0);
        assert!(is_elf(&elf));
        let (b, fmt) = decode_bytes(&elf, BlobFormat::Auto).unwrap();
        assert_eq!(fmt, "elf");
        assert_eq!(b, elf);
    }
}
