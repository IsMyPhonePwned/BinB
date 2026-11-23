//! Shellcode-oriented Linux syscall stub.

use binb_mem::{Memory, Perms};
use binb_x86::cpu::reg;
use binb_x86::{Cpu, Event, Mode};

use crate::nums::{self, errno_ret, EBADF, EFAULT, ENOENT, ENOSYS};

/// Default anonymous heap arena for `brk`.
pub const HEAP_BASE: u64 = 0x2000_0000;
pub const HEAP_SIZE: u64 = 0x10_0000; // 1 MiB

/// Default bump base for anonymous `mmap` when addr == 0.
pub const MMAP_BASE: u64 = 0x4000_0000;

/// Result of handling a guest OS event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dispatch {
    /// Guest continues; return value is already in `RAX`/`EAX`.
    Continue { note: String },
    /// `exit` / `exit_group`.
    Exit { code: u64, note: String },
    /// Event is not a handled syscall entry (e.g. odd interrupt vector).
    Unsupported { note: String },
}

/// Minimal Linux syscall state: brk heap, mmap bump, captured stdout.
#[derive(Debug, Clone)]
pub struct SyscallStub {
    pub heap_base: u64,
    pub heap_limit: u64,
    pub brk: u64,
    pub mmap_base: u64,
    pub mmap_bump: u64,
    /// Bytes written to guest fd 1 or 2.
    pub stdout: Vec<u8>,
}

impl Default for SyscallStub {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallStub {
    pub fn new() -> Self {
        Self {
            heap_base: HEAP_BASE,
            heap_limit: HEAP_BASE + HEAP_SIZE,
            brk: HEAP_BASE,
            mmap_base: MMAP_BASE,
            mmap_bump: MMAP_BASE,
            stdout: Vec::new(),
        }
    }

    pub fn with_layout(heap_base: u64, heap_size: u64, mmap_base: u64) -> Self {
        Self {
            heap_base,
            heap_limit: heap_base + heap_size,
            brk: heap_base,
            mmap_base,
            mmap_bump: mmap_base,
            stdout: Vec::new(),
        }
    }

    /// Reset brk / mmap bump / stdout (does not touch guest memory).
    pub fn reset(&mut self) {
        self.brk = self.heap_base;
        self.mmap_bump = self.mmap_base;
        self.stdout.clear();
    }

    /// Map the brk heap arena into guest memory as RW.
    pub fn map_heap(&self, mem: &mut Memory) {
        let len = self.heap_limit.saturating_sub(self.heap_base);
        if len > 0 {
            mem.map(self.heap_base, len, Perms::RW);
        }
    }

    /// Handle `syscall` / `sysenter` / `int 0x80` from the interpreter.
    pub fn dispatch(&mut self, cpu: &mut Cpu, mem: &mut Memory, event: Event) -> Dispatch {
        let bits64 = cpu.mode == Mode::Bits64;
        let args = match collect_args(cpu, event) {
            Ok(a) => a,
            Err(note) => return Dispatch::Unsupported { note },
        };

        let table = if bits64 { Table::X64 } else { Table::I386 };
        match table.classify(args.nr) {
            Call::Read => self.sys_read(cpu, args.a0, args.a1, args.a2, bits64),
            Call::Write => self.sys_write(cpu, mem, args.a0, args.a1, args.a2, bits64),
            Call::Open => self.sys_open(cpu, mem, args.a0, args.a1, bits64),
            Call::Close => self.sys_close(cpu, args.a0, bits64),
            Call::Brk => self.sys_brk(cpu, args.a0, bits64),
            Call::Mmap => self.sys_mmap(cpu, mem, args.a0, args.a1, args.a2, bits64),
            Call::Mprotect => self.sys_mprotect(cpu, mem, args.a0, args.a1, args.a2, bits64),
            Call::Exit => {
                let code = args.a0 & 0xFF;
                Dispatch::Exit {
                    code,
                    note: format!("exit({code})"),
                }
            }
            Call::Unknown => {
                let note = format!(
                    "syscall {}(a0={:#x}, a1={:#x}, a2={:#x}, a3={:#x}, a4={:#x}) → ENOSYS",
                    args.nr, args.a0, args.a1, args.a2, args.a3, args.a4
                );
                set_ret(cpu, errno_ret(bits64, ENOSYS));
                Dispatch::Continue { note }
            }
        }
    }

    fn sys_read(&mut self, cpu: &mut Cpu, fd: u64, buf: u64, _len: u64, bits64: bool) -> Dispatch {
        if fd == 0 {
            set_ret(cpu, 0);
            Dispatch::Continue {
                note: format!("read(0, {buf:#x}, …) = 0 (eof)"),
            }
        } else {
            set_ret(cpu, errno_ret(bits64, EBADF));
            Dispatch::Continue {
                note: format!("read: bad fd {fd}"),
            }
        }
    }

    fn sys_write(
        &mut self,
        cpu: &mut Cpu,
        mem: &mut Memory,
        fd: u64,
        buf: u64,
        len: u64,
        bits64: bool,
    ) -> Dispatch {
        match mem.read_vec(buf, len as usize) {
            Ok(data) if fd == 1 || fd == 2 => {
                let preview: String = String::from_utf8_lossy(&data).chars().take(80).collect();
                let note = format!(
                    "write(fd={fd}, len={}) = \"{}\"",
                    data.len(),
                    preview.escape_default()
                );
                self.stdout.extend_from_slice(&data);
                set_ret(cpu, len);
                Dispatch::Continue { note }
            }
            Ok(_) => {
                set_ret(cpu, errno_ret(bits64, EBADF));
                Dispatch::Continue {
                    note: format!("write: bad fd {fd}"),
                }
            }
            Err(e) => {
                set_ret(cpu, errno_ret(bits64, EFAULT));
                Dispatch::Continue {
                    note: format!("write: fault {e:?}"),
                }
            }
        }
    }

    fn sys_open(&mut self, cpu: &mut Cpu, mem: &mut Memory, path: u64, flags: u64, bits64: bool) -> Dispatch {
        let raw = mem.read_cstr(path, 256).unwrap_or_default();
        let preview = String::from_utf8_lossy(&raw);
        set_ret(cpu, errno_ret(bits64, ENOENT));
        Dispatch::Continue {
            note: format!("open(\"{preview}\", flags={flags:#x}) = -ENOENT"),
        }
    }

    fn sys_close(&mut self, cpu: &mut Cpu, fd: u64, _bits64: bool) -> Dispatch {
        set_ret(cpu, 0);
        Dispatch::Continue {
            note: format!("close({fd}) = 0"),
        }
    }

    fn sys_brk(&mut self, cpu: &mut Cpu, req: u64, _bits64: bool) -> Dispatch {
        if req == 0 {
            set_ret(cpu, self.brk);
            Dispatch::Continue {
                note: format!("brk(NULL) = {:#x}", self.brk),
            }
        } else if req >= self.heap_base && req <= self.heap_limit {
            self.brk = req;
            set_ret(cpu, req);
            Dispatch::Continue {
                note: format!("brk({req:#x}) = {req:#x}"),
            }
        } else {
            set_ret(cpu, self.brk);
            Dispatch::Continue {
                note: format!("brk({req:#x}) rejected, keep {:#x}", self.brk),
            }
        }
    }

    fn sys_mmap(
        &mut self,
        cpu: &mut Cpu,
        mem: &mut Memory,
        addr: u64,
        len: u64,
        prot: u64,
        _bits64: bool,
    ) -> Dispatch {
        let len = (len.max(0x1000) + 0xFFF) & !0xFFF;
        let perms = {
            let p = Perms::from_prot(prot as u32);
            if p.bits() == 0 {
                Perms::RW
            } else {
                p
            }
        };
        let at = if addr != 0 { addr } else { self.mmap_bump };
        mem.map(at, len, perms);
        if addr == 0 {
            self.mmap_bump = at.saturating_add(len);
        }
        set_ret(cpu, at);
        Dispatch::Continue {
            note: format!("mmap({at:#x}, {len:#x}, {perms}) = {at:#x}"),
        }
    }

    fn sys_mprotect(
        &mut self,
        cpu: &mut Cpu,
        mem: &mut Memory,
        addr: u64,
        len: u64,
        prot: u64,
        _bits64: bool,
    ) -> Dispatch {
        let len = (len + 0xFFF) & !0xFFF;
        let perms = Perms::from_prot(prot as u32);
        mem.map(addr, len.max(0x1000), perms);
        set_ret(cpu, 0);
        Dispatch::Continue {
            note: format!("mprotect({addr:#x}, {len:#x}, {perms}) = 0"),
        }
    }
}

struct Args {
    nr: u64,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
}

fn collect_args(cpu: &Cpu, event: Event) -> Result<Args, String> {
    let g = cpu.gpr;
    match (cpu.mode, event) {
        (Mode::Bits64, Event::Syscall) => Ok(Args {
            nr: g[reg::RAX],
            a0: g[reg::RDI],
            a1: g[reg::RSI],
            a2: g[reg::RDX],
            a3: g[reg::R10],
            a4: g[reg::R8],
        }),
        // i386 int 0x80 and sysenter share the ebx/ecx/… ABI for the stub.
        (_, Event::Interrupt(0x80) | Event::Sysenter) => Ok(Args {
            nr: g[reg::RAX],
            a0: g[reg::RBX],
            a1: g[reg::RCX],
            a2: g[reg::RDX],
            a3: g[reg::RSI],
            a4: g[reg::RDI],
        }),
        (_, other) => Err(format!("unsupported event {other:?}")),
    }
}

#[inline]
fn set_ret(cpu: &mut Cpu, val: u64) {
    cpu.gpr[reg::RAX] = match cpu.mode {
        Mode::Bits64 => val,
        Mode::Bits32 => val & 0xFFFF_FFFF,
    };
}

#[derive(Clone, Copy)]
enum Table {
    X64,
    I386,
}

#[derive(Clone, Copy)]
enum Call {
    Read,
    Write,
    Open,
    Close,
    Brk,
    Mmap,
    Mprotect,
    Exit,
    Unknown,
}

impl Table {
    fn classify(self, nr: u64) -> Call {
        match self {
            Table::X64 => match nr {
                nums::x64::READ => Call::Read,
                nums::x64::WRITE => Call::Write,
                nums::x64::OPEN => Call::Open,
                nums::x64::CLOSE => Call::Close,
                nums::x64::BRK => Call::Brk,
                nums::x64::MMAP => Call::Mmap,
                nums::x64::MPROTECT => Call::Mprotect,
                nums::x64::EXIT | nums::x64::EXIT_GROUP => Call::Exit,
                _ => Call::Unknown,
            },
            Table::I386 => match nr {
                nums::i386::READ => Call::Read,
                nums::i386::WRITE => Call::Write,
                nums::i386::OPEN => Call::Open,
                nums::i386::CLOSE => Call::Close,
                nums::i386::BRK => Call::Brk,
                nums::i386::MMAP => Call::Mmap,
                nums::i386::MPROTECT => Call::Mprotect,
                nums::i386::EXIT | nums::i386::EXIT_GROUP => Call::Exit,
                _ => Call::Unknown,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use binb_x86::step;

    fn map_code(mem: &mut Memory, code: &[u8]) -> u64 {
        const BASE: u64 = 0x1000_0000;
        mem.map(BASE, 0x1000, Perms::RX);
        mem.poke(BASE, code).unwrap();
        BASE
    }

    #[test]
    fn exit_via_syscall() {
        // xor edi,edi; mov eax,60; syscall
        let code = [0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05];
        let mut mem = Memory::new();
        let base = map_code(&mut mem, &code);
        let mut cpu = Cpu::new(Mode::Bits64);
        cpu.rip = base;
        let mut stub = SyscallStub::new();
        stub.map_heap(&mut mem);

        let mut outcome = None;
        for _ in 0..16 {
            match step(&mut cpu, &mut mem).unwrap() {
                None => continue,
                Some(ev) => {
                    outcome = Some(stub.dispatch(&mut cpu, &mut mem, ev));
                    break;
                }
            }
        }
        assert_eq!(outcome, Some(Dispatch::Exit { code: 0, note: "exit(0)".into() }));
    }

    #[test]
    fn write_captures_stdout() {
        let mut mem = Memory::new();
        mem.map(0x1000, 0x1000, Perms::RW);
        mem.poke(0x1000, b"hello").unwrap();

        let mut cpu = Cpu::new(Mode::Bits64);
        cpu.gpr[reg::RAX] = nums::x64::WRITE;
        cpu.gpr[reg::RDI] = 1;
        cpu.gpr[reg::RSI] = 0x1000;
        cpu.gpr[reg::RDX] = 5;

        let mut stub = SyscallStub::new();
        let d = stub.dispatch(&mut cpu, &mut mem, Event::Syscall);
        assert!(matches!(d, Dispatch::Continue { .. }));
        assert_eq!(stub.stdout, b"hello");
        assert_eq!(cpu.gpr[reg::RAX], 5);
    }

    #[test]
    fn mmap_bump_allocates() {
        let code = [
            0xb8, 9, 0, 0, 0, // mov eax, 9
            0x31, 0xff, // xor edi, edi
            0xbe, 0x00, 0x10, 0x00, 0x00, // mov esi, 0x1000
            0xba, 3, 0, 0, 0, // mov edx, PROT_READ|WRITE
            0x41, 0xba, 0x22, 0x00, 0x00, 0x00, // mov r10d, MAP_PRIVATE|ANON
            0x0f, 0x05, // syscall
            0xf4, // hlt
        ];
        let mut mem = Memory::new();
        let base = map_code(&mut mem, &code);
        let mut cpu = Cpu::new(Mode::Bits64);
        cpu.rip = base;
        let mut stub = SyscallStub::new();

        for _ in 0..16 {
            match step(&mut cpu, &mut mem) {
                Ok(None) => continue,
                Ok(Some(ev)) => {
                    let d = stub.dispatch(&mut cpu, &mut mem, ev);
                    assert!(matches!(d, Dispatch::Continue { .. }));
                    assert_eq!(cpu.gpr[reg::RAX], MMAP_BASE);
                    assert!(mem.peek(MMAP_BASE, &mut [0u8; 1]).is_ok());
                    return;
                }
                Err(_) => break,
            }
        }
        panic!("mmap syscall not reached");
    }
}
