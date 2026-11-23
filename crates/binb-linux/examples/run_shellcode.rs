//! Run Linux shellcode under [`binb_linux::SyscallStub`].
//!
//!     cargo run -p binb-linux --example run_shellcode
//!     cargo run -p binb-linux --example run_shellcode -- --32

use binb_linux::{Dispatch, SyscallStub};
use binb_mem::{Memory, Perms};
use binb_x86::cpu::reg;
use binb_x86::{step, Cpu, Mode};

const CODE: u64 = 0x1000_0000;
const STACK_TOP: u64 = 0x7FFF_0000;
const MSG: &[u8] = b"Hello from shellcode!\n";

fn default_shellcode(mode: Mode) -> Vec<u8> {
    let len = MSG.len() as u8;
    #[rustfmt::skip]
    let mut code = match mode {
        Mode::Bits64 => vec![
            0xEB, 0x1B,
            0x5E,
            0xBF, 1, 0, 0, 0,
            0xBA, len, 0, 0, 0,
            0xB8, 1, 0, 0, 0,
            0x0F, 0x05,
            0x31, 0xFF,
            0xB8, 60, 0, 0, 0,
            0x0F, 0x05,
            0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
        ],
        Mode::Bits32 => vec![
            0xEB, 0x1B,
            0x59,
            0xBB, 1, 0, 0, 0,
            0xBA, len, 0, 0, 0,
            0xB8, 4, 0, 0, 0,
            0xCD, 0x80,
            0x31, 0xDB,
            0xB8, 1, 0, 0, 0,
            0xCD, 0x80,
            0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
        ],
    };
    code.extend_from_slice(MSG);
    code
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mode = if args.first().is_some_and(|a| a == "--32") {
        args.remove(0);
        Mode::Bits32
    } else {
        Mode::Bits64
    };

    let code = default_shellcode(mode);
    let mut mem = Memory::new();
    mem.map(CODE, (code.len() as u64 + 0xFFF) & !0xFFF, Perms::RX);
    mem.poke(CODE, &code).unwrap();
    mem.map(STACK_TOP - 0x10000, 0x10000, Perms::RW);

    let mut cpu = Cpu::new(mode);
    cpu.rip = CODE;
    cpu.gpr[reg::RSP] = STACK_TOP;

    let mut linux = SyscallStub::new();
    linux.map_heap(&mut mem);

    let mut exit = None;
    for _ in 0..10_000 {
        match step(&mut cpu, &mut mem) {
            Ok(None) => continue,
            Ok(Some(ev)) => match linux.dispatch(&mut cpu, &mut mem, ev) {
                Dispatch::Continue { .. } => {}
                Dispatch::Exit { code, .. } => {
                    exit = Some(code);
                    break;
                }
                Dispatch::Unsupported { note } => {
                    eprintln!("unsupported: {note}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("fault {e:?} at {:#x}", cpu.rip);
                std::process::exit(1);
            }
        }
    }

    print!("{}", String::from_utf8_lossy(&linux.stdout));
    println!(
        "--- exited {:?} after {} instructions ({}-bit)",
        exit,
        cpu.icount,
        mode.bitness()
    );
    assert_eq!(linux.stdout, MSG);
    assert_eq!(exit, Some(0));
}
