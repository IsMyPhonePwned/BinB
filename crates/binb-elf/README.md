# binb-elf

Load Linux ELF binaries into [`binb_mem::Memory`] and build a process image
(stack with argc / argv / envp / auxv). Ported from elfbrowser's `elf` module.

Dynamic binaries are handled the same way a real kernel does: map the main
image and the `PT_INTERP` dynamic linker from a guest VFS; shared libraries
(`.so`) are then opened by the **real** `ld.so` via syscalls at run time
(see [`binb-exec`](../binb-exec) + [`binb-linux`](../binb-linux)).

## API

- [`load_elf`] — parse with goblin, map every `PT_LOAD`, optionally load `PT_INTERP`
- [`setup_stack`] — push argv / envp / auxv (`AT_PHDR`, `AT_ENTRY`, `AT_BASE`, …)
- [`GuestFs`] — trait used to resolve the interpreter (and nothing else at load time)

```text
use binb_elf::{load_elf, setup_stack, EmptyFs};
use binb_mem::Memory;

let bytes = std::fs::read("program")?;
let mut mem = Memory::new();
let info = load_elf(&mut mem, &bytes, &EmptyFs)?;
let sp = setup_stack(&mut mem, &info, &[b"program"], &[])?;
```

For a dynamically linked ELF, pass a `GuestFs` that can serve the interpreter
path (typically `binb_linux::VirtualFs` with a sysroot).

## Python

```sh
(cd crates/binb-mem && maturin develop --release)
(cd crates/binb-elf && maturin develop --release)
python crates/binb-elf/python/examples/load_static.py
```

```python
import binb_mem, binb_elf
mem = binb_mem.Memory()
info = binb_elf.load_elf(mem, open("program", "rb").read())
sp = binb_elf.setup_stack(mem, info, args=["./program"])
```
