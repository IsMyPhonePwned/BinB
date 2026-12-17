#!/usr/bin/env python3
"""Load a static ELF into guest memory and print image info."""

import pathlib
import binb_mem
import binb_elf

path = pathlib.Path(__file__).resolve().parents[3] / "binb-exec" / "testdata" / "hello-x64"
elf = path.read_bytes()
mem = binb_mem.Memory()
info = binb_elf.load_elf(mem, elf)
sp = binb_elf.setup_stack(mem, info, args=["./hello-x64"])
print(f"arch={info['arch']} entry={info['entry']:#x} sp={sp:#x}")
