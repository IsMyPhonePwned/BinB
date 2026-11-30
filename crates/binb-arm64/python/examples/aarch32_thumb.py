"""AArch32 Thumb-16: movs r0, #42 then svc #0.

    python python/examples/aarch32_thumb.py
"""

import binb_mem
import binb_arm64

CODE = 0x1000

# movs r0, #42 ; svc #0
code = (0x202A).to_bytes(2, "little") + (0xDF00).to_bytes(2, "little")

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)

cpu = binb_arm64.Cpu(32)  # AArch32, Thumb by default
cpu.pc = CODE
assert cpu.thumb

stop = None
while stop is None:
    stop = cpu.step(mem)

print(f"r0={cpu['r0']} stop={stop.kind} after {cpu.icount} instructions")
assert cpu["r0"] == 42 and stop.kind == "syscall"
