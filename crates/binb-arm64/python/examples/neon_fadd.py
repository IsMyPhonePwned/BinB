"""Scalar FP: load 1.0 into d0/d1 via GPR, fadd → 2.0.

    python python/examples/neon_fadd.py
"""

import struct

import binb_mem
import binb_arm64

CODE = 0x1000

# movz x0,#0 ; movk x0,#0x3ff0,lsl#48 ; fmov d0,x0 ; fmov d1,x0 ; fadd d2,d0,d1
# fmt: off
code = bytes([
    0x00, 0x00, 0x80, 0xd2,  # movz x0, #0
    0x00, 0xfe, 0xe7, 0xf2,  # movk x0, #0x3ff0, lsl #48
    0x00, 0x00, 0x67, 0x9e,  # fmov d0, x0
    0x01, 0x00, 0x67, 0x9e,  # fmov d1, x0
    0x02, 0x88, 0x61, 0x1e,  # fadd d2, d0, d1
])
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, code)

cpu = binb_arm64.Cpu(64)
cpu.pc = CODE
while cpu.pc < CODE + len(code):
    cpu.step(mem)

bits = cpu.vreg(2) & ((1 << 64) - 1)
value = struct.unpack("<d", bits.to_bytes(8, "little"))[0]
print(f"d2 = {value}")
assert value == 2.0
