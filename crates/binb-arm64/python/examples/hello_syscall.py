"""Run a tiny AArch64 Linux program: write(1) then exit(0).

    python python/examples/hello_syscall.py
"""

import sys

import binb_mem
import binb_arm64

CODE, DATA, STACK = 0x400000, 0x5000, 0x7FFF0000
MSG = b"Hello from arm64!\n"

# mov x0,#1 ; movz x1,#DATA ; movz x2,#len ; mov x8,#64 ; svc #0
# mov x0,#0 ; mov x8,#93 ; svc #0
# fmt: off
program = bytes([
    0x20, 0x00, 0x80, 0xd2,  # mov  x0, #1
    0x01, 0x00, 0x8a, 0xd2,  # movz x1, #0x5000
    0x42, 0x02, 0x80, 0xd2,  # movz x2, #18   (patched below)
    0x08, 0x08, 0x80, 0xd2,  # mov  x8, #64   ; SYS_write
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
    0x00, 0x00, 0x80, 0xd2,  # mov  x0, #0
    0xa8, 0x0b, 0x80, 0xd2,  # mov  x8, #93   ; SYS_exit
    0x01, 0x00, 0x00, 0xd4,  # svc  #0
])
# fmt: on
program = bytearray(program)
program[8:12] = (0xD2800000 | (len(MSG) << 5) | 2).to_bytes(4, "little")

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, bytes(program))
mem.map(DATA & ~0xFFF, 0x1000, "rw-")
mem.write(DATA, MSG)
mem.map(STACK - 0x10000, 0x10000, "rw-")

cpu = binb_arm64.Cpu(64)
cpu.pc = CODE
cpu["sp"] = STACK

SYS_WRITE, SYS_EXIT = 64, 93
while True:
    stop = cpu.run(mem)
    assert stop is not None and stop.kind == "syscall", stop
    nr = cpu["x8"]
    if nr == SYS_WRITE:
        fd, buf, count = cpu["x0"], cpu["x1"], cpu["x2"]
        data = mem.read(buf, count)
        (sys.stdout if fd == 1 else sys.stderr).buffer.write(data)
        sys.stdout.flush()
        cpu["x0"] = len(data)
    elif nr == SYS_EXIT:
        print(f"[exit status {cpu['x0']} after {cpu.icount} instructions]")
        break
    else:
        cpu["x0"] = (-38) & (2**64 - 1)
