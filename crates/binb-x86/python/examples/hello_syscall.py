"""Run a tiny x86-64 Linux program, implementing write(2) and exit(2) in Python.

    python python/examples/hello_syscall.py
"""

import sys

import binb_mem
import binb_x86

CODE, STACK = 0x400000, 0x7FFF0000
MSG = b"Hello, world!\n"

# fmt: off
program = bytes([
    0x48, 0x8D, 0x35, 0x1A, 0x00, 0x00, 0x00,  # lea  rsi, [rip+0x1a]   ; msg
    0xBF, 0x01, 0x00, 0x00, 0x00,              # mov  edi, 1            ; stdout
    0xBA, len(MSG), 0x00, 0x00, 0x00,          # mov  edx, len(msg)
    0xB8, 0x01, 0x00, 0x00, 0x00,              # mov  eax, 1            ; SYS_write
    0x0F, 0x05,                                # syscall
    0x31, 0xFF,                                # xor  edi, edi
    0xB8, 0x3C, 0x00, 0x00, 0x00,              # mov  eax, 60           ; SYS_exit
    0x0F, 0x05,                                # syscall
]) + MSG
# fmt: on

mem = binb_mem.Memory()
mem.map(CODE, len(program), "r-x")
mem.poke(CODE, program)
mem.map(STACK - 0x10000, 0x10000, "rw-")

cpu = binb_x86.Cpu(64)
cpu.rip = CODE
cpu["rsp"] = STACK

SYS_WRITE, SYS_EXIT = 1, 60
while True:
    stop = cpu.run(mem)
    assert stop is not None and stop.kind == "syscall", stop
    nr = cpu["rax"]
    if nr == SYS_WRITE:
        fd, buf, count = cpu["rdi"], cpu["rsi"], cpu["rdx"]
        data = mem.read(buf, count)
        (sys.stdout if fd == 1 else sys.stderr).buffer.write(data)
        sys.stdout.flush()
        cpu["rax"] = len(data)  # return value
    elif nr == SYS_EXIT:
        print(f"[exit status {cpu['edi']} after {cpu.icount} instructions]")
        break
    else:
        cpu["rax"] = -38 & (2**64 - 1)  # -ENOSYS
