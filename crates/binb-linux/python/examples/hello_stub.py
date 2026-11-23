"""Run shellcode with binb_linux.SyscallStub instead of hand-rolled Python syscalls.

    python python/examples/hello_stub.py
"""

import binb_mem
import binb_linux
import binb_x86

CODE, STACK = 0x1000_0000, 0x7FFF_0000
MSG = b"Hello from binb_linux!\n"

program = bytes([
    0xEB, 0x1B,
    0x5E,
    0xBF, 1, 0, 0, 0,
    0xBA, len(MSG), 0, 0, 0,
    0xB8, binb_linux.x64.WRITE, 0, 0, 0,
    0x0F, 0x05,
    0x31, 0xFF,
    0xB8, binb_linux.x64.EXIT, 0, 0, 0,
    0x0F, 0x05,
    0xE8, 0xE0, 0xFF, 0xFF, 0xFF,
]) + MSG

mem = binb_mem.Memory()
mem.map(CODE, 0x1000, "r-x")
mem.poke(CODE, program)
mem.map(STACK - 0x10000, 0x10000, "rw-")

cpu = binb_x86.Cpu(64)
cpu.rip = CODE
cpu["rsp"] = STACK

stub = binb_linux.SyscallStub()
stub.map_heap(mem)

while True:
    stop = cpu.run(mem)
    assert stop is not None and stop.kind == "syscall", stop
    result = stub.dispatch(cpu, mem, stop)
    print(f"  [{cpu.icount:>4}] {result.note}")
    if result.kind == "exit":
        break
    assert result.kind == "continue", result

print(bytes(stub.stdout).decode(), end="")
print(f"[exit {result.code} after {cpu.icount} instructions]")
