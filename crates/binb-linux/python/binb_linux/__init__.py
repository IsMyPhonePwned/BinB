"""Minimal Linux user-mode syscall stub for BinB.

Guest CPU and memory are :class:`binb_x86.Cpu` and :class:`binb_mem.Memory`.

>>> import binb_mem, binb_x86, binb_linux
>>> mem = binb_mem.Memory()
>>> mem.map(0x10000000, 0x1000, "r-x")
>>> mem.poke(0x10000000, bytes.fromhex("31ffb83c0000000f05"))  # xor edi,edi; mov eax,60; syscall
>>> cpu = binb_x86.Cpu(64)
>>> cpu.rip = 0x10000000
>>> stub = binb_linux.SyscallStub()
>>> stub.map_heap(mem)
>>> stop = cpu.run(mem)
>>> stop.kind
'syscall'
>>> r = stub.dispatch(cpu, mem, stop)
>>> (r.kind, r.code)
('exit', 0)
"""

import binb_mem as _binb_mem  # noqa: F401
import binb_x86 as _binb_x86  # noqa: F401

from ._binb_linux import (
    HEAP_BASE,
    HEAP_SIZE,
    MMAP_BASE,
    DispatchResult,
    SyscallStub,
    __version__,
    i386,
    x64,
)

__all__ = [
    "HEAP_BASE",
    "HEAP_SIZE",
    "MMAP_BASE",
    "DispatchResult",
    "SyscallStub",
    "i386",
    "x64",
    "__version__",
]
