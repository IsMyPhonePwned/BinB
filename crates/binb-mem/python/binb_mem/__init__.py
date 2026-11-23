"""Sparse paged guest memory with x86-style page permissions.

>>> import binb_mem
>>> mem = binb_mem.Memory()
>>> mem.map(0x1000, 0x1000, "rw-")
>>> mem.write_int(0x1000, 0xdeadbeef, 4)
>>> mem.read(0x1000, 4).hex()
'efbeadde'
"""

from ._binb_mem import PAGE_SIZE, Memory, MemoryFault, __version__

__all__ = ["PAGE_SIZE", "Memory", "MemoryFault", "__version__"]
