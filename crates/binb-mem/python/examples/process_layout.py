"""Lay out a process image like an ELF loader would, print it in
/proc/<pid>/maps style, and show which accesses succeed or fault
under elfbrowser memory semantics.

    python python/examples/process_layout.py
"""

import binb_mem

PAGE = binb_mem.PAGE_SIZE
mem = binb_mem.Memory()

segments = [
    (0x400000, 0x1000, "r--", b"\x7fELF"),
    (0x401000, 0x2000, "r-x", b"\x31\xc0\xc3"),
    (0x403000, 0x1000, "rw-", b"counter=0\0"),
]
for addr, size, perms, contents in segments:
    mem.map(addr, size, perms)
    mem.poke(addr, contents)

STACK_TOP = 0x7FFF_F000
mem.map(STACK_TOP - 0x10000, 0x10000, "rw-")
mem.map(STACK_TOP - 0x11000, PAGE, "---")  # guard page

print("start            end              perm  size")
for start, end, perms in mem.regions():
    print(f"{start:016x} {end:016x} {perms}p  {(end - start) // 1024}K")


def attempt(what, fn):
    try:
        fn()
        print(f"  ok     {what}")
    except binb_mem.MemoryFault as e:
        print(f"  FAULT  {what}: {e.kind} {e.access} at {e.addr:#x}")


print()
attempt("read ELF magic", lambda: mem.read(0x400000, 4))
# elfbrowser upgrades R-- to RW- on write:
attempt("write .rodata (upgrades to rw-)", lambda: mem.write(0x400000, b"X"))
attempt("fetch .text", lambda: mem.fetch(0x401000, 3))
# fetch uses READ, so .data is fetchable even without X:
attempt("fetch .data (has R)", lambda: mem.fetch(0x403000, 1))
attempt("write .data", lambda: mem.write(0x403008, b"1"))
attempt("push into the --- guard", lambda: mem.write_int(STACK_TOP - 0x10000 - 8, 0))
print("  .data now:", mem.read_cstr(0x403000))
assert mem.perms(0x400000) == "rw-"

mem.protect(0x403000, PAGE, "rwx")
mem.fetch(0x403000)
mem.write(0x403000, b"\xc3")
print("\ndirty code pages:", [hex(pn * PAGE) for pn in mem.take_dirty_code()])
