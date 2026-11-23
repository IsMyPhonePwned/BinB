"""Diff two address spaces: what a "program" changed between two snapshots.

`Memory.copy()` is a cheap snapshot. Comparing two of them gives the
layout changes (pages mapped, unmapped or re-protected) and the exact
byte ranges that were written, the kind of report a debugger or a fuzzer
uses to explain what one step of execution did. `peek` reads regardless
of permissions, so even pages without read permission are compared.

    python python/examples/memory_diff.py
"""

from binb_mem import PAGE_SIZE, Memory


def pages(mem):
    """page start -> perms, from the coalesced region list."""
    out = {}
    for start, end, perms in mem.regions():
        for page in range(start, end, PAGE_SIZE):
            out[page] = perms
    return out


def ranges(addrs):
    """Coalesce sorted page addresses into [start, end) ranges."""
    out = []
    for a in sorted(addrs):
        if out and out[-1][1] == a:
            out[-1][1] = a + PAGE_SIZE
        else:
            out.append([a, a + PAGE_SIZE])
    return [tuple(r) for r in out]


def byte_runs(old, new, base, gap=8):
    """Changed [start, end) runs, merging runs separated by < `gap` bytes."""
    runs = []
    for i, (x, y) in enumerate(zip(old, new)):
        if x != y:
            if runs and base + i - runs[-1][1] < gap:
                runs[-1][1] = base + i + 1
            else:
                runs.append([base + i, base + i + 1])
    return runs


def diff(before, after):
    pb, pa = pages(before), pages(after)
    report = []
    for start, end in ranges(pa.keys() - pb.keys()):
        report.append(("mapped", start, end, pa[start]))
    for start, end in ranges(pb.keys() - pa.keys()):
        report.append(("unmapped", start, end, pb[start]))
    changed = {}
    for page in pb.keys() & pa.keys():
        if pb[page] != pa[page]:
            changed.setdefault((pb[page], pa[page]), []).append(page)
    for (old, new), group in changed.items():
        for start, end in ranges(group):
            report.append(("protect", start, end, f"{old} -> {new}"))
    # Contents, page by page; adjacent pages are joined so a write that
    # straddles a boundary is reported once.
    runs = []
    for page in sorted(pb.keys() & pa.keys()):
        for start, end in byte_runs(before.peek(page, PAGE_SIZE), after.peek(page, PAGE_SIZE), page):
            if runs and runs[-1][1] == start:
                runs[-1][1] = end
            else:
                runs.append([start, end])
    for start, end in runs:
        report.append(("written", start, end, before.peek(start, end - start), after.peek(start, end - start)))
    return report


# A small process image.
mem = Memory()
mem.map(0x40_0000, 2 * PAGE_SIZE, "r-x")  # .text
mem.map(0x60_0000, 2 * PAGE_SIZE, "rw-")  # .data
mem.map(0x100_0000, 4 * PAGE_SIZE, "rw-")  # heap
mem.map(0x7FFF_E000, 2 * PAGE_SIZE, "rw-")  # stack
mem.poke(0x40_0000, bytes.fromhex("554889e5c9c3"))  # push rbp; mov rbp, rsp; leave; ret
mem.write(0x60_0010, b"counter=0")

before = mem.copy()

# What the program did in between:
mem.write(0x60_0018, b"7")  # counter=7
mem.write(0x100_0FFA, b"a heap string\0")  # straddles two heap pages
mem.protect(0x60_1000, PAGE_SIZE, "r--")  # mprotect the second .data page
mem.unmap(0x100_3000, PAGE_SIZE)  # free() gave back the heap tail
mem.map(0x7F00_0000, PAGE_SIZE, "rw-")  # mmap(MAP_ANONYMOUS)
mem.write_int(0x7F00_0000, 0xDEADBEEF, 4)
mem.write_int(0x7FFF_FFF8, 0x40_0005, 8)  # a return address pushed on the stack

report = diff(before, mem)
for kind, start, end, *info in report:
    if kind == "written":
        old, new = info
        print(f"{kind:<9}{start:#014x}-{end:#014x}  {old.hex(' ')}")
        print(f"{'':<39}{new.hex(' ')}  {bytes(new)!r}")
    else:
        print(f"{kind:<9}{start:#014x}-{end:#014x}  {info[0]}")

assert [r[:3] for r in report] == [
    ("mapped", 0x7F00_0000, 0x7F00_1000),
    ("unmapped", 0x100_3000, 0x100_4000),
    ("protect", 0x60_1000, 0x60_2000),
    ("written", 0x60_0018, 0x60_0019),
    ("written", 0x100_0FFA, 0x100_1007),
    ("written", 0x7FFF_FFF8, 0x7FFF_FFFB),
]
assert before.read(0x60_0010, 9) == b"counter=0"  # the snapshot is untouched
assert diff(mem, mem.copy()) == []
