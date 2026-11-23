"""Randomized model-based test matching elfbrowser memory semantics.

Differences from a strict MMU model:
- stores to R/RX pages upgrade the page to RW/RWX and succeed;
- only --- pages reject writes with a protection fault;
- fetch requires READ (not EXEC) and stops at the first unreadable byte.
"""

import random
import unittest

from binb_mem import PAGE_SIZE, Memory, MemoryFault

BASE = 0x4000_0000
PAGES = 6


class Fault(Exception):
    def __init__(self, addr, access, kind):
        super().__init__(addr, access, kind)
        self.key = (addr, access, kind)


class Model:
    def __init__(self):
        self.pages = {}  # pn -> [perms, bytearray, code]
        self.dirty = []

    @staticmethod
    def _span(addr, size):
        first = addr // PAGE_SIZE
        last = (addr + size - 1) // PAGE_SIZE + 1 if size else first
        return range(first, last)

    def map(self, addr, size, perms):
        for pn in self._span(addr, size):
            old = self.pages.get(pn)
            if old and old[2]:
                self.dirty.append(pn)
            self.pages[pn] = [perms, bytearray(PAGE_SIZE), False]

    def unmap(self, addr, size):
        for pn in self._span(addr, size):
            old = self.pages.pop(pn, None)
            if old and old[2]:
                self.dirty.append(pn)

    def protect(self, addr, size, perms):
        ok = True
        for pn in self._span(addr, size):
            p = self.pages.get(pn)
            if p is None:
                ok = False
                continue
            if p[2] and "x" not in perms:
                p[2] = False
                self.dirty.append(pn)
            p[0] = perms
        return ok

    def _store_byte(self, a, b):
        p = self.pages.get(a // PAGE_SIZE)
        if p is None:
            raise Fault(a, "write", "not-mapped")
        if p[0] == "---":
            raise Fault(a, "write", "protection")
        if "w" not in p[0]:
            # Upgrade R-- / R-x / --x to include W (elfbrowser).
            p[0] = ("r" if "r" in p[0] else "-") + "w" + ("x" if "x" in p[0] else "-")
        p[1][a % PAGE_SIZE] = b
        if p[2]:
            p[2] = False
            self.dirty.append(a // PAGE_SIZE)

    def write(self, addr, data):
        for i, b in enumerate(data):
            self._store_byte(addr + i, b)

    def read(self, addr, size):
        out = bytearray()
        for a in range(addr, addr + size):
            p = self.pages.get(a // PAGE_SIZE)
            if p is None:
                raise Fault(a, "read", "not-mapped")
            if "r" not in p[0]:
                raise Fault(a, "read", "protection")
            out.append(p[1][a % PAGE_SIZE])
        return bytes(out)

    def peek(self, addr, size):
        for a in range(addr, addr + size):
            if a // PAGE_SIZE not in self.pages:
                raise Fault(addr, "read", "not-mapped")
        return bytes(self.pages[a // PAGE_SIZE][1][a % PAGE_SIZE] for a in range(addr, addr + size))

    def poke(self, addr, data):
        for i, b in enumerate(data):
            a = addr + i
            p = self.pages.get(a // PAGE_SIZE)
            if p is None:
                raise Fault(a, "write", "not-mapped")
            p[1][a % PAGE_SIZE] = b
            if p[2]:
                p[2] = False
                self.dirty.append(a // PAGE_SIZE)

    def fetch(self, addr, size):
        out = bytearray()
        for a in range(addr, addr + size):
            p = self.pages.get(a // PAGE_SIZE)
            if p is None or "r" not in p[0]:
                if not out:
                    raise Fault(a, "fetch", "not-mapped" if p is None else "protection")
                break
            p[2] = True
            out.append(p[1][a % PAGE_SIZE])
        return bytes(out)

    def regions(self):
        out = []
        for pn in sorted(self.pages):
            start, perms = pn * PAGE_SIZE, self.pages[pn][0]
            if out and out[-1][1] == start and out[-1][2] == perms:
                out[-1] = (out[-1][0], start + PAGE_SIZE, perms)
            else:
                out.append((start, start + PAGE_SIZE, perms))
        return out

    def take_dirty_code(self):
        d, self.dirty = self.dirty, []
        return d


def outcome(fn, *args):
    try:
        return ("ok", fn(*args))
    except MemoryFault as e:
        return ("fault", (e.addr, e.access, e.kind))
    except Fault as e:
        return ("fault", e.key)


def run_sequence(seed, steps=800):
    rng = random.Random(seed)
    mem, model = Memory(), Model()

    def addr():
        page = rng.randrange(PAGES + 1)
        off = rng.choice([rng.randrange(PAGE_SIZE), PAGE_SIZE - 1 - rng.randrange(8), rng.randrange(8)])
        return BASE + page * PAGE_SIZE + off

    def size():
        return rng.choice([0, rng.randrange(1, 17), rng.randrange(1, 17), rng.randrange(PAGE_SIZE)])

    def perms():
        return "".join(c if rng.random() < 0.5 else "-" for c in "rwx")

    for step in range(steps):
        ctx = f"seed {seed} step {step}"
        op = rng.randrange(9)
        if op == 0:
            a, n, p = addr(), rng.randrange(2 * PAGE_SIZE), perms()
            mem.map(a, n, p)
            model.map(a, n, p)
        elif op == 1:
            a, n = addr(), rng.randrange(2 * PAGE_SIZE)
            mem.unmap(a, n)
            model.unmap(a, n)
        elif op == 2:
            a, n, p = addr(), rng.randrange(2 * PAGE_SIZE), perms()
            assert mem.protect(a, n, p) == model.protect(a, n, p), ctx
        elif op in (3, 4):
            a, n = addr(), size()
            assert outcome(mem.read, a, n) == outcome(model.read, a, n), f"read {a:#x}+{n} {ctx}"
        elif op in (5, 6):
            a, data = addr(), rng.randbytes(size())
            assert outcome(mem.write, a, data) == outcome(model.write, a, data), f"write {a:#x} {ctx}"
            # Permissions may have been upgraded; sync model's view via regions check later.
            if outcome(mem.perms, a)[0] == "ok":
                # After a successful write, model and mem perms at `a` must match.
                if a // PAGE_SIZE in model.pages:
                    assert mem.perms(a) == model.pages[a // PAGE_SIZE][0], ctx
        elif op == 7:
            a, n = addr(), rng.randrange(1, 16)
            assert outcome(mem.fetch, a, n) == outcome(model.fetch, a, n), f"fetch {a:#x}+{n} {ctx}"
        else:
            assert mem.take_dirty_code() == model.take_dirty_code(), ctx
            assert mem.regions() == model.regions(), ctx
    assert mem.take_dirty_code() == model.take_dirty_code()


class ModelTests(unittest.TestCase):
    def test_random_sequences_match_elfbrowser_model(self):
        for seed in range(8):
            with self.subTest(seed=seed):
                run_sequence(seed)


if __name__ == "__main__":
    unittest.main()
