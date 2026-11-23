"""Randomized integer-instruction test against a Python big-int reference.

Instructions are hand-encoded (register forms, eax/ecx/edx operands) and
run one at a time with random register values and random initial flags.
Results and every *defined* status flag must match; flags an instruction
leaves undefined are masked per the Intel SDM.
"""

import random
import unittest

from binb_mem import Memory
from binb_x86 import Cpu, CpuFault

CODE = 0x40_0000

CF, PF, AF, ZF, SF, OF = 1 << 0, 1 << 2, 1 << 4, 1 << 6, 1 << 7, 1 << 11
STATUS = CF | PF | AF | ZF | SF | OF

PREFIX = {8: b"", 16: b"\x66", 32: b"", 64: b"\x48"}
REG = {8: ("al", "cl", "dl"), 16: ("ax", "cx", "dx"), 32: ("eax", "ecx", "edx"), 64: ("rax", "rcx", "rdx")}


def szp(r, bits):
    f = 0
    if r == 0:
        f |= ZF
    if r >> (bits - 1) & 1:
        f |= SF
    if bin(r & 0xFF).count("1") % 2 == 0:
        f |= PF
    return f


def signed(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


def add_flags(a, b, c, bits):
    m = (1 << bits) - 1
    full = a + b + c
    r = full & m
    f = szp(r, bits) | (CF if full >> bits else 0) | (AF if (a ^ b ^ r) & 0x10 else 0)
    if ((a ^ r) & (b ^ r)) >> (bits - 1) & 1:
        f |= OF
    return r, f


def sub_flags(a, b, c, bits):
    m = (1 << bits) - 1
    full = a - b - c
    r = full & m
    f = szp(r, bits) | (CF if full < 0 else 0) | (AF if (a ^ b ^ r) & 0x10 else 0)
    if ((a ^ b) & (a ^ r)) >> (bits - 1) & 1:
        f |= OF
    return r, f


# Binary ALU ops: (opcode for 8-bit, reference(a, b, cf, bits) -> (result or None, flags, undefined))
def _logic(fn):
    return lambda a, b, cf, bits: (fn(a, b), szp(fn(a, b), bits), AF)


BINARY = {
    "add": (0x00, lambda a, b, cf, bits: (*add_flags(a, b, 0, bits), 0)),
    "or": (0x08, _logic(lambda a, b: a | b)),
    "adc": (0x10, lambda a, b, cf, bits: (*add_flags(a, b, cf, bits), 0)),
    "sbb": (0x18, lambda a, b, cf, bits: (*sub_flags(a, b, cf, bits), 0)),
    "and": (0x20, _logic(lambda a, b: a & b)),
    "sub": (0x28, lambda a, b, cf, bits: (*sub_flags(a, b, 0, bits), 0)),
    "xor": (0x30, _logic(lambda a, b: a ^ b)),
    "cmp": (0x38, lambda a, b, cf, bits: (None, sub_flags(a, b, 0, bits)[1], 0)),
    "test": (0x84, lambda a, b, cf, bits: (None, szp(a & b, bits), AF)),
}


def operand(rng, bits):
    m = (1 << bits) - 1
    sign = 1 << (bits - 1)
    return rng.choice([0, 1, m, sign, sign - 1, sign + 1, rng.randrange(16), m - rng.randrange(16), rng.getrandbits(bits)]) & m


class Machine:
    def __init__(self, mode):
        self.mem = Memory()
        self.mem.map(CODE, 0x1000, "r-x")
        self.cpu = Cpu(mode)

    def run(self, code, regs, flags):
        self.mem.poke(CODE, code + b"\xf4")
        cpu = self.cpu
        for name, value in regs.items():
            cpu[name] = value
        cpu.rflags = 0x202 | flags
        cpu.rip = CODE
        cpu.step(self.mem)
        return cpu


class AluModelTests(unittest.TestCase):
    CASES = 1000

    def check_flags(self, cpu, f0, want, modified, undefined, what):
        got = cpu.rflags & STATUS
        expect = (f0 & ~modified | want & modified) & STATUS
        care = STATUS & ~undefined
        self.assertEqual(got & care, expect & care, f"{what}: flags {got:#x}, want {expect:#x} (mask {care:#x})")

    def test_binary_alu(self):
        rng = random.Random(1)
        for mode, sizes in ((64, (8, 16, 32, 64)), (32, (8, 16, 32))):
            m = Machine(mode)
            for name, (op8, ref) in BINARY.items():
                for bits in sizes:
                    code = PREFIX[bits] + bytes([op8 + (bits != 8), 0xC8])  # op eax, ecx
                    dst, src, _ = REG[bits]
                    for _ in range(self.CASES):
                        a, b, f0 = operand(rng, bits), operand(rng, bits), rng.getrandbits(12) & STATUS
                        what = f"{mode}-bit {name} {dst}={a:#x}, {src}={b:#x} cf={f0 & 1}"
                        cpu = m.run(code, {"rax": 0, "rcx": 0, dst: a, src: b} if mode == 64 else {"eax": 0, "ecx": 0, dst: a, src: b}, f0)
                        [(_, _, text)] = cpu.disassemble(m.mem, CODE)
                        self.assertTrue(text.startswith(name), text)
                        r, f, undef = ref(a, b, f0 & CF, bits)
                        self.assertEqual(cpu[dst], a if r is None else r, what)
                        self.assertEqual(cpu[src], b, what)
                        self.check_flags(cpu, f0, f, STATUS, undef, what)

    def test_shifts_by_cl(self):
        rng = random.Random(2)
        m = Machine(64)
        for name, ext in (("shl", 4), ("shr", 5), ("sar", 7)):
            for bits in (8, 16, 32, 64):
                code = PREFIX[bits] + bytes([0xD2 + (bits != 8), 0xC0 | ext << 3])  # op eax, cl
                dst = REG[bits][0]
                mask = (1 << bits) - 1
                for _ in range(self.CASES):
                    a = operand(rng, bits)
                    cl = rng.choice([0, 1, 2, rng.randrange(bits + 2), rng.randrange(256)])
                    f0 = rng.getrandbits(12) & STATUS
                    cpu = m.run(code, {"rax": a, "rcx": cl}, f0)
                    cnt = cl & (0x3F if bits == 64 else 0x1F)
                    what = f"{name} {dst}={a:#x}, cl={cl}"
                    if cnt == 0:
                        self.assertEqual(cpu[dst], a, what)
                        self.assertEqual(cpu.rflags & STATUS, f0, what)
                        continue
                    if name == "shl":
                        r = (a << cnt) & mask
                        cf = (a << cnt) >> bits & 1
                        of = (r >> (bits - 1) & 1) ^ cf
                    elif name == "shr":
                        r = a >> cnt
                        cf = a >> (cnt - 1) & 1
                        of = a >> (bits - 1) & 1
                    else:
                        sa = signed(a, bits)
                        r = (sa >> cnt) & mask
                        cf = (sa >> (cnt - 1)) & 1
                        of = 0
                    undef = AF | (OF if cnt != 1 else 0) | (CF if cnt >= bits else 0)
                    f = szp(r, bits) | (CF if cf else 0) | (OF if of else 0)
                    self.assertEqual(cpu[dst], r, what)
                    self.check_flags(cpu, f0, f, STATUS, undef, what)

    def test_unary(self):
        rng = random.Random(3)
        m = Machine(64)
        # (name, opcode for 8-bit, modrm on eax)
        for name, op8, modrm in (("inc", 0xFE, 0xC0), ("dec", 0xFE, 0xC8), ("not", 0xF6, 0xD0), ("neg", 0xF6, 0xD8)):
            for bits in (8, 16, 32, 64):
                code = PREFIX[bits] + bytes([op8 + (bits != 8), modrm])
                dst = REG[bits][0]
                for _ in range(self.CASES):
                    a, f0 = operand(rng, bits), rng.getrandbits(12) & STATUS
                    cpu = m.run(code, {"rax": a}, f0)
                    what = f"{name} {dst}={a:#x}"
                    if name == "inc":
                        r, f = add_flags(a, 1, 0, bits)
                        modified = STATUS & ~CF
                    elif name == "dec":
                        r, f = sub_flags(a, 1, 0, bits)
                        modified = STATUS & ~CF
                    elif name == "neg":
                        r, f = sub_flags(0, a, 0, bits)
                        modified = STATUS
                    else:
                        r, f, modified = ~a & ((1 << bits) - 1), 0, 0
                    self.assertEqual(cpu[dst], r, what)
                    self.check_flags(cpu, f0, f, modified, 0, what)

    def test_mul_div(self):
        rng = random.Random(4)
        m = Machine(64)
        for name, ext in (("mul", 4), ("imul", 5), ("div", 6), ("idiv", 7)):
            for bits in (8, 16, 32, 64):
                code = PREFIX[bits] + bytes([0xF6 + (bits != 8), 0xC1 | ext << 3])  # op ecx
                mask = (1 << bits) - 1
                for _ in range(self.CASES):
                    a, b, f0 = operand(rng, bits), operand(rng, bits), rng.getrandbits(12) & STATUS
                    hi = rng.choice([0, rng.randrange(4), mask, operand(rng, bits)])
                    regs = {"rax": a | (hi << 8 if bits == 8 else 0), "rcx": b, "rdx": hi if bits != 8 else 0}
                    what = f"{name}{bits} a={a:#x} b={b:#x} hi={hi:#x}"
                    if name in ("mul", "imul"):
                        cpu = m.run(code, regs, f0)
                        if name == "mul":
                            full = a * b
                            over = full >> bits != 0
                        else:
                            full = signed(a, bits) * signed(b, bits)
                            over = full != signed(full & mask, bits)
                        lo, high = full & mask, (full >> bits) & mask
                        if bits == 8:
                            self.assertEqual(cpu["ax"], high << 8 | lo, what)
                        else:
                            self.assertEqual((cpu[REG[bits][0]], cpu[REG[bits][2]]), (lo, high), what)
                        self.check_flags(cpu, f0, CF | OF if over else 0, CF | OF, SF | ZF | AF | PF, what)
                        continue
                    n = (hi & (0xFF if bits == 8 else mask)) << bits | a
                    if name == "div":
                        q, r = (n // b, n % b) if b else (None, None)
                        ok = b != 0 and q <= mask
                    else:
                        sn, sb = signed(n, 2 * bits), signed(b, bits)
                        if sb:
                            q = abs(sn) // abs(sb) * (1 if (sn < 0) == (sb < 0) else -1)
                            r = sn - q * sb
                        ok = sb != 0 and -(1 << (bits - 1)) <= q < (1 << (bits - 1))
                    if not ok:
                        with self.assertRaises(CpuFault, msg=what) as cm:
                            m.run(code, regs, f0)
                        self.assertEqual((cm.exception.kind, cm.exception.signal), ("#DE", 8), what)
                        self.assertEqual(m.cpu.rip, CODE, what)
                        continue
                    cpu = m.run(code, regs, f0)
                    if bits == 8:
                        self.assertEqual(cpu["ax"], (r & 0xFF) << 8 | q & 0xFF, what)
                    else:
                        self.assertEqual((cpu[REG[bits][0]], cpu[REG[bits][2]]), (q & mask, r & mask), what)


if __name__ == "__main__":
    unittest.main()
