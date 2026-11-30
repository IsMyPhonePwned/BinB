import doctest
import pathlib
import re
import runpy
import threading
import unittest

import binb_mem
import binb_arm64

CRATE = pathlib.Path(__file__).resolve().parents[2]


def load_tests(loader, tests, ignore):
    tests.addTests(doctest.DocTestSuite(binb_arm64))
    return tests


def machine(code: bytes, mode: int = 64, regs=None):
    mem = binb_mem.Memory()
    mem.map(0x1000, 0x1000, "r-x")
    mem.poke(0x1000, code)
    cpu = binb_arm64.Cpu(mode)
    cpu.pc = 0x1000
    for name, val in (regs or {}).items():
        cpu[name] = val
    return cpu, mem


class CpuTests(unittest.TestCase):
    def test_registers(self):
        cpu = binb_arm64.Cpu(64)
        cpu["x0"] = 0xFFFF_FFFF_FFFF_FFFF
        cpu["w0"] = 1  # 32-bit write keeps upper? binding masks to 32
        self.assertEqual(cpu["w0"], 1)
        self.assertEqual(cpu["x0"], 1)
        cpu["sp"] = 0x7FFF_0000
        self.assertEqual(cpu["sp"], 0x7FFF_0000)
        with self.assertRaises(KeyError):
            cpu["xyz"]
        with self.assertRaises(ValueError):
            binb_arm64.Cpu(16)

    def test_movz_and_disassembly(self):
        cpu, mem = machine(bytes.fromhex("400580d2"))  # movz x0, #42
        self.assertEqual(
            cpu.disassemble(mem, count=1),
            [(0x1000, 4, "movz x0, #0x2a, lsl #0")],
        )
        cpu.step(mem)
        self.assertEqual(cpu["x0"], 42)

    def test_svc_stop(self):
        # mov x0,#0 ; mov x8,#93 ; svc #0
        cpu, mem = machine(bytes.fromhex("000080d2 a80b80d2 010000d4".replace(" ", "")))
        stop = cpu.run(mem)
        self.assertEqual(stop.kind, "syscall")
        self.assertEqual((cpu["x0"], cpu["x8"]), (0, 93))

    def test_page_fault_details(self):
        # ldr x0, [x1] with x1=0x5000 unmapped
        cpu, mem = machine(bytes.fromhex("200040f9"), regs={"x1": 0x5000})
        with self.assertRaises(binb_arm64.CpuFault) as cm:
            cpu.step(mem)
        e = cm.exception
        self.assertEqual((e.kind, e.signal, e.addr, e.access), ("page-fault", 11, 0x5000, "read"))
        mem.map(0x5000, 0x1000, "rw-")
        mem.write_int(0x5000, 7, 8)
        cpu.step(mem)
        self.assertEqual(cpu["x0"], 7)

    def test_neon_fadd(self):
        code = bytes.fromhex(
            "000080d2" "00fee7f2" "0000679e" "0100679e" "0288611e"
        )
        cpu, mem = machine(code)
        cpu.run(mem, max_insns=5)
        self.assertEqual(cpu.vreg(2) & ((1 << 64) - 1), 0x4000_0000_0000_0000)  # 2.0

    def test_lse_ldadd(self):
        code = bytes([0xA0, 0x00, 0x80, 0xD2]) + (0xF8200041).to_bytes(4, "little")
        mem = binb_mem.Memory()
        mem.map(0x1000, 0x1000, "r-x")
        mem.poke(0x1000, code)
        mem.map(0x2000, 0x1000, "rw-")
        mem.write_int(0x2000, 10, 8)
        cpu = binb_arm64.Cpu(64)
        cpu.pc = 0x1000
        cpu["x2"] = 0x2000
        cpu.step(mem)
        cpu.step(mem)
        self.assertEqual((cpu["x1"], mem.read_int(0x2000, 8)), (10, 15))

    def test_aarch32_thumb(self):
        cpu, mem = machine((0x202A).to_bytes(2, "little"), mode=32)
        cpu.step(mem)
        self.assertEqual(cpu["r0"], 42)

    def test_budget_and_snapshot(self):
        # .l: add x0, x0, #1 ; b .l
        cpu, mem = machine(bytes.fromhex("00040091" "ffffff17"))
        self.assertIsNone(cpu.run(mem, max_insns=1000))
        snap = cpu.copy(), mem.copy()
        cpu.run(mem, max_insns=10)
        self.assertEqual((cpu.icount, cpu["x0"]), (1010, 505))
        self.assertEqual((snap[0].icount, snap[0]["x0"]), (1000, 500))

    def test_rejects_other_objects(self):
        cpu = binb_arm64.Cpu()
        with self.assertRaises(TypeError):
            cpu.step(object())

    def test_memory_in_use_from_another_thread(self):
        cpu, mem = machine(bytes.fromhex("00000014"))  # b .
        done = threading.Event()
        errors = []

        def other():
            other_cpu = binb_arm64.Cpu()
            other_cpu.pc = 0x1000
            while not done.is_set():
                try:
                    other_cpu.step(mem)
                except RuntimeError as e:
                    errors.append(str(e))
                    return

        t = threading.Thread(target=other)
        t.start()
        try:
            while not errors and t.is_alive():
                cpu.run(mem, max_insns=2_000_000)
        finally:
            done.set()
            t.join()
        self.assertEqual(errors, ["the binb_mem.Memory is already in use"])


class DocsTests(unittest.TestCase):
    def test_examples_run(self):
        for path in sorted((CRATE / "python" / "examples").glob("*.py")):
            with self.subTest(example=path.name):
                runpy.run_path(str(path), run_name="__main__")

    def test_readme_python_snippets_run(self):
        blocks = re.findall(r"```python\n(.*?)```", (CRATE / "README.md").read_text(), re.S)
        self.assertTrue(blocks)
        for n, code in enumerate(blocks):
            with self.subTest(block=n):
                exec(compile(code, f"README.md[python {n}]", "exec"), {})


if __name__ == "__main__":
    unittest.main()
