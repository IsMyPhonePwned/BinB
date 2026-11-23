import doctest
import pathlib
import re
import runpy
import threading
import unittest

import binb_mem
import binb_x86

CRATE = pathlib.Path(__file__).resolve().parents[2]


def load_tests(loader, tests, ignore):
    tests.addTests(doctest.DocTestSuite(binb_x86))
    return tests


def machine(code: bytes, mode: int = 64, **kw):
    mem = binb_mem.Memory()
    mem.map(0x1000, 0x1000, "r-x")
    mem.poke(0x1000, code)
    cpu = binb_x86.Cpu(mode, **kw)
    cpu.rip = 0x1000
    return cpu, mem


class CpuTests(unittest.TestCase):
    def test_registers(self):
        cpu = binb_x86.Cpu(64)
        cpu["rax"] = 0xFFFF_FFFF_FFFF_FFFF
        cpu["ah"] = 0x12
        self.assertEqual(cpu["ax"], 0x12FF)
        cpu["eax"] = 1  # 32-bit writes zero-extend
        self.assertEqual(cpu["rax"], 1)
        with self.assertRaises(KeyError):
            cpu["xyz"]
        with self.assertRaises(ValueError):
            binb_x86.Cpu(16)

    def test_sse_and_x87_state(self):
        # mov eax, 3 ; cvtsi2sd xmm0, eax ; fldpi ; hlt
        cpu, mem = machine(bytes.fromhex("b803000000" "f20f2ac0" "d9eb" "f4"))
        with self.assertRaises(binb_x86.CpuFault) as cm:
            cpu.run(mem)
        self.assertEqual((cm.exception.kind, cm.exception.error_code), ("#GP", 0))
        self.assertEqual(cpu.xmm(0), 0x4008000000000000)  # 3.0
        self.assertAlmostEqual(cpu.st(0), 3.141592653589793)
        self.assertIsNone(cpu.st(1))

    def test_int80_stop_and_disassembly(self):
        cpu, mem = machine(bytes.fromhex("b801000000cd80"), mode=32)
        self.assertEqual(cpu.disassemble(mem, count=2), [(0x1000, 5, "mov eax, 1"), (0x1005, 2, "int 0x80")])
        stop = cpu.run(mem)
        self.assertEqual((stop.kind, stop.vector), ("interrupt", 0x80))
        self.assertEqual(cpu.rip, 0x1007)

    def test_page_fault_details(self):
        cpu, mem = machine(bytes.fromhex("8b042500500000"))  # mov eax, [0x5000]
        with self.assertRaises(binb_x86.CpuFault) as cm:
            cpu.step(mem)
        e = cm.exception
        self.assertEqual((e.kind, e.signal, e.addr, e.access), ("#PF", 11, 0x5000, "read"))
        mem.map(0x5000, 0x1000, "rw-")
        mem.write_int(0x5000, 7, 4)
        cpu.step(mem)
        self.assertEqual(cpu["eax"], 7)

    def test_budget_and_snapshot(self):
        cpu, mem = machine(bytes.fromhex("ffc0ebfc"))  # .l: inc eax ; jmp .l
        self.assertIsNone(cpu.run(mem, max_insns=1000))
        snap = cpu.copy(), mem.copy()
        cpu.run(mem, max_insns=10)
        self.assertEqual((cpu.icount, cpu["eax"]), (1010, 505))
        self.assertEqual((snap[0].icount, snap[0]["eax"]), (1000, 500))

    def test_rejects_other_objects(self):
        cpu = binb_x86.Cpu()
        with self.assertRaises(TypeError):
            cpu.step(object())

    def test_memory_in_use_from_another_thread(self):
        cpu, mem = machine(bytes.fromhex("ebfe"))  # jmp $
        done = threading.Event()
        errors = []

        def other():
            other_cpu = binb_x86.Cpu()
            other_cpu.rip = 0x1000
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
                cpu.run(mem, max_insns=2_000_000)  # holds the memory, GIL released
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
