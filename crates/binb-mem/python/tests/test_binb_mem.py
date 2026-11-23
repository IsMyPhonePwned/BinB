import doctest
import pathlib
import re
import runpy
import unittest

import binb_mem

CRATE = pathlib.Path(__file__).resolve().parents[2]


def load_tests(loader, tests, ignore):
    tests.addTests(doctest.DocTestSuite(binb_mem))
    return tests


class MemoryTests(unittest.TestCase):
    def test_regions_and_ro_write_upgrade(self):
        # elfbrowser: a store to a read-only page upgrades it to RW and succeeds.
        mem = binb_mem.Memory()
        mem.map(0x1000, 0x2000, "rw-")
        mem.protect(0x2000, 0x1000, "r--")
        self.assertEqual(mem.regions(), [(0x1000, 0x2000, "rw-"), (0x2000, 0x3000, "r--")])
        mem.write_int(0x1FF8, 0x1122334455667788)
        self.assertEqual(mem.read(0x1FFC, 4), bytes([0x44, 0x33, 0x22, 0x11]))
        mem.write(0x2000, b"\xff\xff")
        self.assertEqual(mem.perms(0x2000), "rw-")
        self.assertEqual(mem.read(0x2000, 2), b"\xff\xff")

    def test_none_page_rejects_writes(self):
        mem = binb_mem.Memory()
        mem.map(0x1000, 0x1000, "---")
        with self.assertRaises(binb_mem.MemoryFault) as cm:
            mem.write(0x1000, b"x")
        self.assertEqual((cm.exception.access, cm.exception.kind), ("write", "protection"))

    def test_peek_poke_and_cstr(self):
        mem = binb_mem.Memory()
        mem.map(0x5000, 0x1000, "r--")
        mem.poke(0x5000, b"ok\0")
        self.assertEqual(mem.read_cstr(0x5000), b"ok")
        self.assertEqual(mem.peek(0x5000, 2), b"ok")
        self.assertIsNone(mem.perms(0x9000))
        with self.assertRaises(binb_mem.MemoryFault) as cm:
            mem.read(0x9000, 1)
        self.assertEqual(cm.exception.kind, "not-mapped")

    def test_fetch_and_dirty_code(self):
        # Fetch uses READ (elfbrowser), so stop it with a --- page.
        mem = binb_mem.Memory()
        mem.map(0x7000, 0x1000, "rwx")
        mem.map(0x8000, 0x1000, "---")
        self.assertEqual(len(mem.fetch(0x7FFA)), 6)
        mem.write_int(0x7004, 0xCC, 1)
        mem.write_int(0x7005, 0xCC, 1)
        self.assertEqual(mem.take_dirty_code(), [7])
        self.assertEqual(mem.take_dirty_code(), [])

    def test_copy_is_a_snapshot(self):
        mem = binb_mem.Memory()
        mem.map(0x1000, 0x1000, "rw-")
        snap = mem.copy()
        mem.write(0x1000, b"new")
        self.assertEqual(snap.read(0x1000, 3), b"\0\0\0")
        self.assertEqual(len(snap), 1)

    def test_bad_arguments(self):
        mem = binb_mem.Memory()
        with self.assertRaises(ValueError):
            mem.map(0, 0x1000, "rwz")
        with self.assertRaises(ValueError):
            mem.read_int(0, 3)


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
