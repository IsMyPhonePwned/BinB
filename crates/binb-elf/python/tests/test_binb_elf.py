import pathlib
import unittest

import binb_mem
import binb_elf

EXEC = pathlib.Path(__file__).resolve().parents[3] / "binb-exec" / "testdata"


class ElfLoadTests(unittest.TestCase):
    def test_load_static_hello(self):
        path = EXEC / "hello-x64"
        if not path.exists():
            self.skipTest("hello-x64 fixture missing")
        elf = path.read_bytes()
        mem = binb_mem.Memory()
        info = binb_elf.load_elf(mem, elf)
        self.assertEqual(info["arch"], "x86_64")
        self.assertGreater(info["entry"], 0)
        sp = binb_elf.setup_stack(mem, info, args=["./hello-x64"])
        self.assertGreater(sp, 0)
        self.assertLessEqual(sp, info["stack_top"])


if __name__ == "__main__":
    unittest.main()
