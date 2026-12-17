import pathlib
import unittest

import binb_exec

DATA = pathlib.Path(__file__).resolve().parents[2] / "testdata"


class ExecTests(unittest.TestCase):
    def test_hello_x64(self):
        path = DATA / "hello-x64"
        if not path.exists():
            self.skipTest("hello-x64 missing")
        m = binb_exec.Machine.from_path(str(path), args=["./hello-x64"])
        self.assertEqual(m.arch, "x86_64")
        reason = m.run()
        self.assertEqual(reason["kind"], "exit")
        self.assertEqual(reason["code"], 0)
        self.assertIn(b"Hello", bytes(m.stdout))

    def test_fork_hello(self):
        path = DATA / "fork_hello-x64"
        if not path.exists():
            self.skipTest("fork_hello-x64 missing")
        m = binb_exec.Machine.from_path(str(path), args=["./fork_hello-x64"])
        m.max_instructions = 50_000_000
        reason = m.run()
        self.assertEqual(reason["kind"], "exit", reason)
        self.assertEqual(reason["code"], 0)
        out = bytes(m.stdout)
        self.assertIn(b"child", out)
        self.assertIn(b"parent", out)

    def test_thread_hello(self):
        path = DATA / "thread_hello-x64"
        if not path.exists():
            self.skipTest("thread_hello-x64 missing")
        m = binb_exec.Machine.from_path(str(path), args=["./thread_hello-x64"])
        m.max_instructions = 80_000_000
        reason = m.run()
        self.assertEqual(reason["kind"], "exit", reason)
        self.assertEqual(reason["code"], 0)
        out = bytes(m.stdout)
        self.assertIn(b"main", out)
        self.assertIn(b"thread", out)
        self.assertIn(b"joined", out)


if __name__ == "__main__":
    unittest.main()
