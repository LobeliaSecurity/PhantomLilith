import asyncio
import ctypes
import os
import unittest

from phantomlilith.process import open_process


class MemoryMapTests(unittest.TestCase):
    def setUp(self):
        self.process = open_process(os.getpid(), write=True)
        self.buffer = ctypes.create_string_buffer(b"PLILITHMEMTEST!!")
        self.address = ctypes.addressof(self.buffer)

    def tearDown(self):
        self.process.close()

    def test_read_write_search_undo(self):
        original = self.process.memory.read(self.address, 4)
        self.assertEqual(original, b"PLIL")
        self.process.memory.write(self.address, b"XXXX")
        self.assertEqual(self.process.memory.read(self.address, 4), b"XXXX")
        self.assertEqual(self.buffer.raw[:4], b"XXXX")
        found = self.process.memory.search(b"XXXXITH", start=self.address, size=16)
        self.assertEqual(found, [self.address])
        self.process.memory.undo_all()
        self.assertEqual(self.process.memory.read(self.address, 4), b"PLIL")
        self.assertEqual(self.buffer.raw[:4], b"PLIL")

    def test_modules_and_resolve(self):
        ntdll = self.process.modules["ntdll.dll"]
        self.assertGreater(ntdll.base, 0)
        close = ntdll.export("NtClose")
        self.assertEqual(self.process.resolve("ntdll.dll!NtClose"), close)
        self.assertEqual(self.process.resolve("ntdll.dll+0x0"), ntdll.base)
        self.assertEqual(self.process.memory.read(ntdll.base, 2), b"MZ")
        self.assertTrue(ntdll.pe().sections)
        self.assertEqual(ntdll.export("ntclose"), close)

    def test_search_aob_max_hits_and_rescan(self):
        self.process.memory.write(self.address, b"XXXX")
        hits = self.process.memory.search("58 58 58 58 49", start=self.address, size=16)
        self.assertEqual(hits, [self.address])
        masked = self.process.memory.search("58 ?? 58 58", start=self.address, size=16)
        self.assertIn(self.address, masked)
        limited = self.process.memory.search(b"MZ", max_hits=1)
        self.assertEqual(len(limited), 1)
        rescanned = self.process.memory.rescan(compare="unchanged")
        self.assertEqual(rescanned, limited)
        self.process.memory.undo_all()

    def test_search_async(self):
        hits = asyncio.run(
            self.process.memory.search_async(b"PLILITHMEMTEST", start=self.address, size=16)
        )
        self.assertEqual(hits, [self.address])


if __name__ == "__main__":
    unittest.main()
