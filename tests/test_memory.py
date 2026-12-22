import asyncio
import ctypes
import os
import tempfile
import unittest
from pathlib import Path

from phantomlilith.memory import parse_aob
from phantomlilith.process import open_process


class MemoryMapTests(unittest.TestCase):
    def setUp(self):
        self.process = open_process(os.getpid(), write=True)
        self.buffer = ctypes.create_string_buffer(b"PLILITHMEMTEST!!")
        self.address = ctypes.addressof(self.buffer)

    def tearDown(self):
        self.process.close()

    def _addresses(self, hits):
        return [hit.address for hit in hits]

    def test_read_write_search_undo(self):
        original = self.process.memory.read(self.address, 4)
        self.assertEqual(original, b"PLIL")
        self.process.memory.write(self.address, b"XXXX")
        self.assertEqual(self.process.memory.read(self.address, 4), b"XXXX")
        self.assertEqual(self.buffer.raw[:4], b"XXXX")
        found = self.process.memory.search(b"XXXXITH", start=self.address, size=16)
        self.assertEqual(self._addresses(found), [self.address])
        self.assertEqual(found[0].value, b"XXXXITH")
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
        kernel32 = self.process.modules["kernel32.dll"].pe()
        self.assertGreater(len(kernel32.imports()), 0)
        self.assertGreater(len(kernel32.relocations()), 0)

    def test_search_aob_max_hits_and_rescan(self):
        self.process.memory.write(self.address, b"XXXX")
        hits = self.process.memory.search("58 58 58 58 49", start=self.address, size=16)
        self.assertEqual(self._addresses(hits), [self.address])
        masked = self.process.memory.search("58 ?? 58 58", start=self.address, size=16)
        self.assertIn(self.address, self._addresses(masked))
        limited = self.process.memory.search(b"MZ", max_hits=1)
        self.assertEqual(len(limited), 1)
        rescanned = self.process.memory.rescan(compare="unchanged")
        self.assertEqual(self._addresses(rescanned), self._addresses(limited))
        self.process.memory.undo_all()

    def test_nibble_mask(self):
        values, mask = parse_aob("4? ?F")
        self.assertEqual(values, b"\x40\x0F")
        self.assertEqual(mask, b"\xF0\x0F")
        self.process.memory.write(self.address, b"\x4A\x1F")
        hits = self.process.memory.search("4? ?F", start=self.address, size=2)
        self.assertEqual(self._addresses(hits), [self.address])
        self.process.memory.undo_all()

    def test_search_value_string_and_module(self):
        number = ctypes.c_uint32(0xA1B2C3D4)
        address = ctypes.addressof(number)
        hits = self.process.memory.search_value(0xA1B2C3D4, type="u32", start=address, size=4)
        self.assertEqual(self._addresses(hits), [address])
        text_hits = self.process.memory.search_string("PLILITHMEMTEST", start=self.address, size=16)
        self.assertEqual(self._addresses(text_hits), [self.address])
        mz = self.process.memory.search(b"MZ", module=self.process.name, max_hits=1)
        self.assertEqual(len(mz), 1)
        self.assertEqual(mz[0].module.lower(), self.process.name.lower())
        image = self.process.memory.search(b"MZ", start=self.process.image_base, size=2, mem_type="image")
        self.assertEqual(self._addresses(image), [self.process.image_base])

    def test_unknown_snapshot_and_float_rescan(self):
        value = ctypes.c_float(1.5)
        address = ctypes.addressof(value)
        hits = self.process.memory.snapshot_unknown(type="f32", start=address, size=4)
        self.assertEqual(self._addresses(hits), [address])
        value.value = 2.5
        increased = self.process.memory.rescan(hits, compare="increased", type="f32")
        self.assertEqual(self._addresses(increased), [address])
        changed = self.process.memory.rescan(increased, compare="unchanged", type="f32")
        self.assertEqual(self._addresses(changed), [address])

    def test_named_session_save_load_and_pointer(self):
        target = ctypes.c_uint64(0x1111222233334444)
        pointer = ctypes.c_uint64(ctypes.addressof(target))
        session = self.process.memory.session("ptrscan")
        hits = session.search_pointer(ctypes.addressof(target), start=ctypes.addressof(pointer), size=8)
        self.assertEqual(self._addresses(hits), [ctypes.addressof(pointer)])
        path = Path(tempfile.gettempdir()) / f"phantomlilith_scan_{os.getpid()}.json"
        session.save(path)
        loaded = self.process.memory.session("loaded")
        restored = loaded.load(path)
        self.assertEqual(self._addresses(restored), [ctypes.addressof(pointer)])
        path.unlink(missing_ok=True)

    def test_encoded_string_pointer_scan_and_xrefs(self):
        encoded = ctypes.create_string_buffer(bytes(byte ^ 0x5A for byte in b"SECRET"))
        hits = self.process.memory.search_encoded_string(
            "SECRET", start=ctypes.addressof(encoded), size=6, max_hits=4
        )
        self.assertIn(ctypes.addressof(encoded), self._addresses(hits))
        target = ctypes.c_uint64(0x1234)
        pointer = ctypes.c_uint64(ctypes.addressof(target))
        chains = self.process.memory.pointer_scan(
            ctypes.addressof(target),
            depth=1,
            max_offset=0,
            module_roots=False,
            start=ctypes.addressof(pointer),
            size=8,
        )
        self.assertTrue(chains)
        self.assertEqual(chains[0].root, ctypes.addressof(pointer))
        ntdll = self.process.modules["ntdll.dll"]
        xrefs = self.process.memory.find_xrefs(ntdll.export("NtClose"), module="ntdll.dll", max_hits=2)
        self.assertTrue(xrefs)

    def test_search_async(self):
        hits = asyncio.run(
            self.process.memory.search_async(b"PLILITHMEMTEST", start=self.address, size=16)
        )
        self.assertEqual(self._addresses(hits), [self.address])


if __name__ == "__main__":
    unittest.main()
