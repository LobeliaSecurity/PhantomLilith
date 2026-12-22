import ctypes
import unittest

from phantomlilith import structs
from phantomlilith.structs.context import CONTEXT
from phantomlilith.structs.debug import CREATE_PROCESS_DEBUG_INFO, CREATE_THREAD_DEBUG_INFO, DEBUG_EVENT, RIP_INFO
from phantomlilith.structs.memory import MEMORY_BASIC_INFORMATION
from phantomlilith.structs.pe import IMAGE_DOS_HEADER, IMAGE_NT_HEADERS64
from phantomlilith.structs.gui import INPUT, MONITORINFOEXW, RECT, WINDOWPLACEMENT
from phantomlilith.structs.peb import PEB, TEB
from phantomlilith.structs.process import PROCESS_BASIC_INFORMATION, STARTUPINFOW


class StructLayoutTests(unittest.TestCase):
    def test_context_size_and_alignment_storage(self):
        self.assertEqual(ctypes.sizeof(CONTEXT), 1232)
        self.assertEqual(CONTEXT.Rip.offset, 0xF8)
        self.assertEqual(CONTEXT.Rax.offset, 0x78)

    def test_debug_event_layout(self):
        self.assertEqual(ctypes.sizeof(DEBUG_EVENT), 176)
        self.assertEqual(CREATE_THREAD_DEBUG_INFO.lpStartAddress.offset, 16)
        self.assertEqual(CREATE_PROCESS_DEBUG_INFO.lpStartAddress.offset, 48)
        self.assertEqual(ctypes.sizeof(RIP_INFO), 8)
        self.assertEqual(RIP_INFO.dwError.offset, 0)
        self.assertEqual(RIP_INFO.dwType.offset, 4)

    def test_memory_and_process_structs(self):
        self.assertEqual(ctypes.sizeof(MEMORY_BASIC_INFORMATION), 48)
        self.assertEqual(MEMORY_BASIC_INFORMATION.RegionSize.offset, 24)
        self.assertEqual(ctypes.sizeof(PROCESS_BASIC_INFORMATION), 48)
        self.assertEqual(PROCESS_BASIC_INFORMATION.PebBaseAddress.offset, 8)
        self.assertEqual(ctypes.sizeof(STARTUPINFOW), 104)

    def test_peb_teb_pe(self):
        self.assertEqual(PEB.ImageBaseAddress.offset, 0x10)
        self.assertEqual(TEB.ProcessEnvironmentBlock.offset, 0x60)
        self.assertEqual(ctypes.sizeof(IMAGE_DOS_HEADER), 64)
        self.assertEqual(IMAGE_DOS_HEADER.e_lfanew.offset, 0x3C)
        self.assertEqual(ctypes.sizeof(IMAGE_NT_HEADERS64), 264)
        self.assertTrue(hasattr(structs, "MODULEINFO"))

    def test_gui_structs(self):
        self.assertEqual(ctypes.sizeof(RECT), 16)
        self.assertEqual(ctypes.sizeof(WINDOWPLACEMENT), 44)
        self.assertEqual(ctypes.sizeof(MONITORINFOEXW), 104)
        self.assertEqual(ctypes.sizeof(INPUT), 40)
        self.assertEqual(INPUT.union.offset, 8)
        self.assertTrue(hasattr(structs, "INPUT"))
        self.assertTrue(hasattr(structs, "RECT"))
        from phantomlilith.structs.context import WOW64_CONTEXT
        from phantomlilith.structs.pe import IMAGE_NT_HEADERS32, IMAGE_OPTIONAL_HEADER32

        self.assertGreater(ctypes.sizeof(WOW64_CONTEXT), 700)
        self.assertEqual(IMAGE_OPTIONAL_HEADER32.Magic.offset, 0)
        self.assertGreater(ctypes.sizeof(IMAGE_NT_HEADERS32), 200)
        from phantomlilith.cpu import disassemble

        self.assertEqual(disassemble(b"\x90").mnemonic, "nop")
        self.assertEqual(disassemble(b"\xC3").mnemonic, "ret")
        call = disassemble(b"\xE8\x00\x00\x00\x00", address=0x1000)
        self.assertEqual(call.mnemonic, "call")
        self.assertEqual(call.relative_target, 0)


if __name__ == "__main__":
    unittest.main()
