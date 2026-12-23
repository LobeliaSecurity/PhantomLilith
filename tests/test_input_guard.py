"""Mouse detection without touching the real mouse: the hook procedure is called directly."""

import ctypes
import unittest
from unittest import mock

from phantomlilith import input_guard
from phantomlilith.defines import LowLevelHookFlags, WindowMessages
from phantomlilith.structs.gui import MSLLHOOKSTRUCT


class MouseMoveTests(unittest.TestCase):
    def setUp(self):
        self.guard = input_guard.InputGuard()
        self.guard._last_mouse = (100, 100)
        self.now = 1000.0
        for patch in (
            mock.patch.object(input_guard.user32.user32, "CallNextHookEx", return_value=0),
            mock.patch.object(input_guard.time, "monotonic", side_effect=lambda: self.now),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def move(self, x, y, *, seconds=0.01, injected=False):
        self.now += seconds
        info = MSLLHOOKSTRUCT()
        info.pt.x, info.pt.y = x, y
        info.flags = LowLevelHookFlags.LLMHF_INJECTED if injected else 0
        self.guard._mouse_hook_proc(0, WindowMessages.WM_MOUSEMOVE, ctypes.addressof(info))
        return self.guard.paused

    def test_first_large_move_pauses(self):
        self.assertTrue(self.move(400, 100))

    def test_slow_movement_pauses(self):
        self.assertFalse(any(self.move(100 + step, 100) for step in range(1, 17)))
        self.assertTrue(self.move(117, 100))

    def test_occasional_jitter_does_not_pause(self):
        self.assertFalse(any(self.move(100 + step, 100, seconds=2) for step in range(1, 60)))

    def test_agent_movement_does_not_pause(self):
        self.assertFalse(self.move(800, 600, injected=True))
        self.assertFalse(self.move(803, 600))


if __name__ == "__main__":
    unittest.main()