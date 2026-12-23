import asyncio
import struct
import subprocess
import tempfile
import threading
import unittest
import zlib
from pathlib import Path

from phantomlilith.capture import Frame
from phantomlilith.remote.config import AgentPolicy
from phantomlilith.remote.desktop_worker import DesktopBackend, InputStopped, _Guard, encode_png
from phantomlilith.remote.files import FilesBackend
from phantomlilith.remote.protocol import RemoteError

AGENT = AgentPolicy("a", "ab" * 32, "lab1")


class FakeDriver:
    def __init__(self):
        self.paused = False
        self.last_person_input = 0.0
        self.events = []
        self.entered = threading.Event()

    def start(self):
        pass

    def stop(self):
        pass

    def capture(self, monitor):
        return Frame(200, 100, bytes(200 * 100 * 4), 0.0, "fake"), -200, 50

    def perform(self, action, check):
        self.events.append(action)
        if action.get("text") == "block":
            self.entered.set()
            while True:
                check()
                threading.Event().wait(0.01)

    def release_keys(self):
        self.events.append("release")


class ErrorAssertions:
    async def assert_error(self, code, awaitable):
        with self.assertRaises(RemoteError) as caught:
            await awaitable
        self.assertEqual(caught.exception.code, code)


class DesktopTests(ErrorAssertions, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = FakeDriver()
        self.backend = DesktopBackend(self.driver)
        self.addCleanup(self.backend.stop)

    async def call(self, session, method, **params):
        return (await self.backend.call(session, AGENT, method, params, b""))[0]

    async def capture(self, session, **params):
        return (await self.call(session, "screen.capture", **params))["frame_id"]

    async def act(self, session, frame_id, *actions):
        return await self.call(
            session, "input.action", frame_id=frame_id, actions=list(actions) or [KEY]
        )

    async def test_two_viewers_but_one_controller(self):
        await asyncio.gather(self.capture("s1"), self.capture("s2"))
        await self.call("s1", "input.acquire")
        await self.assert_error("busy", self.call("s2", "input.acquire"))
        await self.assert_error("no_lease", self.act("s2", await self.capture("s2")))
        await self.call("s1", "input.release")
        await self.call("s2", "input.acquire")

    async def test_coordinates_include_origin_and_scale(self):
        await self.call("s1", "input.acquire")
        frame = await self.call("s1", "screen.capture", max_size=100)
        self.assertEqual((frame["width"], frame["height"], frame["scale"]), (100, 50, 2))
        await self.act("s1", frame["frame_id"], {"type": "move", "x": 10, "y": 20})
        self.assertEqual(self.driver.events[0], {"type": "move", "x": -179, "y": 91})
        frame_id = await self.capture("s1", max_size=100)
        await self.assert_error(
            "invalid", self.act("s1", frame_id, {"type": "click", "x": 100, "y": 0})
        )

    async def test_old_and_foreign_frames_are_rejected(self):
        await self.call("s1", "input.acquire")
        used, other, foreign = [await self.capture(name) for name in ("s1", "s1", "s2")]
        await self.assert_error("stale_frame", self.act("s1", foreign))
        await self.act("s1", used)
        await self.assert_error("stale_frame", self.act("s1", other))

    async def test_person_pauses_input_and_invalidates_frames(self):
        await self.call("s1", "input.acquire")
        frame_id = await self.capture("s1")
        self.driver.paused = True
        await self.assert_error("paused", self.act("s1", frame_id))
        self.driver.paused = False
        await self.assert_error("stale_frame", self.act("s1", frame_id))

    async def test_unnoticed_pause_invalidates_frames(self):
        await self.call("s1", "input.acquire")
        frame_id = await self.capture("s1")
        self.driver.last_person_input = 1.0
        await self.assert_error("stale_frame", self.act("s1", frame_id))

    async def test_invalid_batch_performs_nothing(self):
        await self.call("s1", "input.acquire")
        frame_id = await self.capture("s1")
        await self.assert_error("invalid", self.act("s1", frame_id, KEY, {"type": "nope"}))
        self.assertEqual(self.driver.events, [])

    async def test_disconnect_stops_input_and_releases_keys(self):
        await self.call("s1", "input.acquire")
        frame_id = await self.capture("s1")
        task = asyncio.create_task(self.act("s1", frame_id, {"type": "text", "text": "block"}, KEY))
        await asyncio.to_thread(self.driver.entered.wait, 5)
        await asyncio.wait_for(self.backend.close_session("s1"), 5)
        await self.assert_error("no_lease", task)
        self.assertEqual(self.driver.events[-1], "release")
        self.assertNotIn(KEY, self.driver.events)
        await self.assert_error("closed", self.call("s1", "input.acquire"))

    async def test_lease_expires(self):
        await self.call("s1", "input.acquire", seconds=1)
        await asyncio.sleep(1.1)
        self.assertIn("release", self.driver.events)
        await self.call("s2", "input.acquire")

    def test_guard_raises_instead_of_waiting(self):
        guard = _Guard()
        guard.pause()
        with self.assertRaises(InputStopped):
            guard.wait_if_paused()

    def test_png_encoding(self):
        blue, red = b"\xff\x00\x00\x00", b"\x00\x00\xff\x00"
        png, width, height = encode_png(Frame(2, 2, (blue + red) * 2, 0.0, "x"))
        self.assertEqual((width, height), (2, 2))
        size = struct.unpack(">I", png[33:37])[0]
        rows = zlib.decompress(png[41 : 41 + size])
        self.assertEqual(rows, b"\0\x00\x00\xff\xff\x00\x00" * 2)


KEY = {"type": "key", "keys": ["a"]}


class FileTests(ErrorAssertions, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.root = self.base / "work"
        self.backend = FilesBackend(self.root)

    async def call(self, method, blob=b"", **params):
        return await self.backend.call("s", AGENT, method, params, blob)

    async def test_round_trip_in_chunks(self):
        await self.call("files.write", b"hello ", path="dir/x.txt")
        await self.call("files.write", b"world", path="dir/x.txt", offset=6)
        info, data = await self.call("files.read", path="dir/x.txt")
        self.assertEqual((data, info["eof"]), (b"hello world", True))
        await self.call("files.write", b"new", path="dir/x.txt")
        self.assertEqual((self.root / "a" / "dir" / "x.txt").read_bytes(), b"new")
        listing, _ = await self.call("files.list", path="dir")
        self.assertEqual(listing["entries"], [{"name": "x.txt", "type": "file", "size": 3}])

    async def test_unsafe_paths_are_rejected(self):
        for path in ("../x", "C:/x", "/x", "\\\\host\\x", "x:stream", "NUL", "con.txt", "x.", None):
            with self.subTest(path=path):
                await self.assert_error("invalid", self.call("files.write", b"x", path=path))

    async def test_junction_cannot_leave_the_folder(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("secret")
        await self.call("files.list")
        link = self.root / "a" / "link"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True
        )
        self.addCleanup(link.rmdir)
        await self.assert_error("denied", self.call("files.read", path="link/secret.txt"))
        await self.assert_error("denied", self.call("files.write", b"x", path="link/secret.txt"))
        self.assertEqual((outside / "secret.txt").read_text(), "secret")


if __name__ == "__main__":
    unittest.main()
