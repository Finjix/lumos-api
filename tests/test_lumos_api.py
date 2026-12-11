"""Credentials, the shared access token, the cross-process lock and the HTTP helpers (no network)."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lumos_api import common, credentials, lumos, net  # noqa: E402


class Home(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"LUMOS_API_HOME": self.folder}))
        lumos._TOKEN.update(value=None, expires=0.0)
        self.addCleanup(lumos._TOKEN.update, value=None, expires=0.0)


class Credentials(Home):
    def test_round_trip_is_encrypted(self):
        with self.assertRaises(credentials.MissingCredential):
            credentials.lumos_refresh_token()
        credentials.save_lumos_login("token-1", {"user_id": "u", "name": "名字"})
        self.assertEqual(credentials.lumos_refresh_token(), "token-1")
        self.assertNotIn("token-1", Path(self.folder, "credentials.json").read_text(encoding="utf-8"))
        credentials.save_lumos_login("token-2")             # keeps the stored user
        self.assertEqual(credentials.lumos_user()["name"], "名字")
        credentials.save_access_token("access", time.time() + 60)
        credentials.forget_lumos_login()
        with self.assertRaises(credentials.MissingCredential):
            credentials.lumos_refresh_token()
        self.assertEqual(credentials.access_token(), (None, 0.0))

    def test_secrets(self):
        credentials.save_secret("gemini_neon_key", "k")
        self.assertEqual(credentials.get_secret("gemini_neon_key"), "k")
        credentials.save_secret("gemini_neon_key", None)
        self.assertIsNone(credentials.get_secret("gemini_neon_key"))

    def test_imports_the_newest_login_from_every_old_store(self):
        appdata, local = Path(self.folder, "Roaming"), Path(self.folder, "Local")
        claude = local / "Packages" / "Claude_x" / "LocalCache" / "Roaming"      # the desktop app's redirected copy
        rows = ((appdata / "video-reskin", "old", "2026-01-01 00:00:00"), (appdata / "lumos-api", "codex", "2026-02-01 00:00:00"),
                (claude / "lumos-api", "claude", "2026-03-01 00:00:00"))
        for folder, token, saved in rows:
            common.write(folder / "credentials.json", {"lumos_refresh_token": {"value": credentials._seal(token), "saved_at": saved}})
        common.write(claude / "video-boomer" / "credentials.json",
                     {"gemini_neon_key": {"value": credentials._seal("g"), "saved_at": "2026-01-05 00:00:00"}})
        environment = {k: v for k, v in os.environ.items() if k not in ("VIDEO_RESKIN_HOME", "VIDEO_BOOMER_HOME")}
        with patch.dict(os.environ, {**environment, "APPDATA": str(appdata), "LOCALAPPDATA": str(local)}, clear=True):
            imported = credentials._legacy_rows()
        self.assertEqual(credentials._open(imported["lumos_refresh_token"]["value"]), "claude")
        self.assertEqual(credentials._open(imported["gemini_neon_key"]["value"]), "g")

    def test_default_home_is_outside_appdata(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LUMOS_API_HOME", None)
            self.assertEqual(common.home(), Path.home() / ".lumos-api")


class SharedToken(Home):
    def setUp(self):
        super().setUp()
        credentials.save_lumos_login("refresh-1", {})
        self.trades = []

        def trade(token):
            self.trades.append(token)
            return f"access-{len(self.trades)}", None
        self.enterContext(patch.object(lumos, "_trade", side_effect=trade))

    def test_processes_share_one_access_token(self):
        credentials.save_access_token("from-another-process", time.time() + 600)
        self.assertEqual(lumos.access_token(), "from-another-process")
        self.assertEqual(self.trades, [])

    def test_a_refused_token_picks_up_a_newer_shared_one(self):
        self.assertEqual(lumos.access_token(), "access-1")
        credentials.save_access_token("newer", time.time() + 600)        # another process traded meanwhile
        self.assertEqual(lumos.access_token(force=True, refused="access-1"), "newer")
        self.assertEqual(self.trades, ["refresh-1"])
        self.assertEqual(lumos.access_token(force=True, refused="newer"), "access-2")

    def test_call_retries_a_401_once(self):
        replies = [net.HttpError(401, "expired", "u"), {"code": 0, "data": {"ok": True}}]

        def json_call(*args, **kwargs):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        with patch.object(net, "json_call", side_effect=json_call):
            self.assertEqual(lumos.call("GET", "/x"), {"ok": True})
        self.assertEqual(len(self.trades), 2)

    def test_rotated_refresh_token_is_stored(self):
        lumos._trade.side_effect = lambda token: ("access", "refresh-2")
        lumos.access_token()
        self.assertEqual(credentials.lumos_refresh_token(), "refresh-2")

    def test_generation_submissions_are_not_retried(self):
        with patch.object(net, "json_call", return_value={"code": 0, "data": {}}) as json_call:
            lumos.submit_video_edit({"path": "clip.mp4"}, [], "Edit")
            lumos.call("GET", "/generations/1")
        self.assertEqual([c.kwargs["attempts"] for c in json_call.call_args_list], [1, 4])
        body = json_call.call_args_list[0].args[2]
        self.assertEqual((body["model"], body["generation_mode"]), (lumos.VIDEO_MODEL, "video_edit"))

    def test_happywan_frames_body_matches_the_page(self):
        # the body the image-to-video page sends in 首尾帧 mode (probed 2026-12-10), minus the page's isLoading flags
        with patch.object(net, "json_call", return_value={"code": 0, "data": {}}) as json_call:
            lumos.submit_happywan_frames({"media_id": "a"}, {"media_id": "b"}, "p", duration=lumos.AUTO_SECONDS)
        url, body = json_call.call_args.args[1:3]
        self.assertTrue(url.endswith("/generations/image-to-video"))
        self.assertEqual(body, {"generation_mode": "auto", "reference_images": [
            {"media_id": "a", "reference_type": "BASE"}, {"media_id": "b", "reference_type": "LAST_FRAME"}],
            "prompt": "p", "generate_audio": True, "output_format": "mp4", "resolution": "1080P",
            "aspect_ratio": "adaptive", "duration": -1, "sample_count": 1, "model": "happywan"})
        with self.assertRaises(ValueError):
            lumos.submit_happywan_frames({"media_id": "a"}, duration=46)


class Trade(Home):
    GATEWAY = "upstream connect error or disconnect/reset before headers. reset reason: connection termination"

    def test_rotated_cookie_is_read(self):
        headers = {"Set-Cookie": "a=1; Path=/\nlumos_refresh_token=r2; HttpOnly"}
        payload = json.dumps({"data": {"lumos_access_token": "acc"}}).encode()
        with patch.object(net, "request", return_value=(200, payload, headers)):
            self.assertEqual(lumos._trade("r1"), ("acc", "r2"))
        with patch.object(net, "request", side_effect=net.HttpError(401, '{"code":-1,"msg":"not found"}', "u")):
            with self.assertRaises(lumos.LoginRequired):
                lumos._trade("r1")
        self.assertIn('"trade-refused"', Path(self.folder, "events.log").read_text(encoding="utf-8"))

    def test_gateway_403_is_not_a_lost_login(self):
        payload = json.dumps({"data": {"lumos_access_token": "acc"}}).encode()
        replies = [net.HttpError(403, self.GATEWAY, "u"), (200, payload, {})]

        def request(*args, **kwargs):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        with patch.object(net, "request", side_effect=request), patch.object(lumos.time, "sleep"):
            self.assertEqual(lumos._trade("r1"), ("acc", None))
        with patch.object(net, "request", side_effect=net.HttpError(403, self.GATEWAY, "u")), \
                patch.object(lumos.time, "sleep"):
            with self.assertRaises(RuntimeError) as caught:
                lumos._trade("r1")
        self.assertNotIsInstance(caught.exception, credentials.MissingCredential)

    def test_net_retries_gateway_403(self):
        self.assertTrue(net.HttpError(403, self.GATEWAY, "u").gateway)
        self.assertFalse(net.HttpError(403, '{"code":-1}', "u").gateway)

    def test_adopt_checks_the_login_was_stored(self):
        with patch.object(lumos, "_trade", return_value=("acc", None)), \
                patch.object(credentials, "save_lumos_login"):        # the write does not land
            with self.assertRaises(RuntimeError):
                lumos.adopt("r-new")
        with patch.object(lumos, "_trade", return_value=("acc", None)):
            self.assertEqual(lumos.adopt("r-new"), "acc")
        self.assertEqual(credentials.lumos_refresh_token(), "r-new")
        self.assertEqual(credentials.access_token()[0], "acc")


class WaitForLogin(Home):
    def test_a_refused_login_waits_for_the_login_in_progress(self):
        credentials.save_lumos_login("revoked", {})
        script = ("import sys, time; sys.path.insert(0, sys.argv[1]); from lumos_api import common, credentials, lumos\n"
                  "with common.locked('login'):\n    print('scanning', flush=True); time.sleep(1.5)\n"
                  "    credentials.save_lumos_login('fresh', {}); lumos._share('access-from-login')\n")
        child = subprocess.Popen([sys.executable, "-c", script, str(ROOT)], stdout=subprocess.PIPE, text=True,
                                 env={**os.environ, "LUMOS_API_HOME": self.folder})
        self.addCleanup(child.communicate)
        self.assertEqual(child.stdout.readline().strip(), "scanning")
        with patch.object(lumos, "_trade", side_effect=lumos.LoginRequired("revoked")):
            self.assertEqual(lumos.access_token(), "access-from-login")

    def test_without_a_login_in_progress_it_fails_at_once(self):
        credentials.save_lumos_login("revoked", {})
        with patch.object(lumos, "_trade", side_effect=lumos.LoginRequired("revoked")):
            with self.assertRaises(lumos.LoginRequired):
                lumos.access_token()


class Lock(Home):
    def test_lock_excludes_other_processes(self):
        script = ("import sys, time; sys.path.insert(0, sys.argv[1]); from lumos_api.common import locked\n"
                  "with locked('token'):\n    print('held', flush=True); time.sleep(2)\n")
        child = subprocess.Popen([sys.executable, "-c", script, str(ROOT)], stdout=subprocess.PIPE, text=True,
                                 env={**os.environ, "LUMOS_API_HOME": self.folder})
        self.addCleanup(child.communicate)
        self.assertEqual(child.stdout.readline().strip(), "held")
        with self.assertRaises(common.LockTimeout):
            with common.locked("token", timeout=.3):
                pass
        started = time.monotonic()
        with common.locked("token", timeout=10):
            with common.locked("token"):                         # re-entrant
                pass
        self.assertGreater(time.monotonic() - started, .5)


class Http(unittest.TestCase):
    def test_multipart_and_wrapped_json(self):
        body, content_type = net.multipart([("model", "m"), ("image[]", ("a.png", b"\x89PNG", "image/png"))])
        self.assertIn("boundary=", content_type)
        self.assertIn(b'filename="a.png"', body)
        inner = {"error": "x"}
        self.assertEqual(net.decode_json(json.dumps(json.dumps(inner)).encode()), inner)


if __name__ == "__main__":
    unittest.main()
