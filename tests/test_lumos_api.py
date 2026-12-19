"""Credentials, the shared access token, the cross-process lock and the HTTP helpers (no network)."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lumos_api import common, credentials, login, lumos, net  # noqa: E402


class Home(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"LUMOS_API_HOME": self.folder}))


class Credentials(Home):
    def test_unreadable_credentials_never_trigger_login_or_overwrite_the_store(self):
        credentials.save_lumos_login("existing")
        original = credentials.path().read_bytes()
        with patch.object(credentials, "_open", side_effect=OSError("DPAPI")), \
                patch.object(login, "_browser_login") as browser:
            with self.assertRaisesRegex(common.StoreError, "decrypt"):
                login.run()
            browser.assert_not_called()
        self.assertEqual(credentials.path().read_bytes(), original)
        credentials.path().write_bytes(b"{invalid")
        with self.assertRaises(common.StoreError):
            credentials.save_secret("other", "value")
        self.assertEqual(credentials.path().read_bytes(), b"{invalid")

    def test_read_only_store_is_not_an_expired_login(self):
        with patch.object(Path, "open", side_effect=PermissionError), patch.object(login, "_browser_login") as browser:
            with self.assertRaisesRegex(common.StoreError, "sandbox"):
                login.run()
            browser.assert_not_called()

    def test_doctor_checks_the_shared_store_offline(self):
        credentials.save_lumos_login("secret-refresh")
        credentials.save_access_token("secret-access", time.time() + 120)
        result = subprocess.run([sys.executable, "-B", "-m", "lumos_api", "doctor"], cwd=ROOT,
                                env={**os.environ, "CLAUDECODE": "1"}, capture_output=True, encoding="utf-8", timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("client: claude", result.stdout)
        self.assertIn("access token: cached", result.stdout)
        self.assertNotIn("secret", result.stdout)
        self.assertFalse((Path(self.folder) / "events.log").exists())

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

    def test_running_worker_sees_peer_refresh_and_logout_without_a_401(self):
        self.assertEqual(lumos.access_token(), "access-1")
        credentials.save_access_token("from-peer", time.time() + 600)
        self.assertEqual(lumos.access_token(), "from-peer")
        credentials.forget_lumos_login()
        with self.assertRaises(credentials.MissingCredential):
            lumos.access_token()
        self.assertEqual(self.trades, ["refresh-1"])

    def test_direct_refresh_publishes_to_peers(self):
        self.assertEqual(lumos.refresh(), "access-1")
        self.assertEqual(credentials.access_token()[0], "access-1")
        self.assertEqual(lumos.access_token(), "access-1")
        self.assertEqual(self.trades, ["refresh-1"])

    def test_explicit_refresh_only_publishes_for_the_same_login(self):
        lumos._trade.side_effect = lambda token: (f"access-{token}", f"rotated-{token}")
        lumos.refresh("refresh-1")
        self.assertEqual(credentials.lumos_refresh_token(), "rotated-refresh-1")
        self.assertEqual(lumos.refresh("unrelated"), "access-unrelated")
        self.assertEqual(credentials.lumos_refresh_token(), "rotated-refresh-1")
        self.assertEqual(credentials.access_token()[0], "access-refresh-1")

    def test_simultaneous_access_refusals_have_one_refresh(self):
        credentials.save_access_token("stale", time.time() + 60)
        barrier = threading.Barrier(8, timeout=5)

        def send(token):
            if token == "stale":
                barrier.wait()
                raise net.HttpError(401, "expired", "u")
            return token

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lumos._authorized, [send] * 8))
        self.assertEqual(results, ["access-1"] * 8)
        self.assertEqual(self.trades, ["refresh-1"])

    def test_same_token_returned_by_refresh_does_not_cause_a_refresh_storm(self):
        # All requests used the very same cache entry before the first 401 arrived.
        credentials.save_access_token("same", time.time() + 60)
        lumos._trade.side_effect = lambda token: ("same", None)
        barrier = threading.Barrier(8, timeout=5)

        def request(_):
            attempts = 0

            def denied(token):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    barrier.wait()
                raise net.HttpError(401, "denied", "u")

            with self.assertRaisesRegex(RuntimeError, "after refresh"):
                lumos._authorized(denied)
            return attempts

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(request, range(8))), [2] * 8)
        lumos._trade.assert_called_once_with("refresh-1")

    def test_login_uses_existing_access_and_never_writes_a_stale_refresh_back(self):
        credentials.save_access_token("shared", time.time() + 600)
        user = {"name": "worker", "user_id": "1"}

        def lookup(*args, **kwargs):
            self.assertEqual(kwargs["headers"]["Authorization"], "LumosBearer shared")
            credentials.save_lumos_login("rotated")
            credentials.save_access_token("new-access", time.time() + 600)
            return {"data": user}

        with patch.object(net, "json_call", side_effect=lookup), patch.object(login, "_browser_login") as browser:
            self.assertEqual(login.run(), user)
            browser.assert_not_called()
        self.assertEqual(credentials.lumos_refresh_token(), "rotated")
        self.assertEqual(credentials.lumos_user(), user)
        self.assertEqual(lumos.access_token(), "new-access")
        self.assertEqual(self.trades, [])

    def test_repeated_api_401_after_successful_refresh_does_not_request_qr(self):
        with patch.object(net, "json_call", side_effect=net.HttpError(401, "denied", "url")), \
                patch.object(login, "_browser_login") as browser:
            with self.assertRaisesRegex(RuntimeError, "access token") as caught:
                login.run()
            self.assertNotIsInstance(caught.exception, credentials.MissingCredential)
            browser.assert_not_called()
        self.assertEqual(len(self.trades), 2)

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
            lumos.submit_happywan_video("Edit", [{"media_id": "v"}])
            lumos.call("GET", "/generations/1")
        self.assertEqual([c.kwargs["attempts"] for c in json_call.call_args_list], [1, 4])
        url, body = json_call.call_args_list[0].args[1:3]
        self.assertTrue(url.endswith("/generations/video-to-video"))
        self.assertEqual((body["model"], body["generation_mode"]), ("happywan", "edit"))

    def test_happywan_edit_preserves_input_timing_and_aspect(self):
        with patch.object(lumos, "call") as post:
            lumos.submit_happywan_video("Edit", [{"media_id": "v"}], mode="edit", images=[{"media_id": "i"}],
                                        duration=5, aspect_ratio="16:9", generate_audio=False)
        body = post.call_args.args[2]
        self.assertEqual((body["duration"], body["aspect_ratio"]), (-1, "adaptive"))
        self.assertEqual(body["reference_videos"], [{"media_id": "v", "reference_type": "BASE"}])
        self.assertEqual(body["reference_images"], [{"media_id": "i", "reference_type": "BASE"}])
        self.assertFalse(body["generate_audio"])

    def test_happywan_rejects_other_video_modes_before_submission(self):
        with patch.object(lumos, "call") as post:
            for mode in ("reference", "extend"):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    lumos.submit_happywan_video("p", [{"media_id": "v"}], mode=mode)
            post.assert_not_called()

    def test_happywan_reference_images_generate_video(self):
        with patch.object(lumos, "call") as post:
            lumos.submit_happywan_reference("p", [{"media_id": "a"}], duration=8, aspect_ratio="9:16")
        method, path, body = post.call_args.args
        self.assertEqual((method, path), ("POST", "/generations/image-to-video"))
        self.assertEqual((body["model"], body["generation_mode"]), ("happywan", "reference"))
        self.assertEqual(body["reference_images"], [{"media_id": "a", "reference_type": "BASE"}])
        self.assertEqual((body["duration"], body["aspect_ratio"]), (8, "9:16"))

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


    def test_magi_reference_images_generate_video(self):
        with patch.object(lumos, "call") as post:
            lumos.submit_image_to_video("p", [{"media_id": "a"}], duration=8, aspect_ratio="9:16")
        method, path, body = post.call_args.args
        self.assertEqual((method, path), ("POST", "/generations/image-to-video"))
        self.assertEqual(body, {"generation_mode": "image", "reference_images": [
            {"media_id": "a", "reference_type": "BASE"}], "prompt": "p", "generate_audio": True,
            "enhance_prompt": False, "resolution": "1080p", "aspect_ratio": "9:16", "duration": 8,
            "sample_count": 1, "model": "magi-2"})
        with patch.object(lumos, "call") as post:
            for bad in (dict(duration=3), dict(duration=31), dict(aspect_ratio="adaptive")):
                with self.subTest(**bad), self.assertRaises(ValueError):
                    lumos.submit_image_to_video("p", [{"media_id": "a"}], **bad)
            with self.assertRaises(ValueError):
                lumos.submit_image_to_video("p", [{"media_id": str(i)} for i in range(11)])
            post.assert_not_called()

    def test_magi_frames_and_video_to_video(self):
        with patch.object(lumos, "call") as post:
            lumos.submit_frames_to_video({"media_id": "a"}, {"media_id": "b"})
            lumos.submit_video_to_video("p", [{"media_id": "v"}], images=[{"media_id": "i"}])
        (_, frames_path, frames), (_, v2v_path, v2v) = (c.args for c in post.call_args_list)
        self.assertEqual((frames_path, frames["generation_mode"], frames["model"]),
                         ("/generations/image-to-video", "frames", "magi-2"))
        self.assertEqual([i["reference_type"] for i in frames["reference_images"]], ["BASE", "LAST_FRAME"])
        self.assertEqual((v2v_path, v2v["model"]), ("/generations/video-to-video", "magi-2"))
        self.assertEqual(v2v["reference_images"], [{"media_id": "i", "reference_type": "BASE"}])

class Trade(Home):
    GATEWAY = "upstream connect error or disconnect/reset before headers. reset reason: connection termination"

    def test_unclear_refresh_errors_do_not_start_a_qr_login(self):
        credentials.save_lumos_login("valid")
        for response in (net.HttpError(403, "<html>blocked</html>", "url"),
                         net.HttpError(400, '{"code":-1,"msg":"busy"}', "url"),
                         net.HttpError(401, '{"code":-1,"msg":"upstream failed"}', "url"),
                         (200, b'{"code":-1,"msg":"temporarily unavailable"}', {}), (200, b"oops", {})):
            with self.subTest(response=response), patch.object(net, "request", side_effect=[response]), \
                    patch.object(login, "_browser_login") as browser:
                with self.assertRaises(RuntimeError) as caught:
                    login.run()
                self.assertNotIsInstance(caught.exception, credentials.MissingCredential)
                browser.assert_not_called()

    def test_refusal_redacts_server_echo_and_command_arguments(self):
        rejected = "sensitive-token-value"
        refusal = {"code": -1, "msg": f"refresh_token record {rejected} not found"}
        with patch.object(net, "request", side_effect=net.HttpError(401, json.dumps(refusal), "u")), \
                patch.object(sys, "argv", ["worker.py", "private-prompt"]):
            with self.assertRaises(lumos.LoginRequired) as caught:
                lumos._trade(rejected)
        entry = Path(self.folder, "events.log").read_text(encoding="utf-8")
        self.assertEqual(json.loads(entry)["login_id"], caught.exception.login_id)
        self.assertNotIn(rejected[-8:], entry + str(caught.exception))
        self.assertNotIn("private-prompt", entry)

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
    def test_login_starts_during_the_refused_refresh(self):
        credentials.save_lumos_login("old")
        started, scanning = threading.Event(), threading.Event()

        def trade(token):
            started.set()
            self.assertTrue(scanning.wait(3))
            raise lumos.LoginRequired("revoked")

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(lumos, "_trade", side_effect=trade):
            future = pool.submit(lumos.access_token, wait_for_login=5)
            self.assertTrue(started.wait(3))
            with common.locked("login"):
                scanning.set()
                with common.locked("token", timeout=3):
                    credentials.save_lumos_login("new")
                    lumos._share("recovered")
            self.assertEqual(future.result(timeout=5), "recovered")

    def test_only_a_confirmed_refusal_starts_browser_login(self):
        credentials.save_lumos_login("revoked")
        refusal = net.HttpError(401, '{"code":-1,"msg":"refresh_token record revoked not found"}', "url")
        with patch.object(net, "request", side_effect=refusal), patch.object(login, "_browser_login") as browser:
            login.run(timeout=20, open_image=False)
            browser.assert_called_once_with(20, False)

    def test_first_login_can_finish_user_lookup_while_another_thread_waits(self):
        waiting = threading.Event()

        def observe(kind, **kwargs):
            if kind == "wait-for-login":
                waiting.set()

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(lumos, "event", side_effect=observe), \
                patch.object(lumos, "_trade", return_value=("access-from-qr", None)) as trade, \
                patch.object(net, "json_call", return_value={"data": {"user_id": "u"}}):
            with common.locked("login"):
                future = pool.submit(lumos.access_token, wait_for_login=3)
                self.assertTrue(waiting.wait(2))
                self.assertEqual(login._finish("first")["user_id"], "u")
            self.assertEqual(future.result(timeout=3), "access-from-qr")
            trade.assert_called_once_with("first")

    def test_parallel_login_and_auth_across_interpreters_trade_only_once(self):
        credentials.save_lumos_login("refresh-1")
        script = """
import sys, time
from lumos_api import common, login, lumos, net
def trade(token):
    with (common.home() / "trades").open("a") as stream:
        print(token, file=stream)
    time.sleep(.2)
    return "shared-access", "rotated"
def lookup(method, url, **kwargs):
    assert kwargs["headers"]["Authorization"] == "LumosBearer shared-access"
    return {"data": {"user_id": "u", "name": "test"}}
lumos._trade = trade
net.json_call = lookup
sys.stdin.readline()
user = login.run(timeout=5) if sys.argv[1] == "login" else lumos.user()
assert user["user_id"] == "u"
"""
        workers = []
        for action in ["login", "auth"] * 3:
            child = subprocess.Popen([sys.executable, "-B", "-c", script, action], cwd=ROOT,
                                     stdin=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            workers.append(child)
            self.addCleanup(child.communicate)
        for child in workers:
            child.stdin.write("go\n")
            child.stdin.flush()
        for child in workers:
            _, stderr = child.communicate(timeout=15)
            self.assertEqual(child.returncode, 0, stderr)
        self.assertEqual(Path(self.folder, "trades").read_text().splitlines(), ["refresh-1"])
        self.assertEqual(credentials.lumos_refresh_token(), "rotated")
        self.assertEqual(credentials.access_token()[0], "shared-access")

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


class GenerationPolling(unittest.TestCase):
    def test_default_interval_and_explicit_timeout(self):
        with patch.object(lumos, "generation", return_value={"status": "Pending"}) as query, \
                patch.object(lumos, "time") as clock:
            clock.monotonic.return_value = 0

            def advance(seconds):
                self.assertEqual(seconds, 60)
                clock.monotonic.return_value += seconds
                self.assertLessEqual(clock.monotonic.return_value, 3600)

            clock.sleep.side_effect = advance
            with self.assertRaises(TimeoutError):
                lumos.wait("job-123", timeout=3600)
            self.assertEqual(clock.monotonic.return_value, 3600)
            self.assertEqual(query.call_count, 61)


    def test_wait_without_deadline_polls_same_id_past_one_hour(self):
        done = {"status": "Succeeded", "generation_id": "job-123"}
        with patch.object(lumos, "generation", side_effect=[{"status": "Running"}] * 62 + [done]) as query, \
                patch.object(lumos, "result_urls", return_value=["url"]), patch.object(lumos, "time") as clock:
            clock.monotonic.return_value = 0
            def advance(seconds):
                clock.monotonic.return_value += seconds
            clock.sleep.side_effect = advance
            self.assertEqual(lumos.wait("job-123"), done)
            self.assertEqual(clock.monotonic.return_value, 3720)
            self.assertTrue(all(call.args == ("job-123",) for call in query.call_args_list))


    def test_server_timeout_retries_only_three_times(self):
        failures = [{"generation_id": str(i), "status": "Failed", "error_code": "TASK_TIMEOUT"} for i in range(4)]
        with patch.object(lumos, "generation", side_effect=failures), patch.object(lumos.time, "sleep") as sleep:
            with self.assertRaises(lumos.GenerationFailed) as caught:
                lumos.wait("0", resubmit=iter(["1", "2", "3"]).__next__)
            self.assertEqual(caught.exception.generation["generation_id"], "3")
            self.assertEqual([c.args for c in sleep.call_args_list], [(180,)] * 3)

    def test_local_timeout_and_other_failures_do_not_resubmit(self):
        for status, exc in [("Running", TimeoutError), ("Failed", lumos.GenerationFailed)]:
            with patch.object(lumos, "generation", return_value={"generation_id": "g", "status": status}):
                with self.assertRaises(exc):
                    lumos.wait("g", timeout=0, resubmit=lambda: self.fail("unexpected resubmission"))


class ResumeGeneration(Home):
    def setUp(self):
        super().setUp()
        credentials.save_lumos_login("old-login")
        refusal = net.HttpError(401, '{"code":-1,"msg":"refresh_token record old-login not found"}', "u")
        self.refresh = self.enterContext(patch.object(net, "request", side_effect=refusal))
        self.warning = self.enterContext(patch.object(lumos, "log"))

    def test_a_late_scan_resumes_only_the_original_generation(self):
        credentials.save_access_token("old-access", time.time() + 60)
        result = {"status": "Succeeded", "generations": {"media_result": [{"media_url": "test"}]}}
        replies = [net.HttpError(401, "expired", "u"), {"data": result}]

        def other_desktop(_):
            with common.locked("login"), common.locked("token"):
                credentials.save_lumos_login("new-login")
                credentials.save_access_token("new-access", time.time() + 60)

        with patch.object(net, "json_call", side_effect=replies) as poll, patch.object(time, "sleep", side_effect=other_desktop):
            self.assertEqual(lumos.wait("job-123", timeout=20), result)
        self.assertIn("job-123", self.warning.call_args.args[0])
        self.refresh.assert_called_once()
        self.assertEqual([c.args[:2] for c in poll.call_args_list], [("GET", lumos.SERVER + "/generations/job-123")] * 2)
        self.assertEqual(poll.call_args.kwargs["headers"]["Authorization"], "LumosBearer new-access")

    def test_revoked_login_respects_existing_job_timeout(self):
        with self.assertRaisesRegex(TimeoutError, "job-123"):
            lumos.wait("job-123", timeout=0)
        self.refresh.assert_called_once()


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
