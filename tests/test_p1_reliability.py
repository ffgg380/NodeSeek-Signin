import datetime
import importlib.util
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# 与 P0 测试相同： stub 网络/通知依赖，只测纯逻辑。
curl_cffi = types.ModuleType("curl_cffi")
curl_cffi.requests = types.SimpleNamespace()
sys.modules.setdefault("curl_cffi", curl_cffi)
for name, cls_name, err_name in [
    ("yescaptcha", "YesCaptchaSolver", "YesCaptchaSolverError"),
    ("turnstile_solver", "TurnstileSolver", "TurnstileSolverError"),
]:
    module = types.ModuleType(name)
    setattr(module, cls_name, object)
    setattr(module, err_name, type(err_name, (Exception,), {}))
    sys.modules.setdefault(name, module)
notify_stub = types.ModuleType("notify")
notify_stub.send = lambda title, message: None
# 不覆盖真实 notify 时 P1 的 notify 测试需要单独导入；这里先占位，
# 后面用 importlib 从文件加载真实 notify.py。
sys.modules.setdefault("notify", notify_stub)

spec = importlib.util.spec_from_file_location(
    "nodeseek_sign_p1", ROOT / "nodeseek_sign.py"
)
sign_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sign_module)

import scheduler  # noqa: E402


class FakeResponse:
    def __init__(self, status_code=200, data=None, text=""):
        self.status_code = status_code
        self._data = data
        self.text = text

    def json(self):
        if isinstance(self._data, Exception):
            raise self._data
        return self._data


class ParsingTests(unittest.TestCase):
    def test_cookie_list_preserves_empty_slots(self):
        self.assertEqual(
            sign_module._parse_cookie_list("cookie1&&cookie3&"),
            ["cookie1", "", "cookie3"],
        )
        self.assertEqual(
            sign_module._parse_cookie_list("cookie1\n\ncookie3"),
            ["cookie1", "", "cookie3"],
        )
        self.assertEqual(sign_module._parse_cookie_list("  "), [])

    def test_load_accounts_skips_numbering_gaps_and_keeps_incomplete(self):
        env = {"USER2": "bob", "PASS2": "secret", "USER3": "carol"}
        with mock.patch.dict(os.environ, env, clear=True):
            accounts = sign_module._load_accounts()
        self.assertEqual([a["user"] for a in accounts], ["bob", "carol"])
        self.assertEqual(accounts[1]["password"], "")

    def test_impersonate_candidates_are_capped(self):
        env = {
            "NS_IMPERSONATE": "chrome110",
            "NS_IMPERSONATE_FALLBACKS": ",".join(f"chrome{i}" for i in range(100, 130)),
        }
        with mock.patch.dict(os.environ, env, clear=True):
            candidates = sign_module._get_impersonate_candidates()
        self.assertLessEqual(len(candidates), 8)
        self.assertEqual(candidates[0], "chrome110")


class FallbackTests(unittest.TestCase):
    def setUp(self):
        sign_module._LAST_GOOD_IMPERSONATE = None

    def test_timeout_does_not_retry_every_fingerprint(self):
        calls = []

        def fake_request(*args, **kwargs):
            calls.append(kwargs["impersonate"])
            raise TimeoutError("request timed out")

        fake_requests = types.SimpleNamespace(request=fake_request)
        with mock.patch.object(sign_module, "requests", fake_requests):
            resp, _ver, err = sign_module._request_with_impersonate_fallback(
                "POST", "https://example.com", headers={}
            )
        self.assertIsNone(resp)
        self.assertIsInstance(err, TimeoutError)
        self.assertEqual(len(calls), 1)

    def test_challenge_then_success_caches_fingerprint(self):
        responses = [
            FakeResponse(403, text="Just a moment... Cloudflare"),
            FakeResponse(200, data={"success": True}),
        ]
        fake_requests = types.SimpleNamespace(
            request=lambda *a, **k: responses.pop(0)
        )
        with mock.patch.object(sign_module, "requests", fake_requests):
            resp, ver, err = sign_module._request_with_impersonate_fallback(
                "POST", "https://example.com", headers={}
            )
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(err)
        self.assertEqual(sign_module._LAST_GOOD_IMPERSONATE, ver)

    def test_challenge_response_not_masked_by_later_network_error(self):
        calls = {"n": 0}

        def fake_request(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return FakeResponse(403, text="Just a moment... Cloudflare")
            raise ConnectionError("boom")

        fake_requests = types.SimpleNamespace(request=fake_request)
        with mock.patch.object(sign_module, "requests", fake_requests):
            resp, _ver, err = sign_module._request_with_impersonate_fallback(
                "POST", "https://example.com", headers={}
            )
        self.assertEqual(resp.status_code, 403)
        self.assertIsNone(err)


class QinglongTests(unittest.TestCase):
    def test_unconfigured_qinglong_writeback_is_skipped(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(sign_module.save_cookie_to_ql("NS_COOKIE", "a=b"))

    def test_qinglong_openapi_create_flow(self):
        calls = []

        class Response:
            def __init__(self, data):
                self.status_code = 200
                self._data = data

            def json(self):
                return self._data

        fake_requests = types.ModuleType("requests")

        def fake_get(url, **kwargs):
            calls.append(("GET", url))
            if url.endswith("/open/auth/token"):
                return Response({"code": 200, "data": {"token": "tok"}})
            return Response({"code": 200, "data": []})

        def fake_post(url, **kwargs):
            calls.append(("POST", url, kwargs.get("json")))
            return Response({"code": 200, "data": []})

        fake_requests.get = fake_get
        fake_requests.post = fake_post
        env = {"QL_CLIENT_ID": "id", "QL_CLIENT_SECRET": "secret"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.dict(
            sys.modules, {"requests": fake_requests}
        ):
            self.assertTrue(sign_module.save_cookie_to_ql("NS_COOKIE", "a=b"))
        self.assertTrue(calls[-1][1].endswith("/open/envs"))
        self.assertEqual(calls[-1][2][0]["value"], "a=b")


class StatsTests(unittest.TestCase):
    def test_stats_http_error_is_reported_not_raised(self):
        with mock.patch.object(
            sign_module,
            "_request_with_impersonate_fallback",
            return_value=(FakeResponse(503, text="oops"), "chrome110", None),
        ):
            stats, message = sign_module.get_signin_stats("cookie=value", 30)
        self.assertIsNone(stats)
        self.assertIn("503", message)

    def test_stats_skips_malformed_records(self):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        data = {
            "success": True,
            "data": [
                ["bad"],
                [5, 100, "签到收益 鸡腿", now],
                [None, 100, "签到收益 鸡腿", now],
            ],
        }
        with mock.patch.object(
            sign_module,
            "_request_with_impersonate_fallback",
            return_value=(FakeResponse(200, data=data), "chrome110", None),
        ):
            stats, _message = sign_module.get_signin_stats("cookie=value", 30)
        self.assertEqual(stats["total_amount"], 5)
        self.assertEqual(stats["days_count"], 1)


class SchedulerTests(unittest.TestCase):
    def test_invalid_run_at_falls_back_to_default(self):
        mode, value = scheduler.get_run_config({"RUN_AT": "25:99"})
        self.assertEqual((mode, value), ("range", "08:00-10:59"))

    def test_fixed_time_is_normalized_and_validated(self):
        self.assertEqual(
            scheduler.get_run_config({"RUN_AT": "9:05"}), ("fixed", "09:05")
        )
        self.assertEqual(
            scheduler.get_run_config({"RUN_AT": "23:00-01:00"}),
            ("range", "23:00-01:00"),
        )

    def test_fixed_catch_up_and_no_repeat_same_day(self):
        now = datetime.datetime(2026, 12, 24, 9, 10, tzinfo=scheduler.GMT8)
        when, key = scheduler.calculate_next_run_time("fixed", "09:00", now=now)
        self.assertEqual(when, now)
        when2, _key2 = scheduler.calculate_next_run_time(
            "fixed", "09:00", now=now, last_run_key=key
        )
        self.assertEqual(when2.date(), datetime.date(2026, 12, 25))

    def test_range_inside_window_schedules_remaining_window(self):
        now = datetime.datetime(2026, 12, 24, 9, 30, tzinfo=scheduler.GMT8)
        rng = types.SimpleNamespace(randint=lambda a, b: a)
        when, _key = scheduler.calculate_next_run_time(
            "range", "08:00-10:59", now=now, rng=rng
        )
        self.assertEqual(when, now)

    def test_overnight_range_from_yesterday(self):
        now = datetime.datetime(2026, 12, 24, 0, 30, tzinfo=scheduler.GMT8)
        rng = types.SimpleNamespace(randint=lambda a, b: b)
        when, key = scheduler.calculate_next_run_time(
            "range", "23:00-01:00", now=now, rng=rng
        )
        self.assertEqual(when.hour, 1)
        self.assertIn("2026-12-23", key)

    def test_run_task_timeout_returns_false(self):
        with mock.patch.object(
            scheduler.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1),
        ):
            self.assertFalse(scheduler.run_checkin_task(timeout=1))


class NotifyTimeoutTests(unittest.TestCase):
    def test_notify_requests_have_default_timeout(self):
        spec = importlib.util.spec_from_file_location(
            "notify_real", ROOT / "notify.py"
        )
        notify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(notify)
        seen = {}

        class FakeModule:
            def get(self, *args, **kwargs):
                seen.update(kwargs)
                return "ok"

        proxy = notify._RequestsWithTimeout(FakeModule(), timeout=7)
        self.assertEqual(proxy.get("https://example.com"), "ok")
        self.assertEqual(seen["timeout"], 7)


if __name__ == "__main__":
    unittest.main()
