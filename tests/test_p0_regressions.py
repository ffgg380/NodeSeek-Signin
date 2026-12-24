import base64
import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

# nodeseek_sign.py 在导入时会加载网络与通知依赖。
# 单元测试只验证 P0 逻辑，不访问网络，也不使用真实账号。
notifications = []

curl_cffi = types.ModuleType("curl_cffi")
curl_cffi.requests = types.SimpleNamespace()
sys.modules.setdefault("curl_cffi", curl_cffi)

yescaptcha = types.ModuleType("yescaptcha")
yescaptcha.YesCaptchaSolver = object
yescaptcha.YesCaptchaSolverError = type("YesCaptchaSolverError", (Exception,), {})
sys.modules.setdefault("yescaptcha", yescaptcha)

turnstile = types.ModuleType("turnstile_solver")
turnstile.TurnstileSolver = object
turnstile.TurnstileSolverError = type("TurnstileSolverError", (Exception,), {})
sys.modules.setdefault("turnstile_solver", turnstile)

notify = types.ModuleType("notify")
notify.send = lambda title, message: notifications.append((title, message))
sys.modules.setdefault("notify", notify)

spec = importlib.util.spec_from_file_location(
    "nodeseek_sign", ROOT / "nodeseek_sign.py"
)
sign_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sign_module)


class FakeResponse:
    def __init__(self, status_code=200, data=None, text="", json_error=False):
        self.status_code = status_code
        self._data = data
        self.text = text
        self._json_error = json_error

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._data


class SignClassificationTests(unittest.TestCase):
    def classify(self, response):
        with mock.patch.object(
            sign_module,
            "_request_with_impersonate_fallback",
            return_value=(response, "chrome110", None),
        ):
            return sign_module.sign("cookie=value", "true")

    def test_already_takes_precedence_over_chicken_leg_text(self):
        result, _ = self.classify(
            FakeResponse(data={"success": False, "message": "已完成签到，鸡腿已发放"})
        )
        self.assertEqual(result, "already")

    def test_body_404_is_invalid_cookie(self):
        result, _ = self.classify(
            FakeResponse(data={"success": False, "status": 404, "message": "not found"})
        )
        self.assertEqual(result, "invalid")

    def test_forbidden_is_not_invalid_cookie(self):
        result, _ = self.classify(
            FakeResponse(status_code=403, text="Just a moment... Cloudflare")
        )
        self.assertEqual(result, "forbidden")

    def test_server_error_is_transient_error(self):
        result, _ = self.classify(FakeResponse(status_code=503, text="oops"))
        self.assertEqual(result, "error")

    def test_non_json_response_is_error(self):
        result, _ = self.classify(
            FakeResponse(status_code=502, text="<html>", json_error=True)
        )
        self.assertEqual(result, "error")


class MainExitCodeTests(unittest.TestCase):
    def setUp(self):
        notifications.clear()

    def run_main(self, env):
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            sign_module, "detect_environment", return_value="unknown"
        ):
            return sign_module.main()

    def test_no_accounts_returns_failure_and_notifies(self):
        self.assertEqual(self.run_main({}), 1)
        self.assertTrue(any(title == "NodeSeek 签到失败" for title, _ in notifications))

    def test_forbidden_does_not_trigger_login(self):
        env = {
            "NS_COOKIE": "cookie=value",
            "USER1": "alice",
            "PASS1": "secret",
            "CLIENTT_KEY": "key",
            "API_BASE_URL": "https://solver.example",
        }
        with mock.patch.object(
            sign_module, "sign", return_value=("forbidden", "403")
        ), mock.patch.object(sign_module, "session_login") as login:
            self.assertEqual(self.run_main(env), 1)
        login.assert_not_called()
        self.assertTrue(any("未触发重新登录" in msg for _, msg in notifications))

    def test_invalid_cookie_without_captcha_config_does_not_login(self):
        env = {
            "NS_COOKIE": "cookie=value",
            "USER1": "alice",
            "PASS1": "secret",
        }
        with mock.patch.object(
            sign_module, "sign", return_value=("invalid", "Cookie已失效")
        ), mock.patch.object(sign_module, "session_login") as login:
            self.assertEqual(self.run_main(env), 1)
        login.assert_not_called()

    def test_invalid_cookie_relogin_success_returns_zero(self):
        env = {
            "NS_COOKIE": "old=value",
            "USER1": "alice",
            "PASS1": "secret",
            "CLIENTT_KEY": "key",
            "API_BASE_URL": "https://solver.example",
        }
        with mock.patch.object(
            sign_module,
            "sign",
            side_effect=[("invalid", "Cookie已失效"), ("success", "获得鸡腿")],
        ), mock.patch.object(
            sign_module, "session_login", return_value="new=value"
        ) as login, mock.patch.object(
            sign_module, "_report_success"
        ), mock.patch.object(
            sign_module, "save_cookie", return_value=True
        ) as save_cookie:
            self.assertEqual(self.run_main(env), 0)
        login.assert_called_once()
        save_cookie.assert_called_once_with("NS_COOKIE", "new=value")


class GitHubSecretWriteTests(unittest.TestCase):
    def test_missing_pat_skips_writeback(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(
                sign_module.save_cookie_to_github_secret("NS_COOKIE", "a=b")
            )

    def test_cookie_is_encrypted_and_written_to_secret_not_variable(self):
        calls = []

        class Response:
            def __init__(self, status_code, data=None):
                self.status_code = status_code
                self._data = data or {}

            def json(self):
                return self._data

        fake_requests = types.ModuleType("requests")

        def fake_get(url, headers, timeout):
            calls.append(("GET", url))
            return Response(200, {"key": "base64-public-key", "key_id": "123"})

        def fake_put(url, headers, json, timeout):
            calls.append(("PUT", url, json))
            return Response(204)

        fake_requests.get = fake_get
        fake_requests.put = fake_put

        fake_nacl = types.ModuleType("nacl")
        fake_encoding = types.SimpleNamespace(Base64Encoder=object)
        fake_public = types.SimpleNamespace(
            PublicKey=lambda key, encoder: ("public-key", key),
            SealedBox=lambda public_key: types.SimpleNamespace(
                encrypt=lambda value: b"cipher:" + value
            ),
        )
        fake_nacl.encoding = fake_encoding
        fake_nacl.public = fake_public

        env = {"GH_PAT": "token", "GITHUB_REPOSITORY": "owner/repo"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.dict(
            sys.modules, {"requests": fake_requests, "nacl": fake_nacl}
        ):
            result = sign_module.save_cookie_to_github_secret(
                "NS_COOKIE", "session=abc"
            )

        self.assertTrue(result)
        self.assertEqual(
            calls[0][1],
            "https://api.github.com/repos/owner/repo/actions/secrets/public-key",
        )
        self.assertEqual(
            calls[1][1],
            "https://api.github.com/repos/owner/repo/actions/secrets/NS_COOKIE",
        )
        self.assertNotIn("variables", " ".join(str(call) for call in calls))
        self.assertEqual(
            calls[1][2]["encrypted_value"],
            base64.b64encode(b"cipher:session=abc").decode("utf-8"),
        )
        self.assertEqual(calls[1][2]["key_id"], "123")


if __name__ == "__main__":
    unittest.main()
