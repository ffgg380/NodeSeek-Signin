# -*- coding: utf-8 -*-

import base64
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from curl_cffi import requests
from yescaptcha import YesCaptchaSolver, YesCaptchaSolverError
from turnstile_solver import TurnstileSolver, TurnstileSolverError

def _get_env_str(name: str, default: str = "") -> str:
    """读取环境变量并去掉空白；若为空字符串则回退 default。"""
    v = os.getenv(name)
    if v is None:
        return default
    v = str(v).strip()
    return v if v else default


def _get_impersonate_candidates() -> list[str]:
    """生成有限的 curl_cffi impersonate 候选列表。

    以前默认会依次尝试近 30 个指纹，403 或网络异常时可能把一次签到拖成
    几十次请求。现在默认只尝试主指纹加少量兜底；如需自定义可用
    NS_IMPERSONATE_FALLBACKS=chrome124,chrome131,safari180 配置，
    最多保留 8 个候选，避免无界重试。
    """
    primary = _get_env_str("NS_IMPERSONATE", "")
    configured = _get_env_str("NS_IMPERSONATE_FALLBACKS", "")
    if configured:
        fallbacks = [v.strip() for v in configured.split(",") if v.strip()]
    else:
        fallbacks = ["chrome110", "chrome124", "chrome131", "safari180", "firefox133"]

    candidates: list[str] = []
    for v in ([primary] if primary else []) + fallbacks:
        if v and v not in candidates:
            candidates.append(v)
        if len(candidates) >= 8:
            break
    return candidates


IMPERSONATE_VERSION = _get_env_str("NS_IMPERSONATE", "chrome110")
IMPERSONATE_CANDIDATES = _get_impersonate_candidates()
_LAST_GOOD_IMPERSONATE = None

# ---------------- 通知模块动态加载 ----------------
hadsend = False
send = None
try:
    from notify import send
    hadsend = True
except ImportError:
    print("未加载通知模块，跳过通知功能")

# ---------------- 环境检测函数 ----------------
def detect_environment():
    """检测当前运行环境"""
    # 优先检测是否在 Docker 环境中
    if os.environ.get("IN_DOCKER") == "true":
        return "docker"
        
    # 检测是否在青龙环境中
    ql_path_markers = ['/ql/data/', '/ql/config/', '/ql/', '/.ql/']
    in_ql_env = False
    
    for path in ql_path_markers:
        if os.path.exists(path):
            in_ql_env = True
            break
    
    # 检测是否在GitHub Actions环境中
    in_github_env = os.environ.get("GITHUB_ACTIONS") == "true" or (os.environ.get("GH_PAT") and os.environ.get("GITHUB_REPOSITORY"))
    
    if in_ql_env:
        return "qinglong"
    elif in_github_env:
        return "github"
    else:
        return "unknown"

# ---------------- GitHub Secret 写入函数 ----------------
def save_cookie_to_github_secret(secret_name: str, cookie: str):
    # Cookie 是登录凭证，绝不能写入 GitHub Actions Variables（明文变量）。
    # 这里使用 GitHub 官方 sealed-box 方式加密后写入 Actions Secret。
    # GH_PAT 应为只限本仓库、仅授予 Secrets 写权限的 fine-grained PAT。
    # 返回 True=已保存，False=尝试保存但失败，None=未启用自动回写。
    import requests as py_requests

    token = os.environ.get("GH_PAT")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        print("未配置 GH_PAT 或 GITHUB_REPOSITORY，跳过 Cookie 自动回写；新 Cookie 不会被保存")
        return None

    try:
        from nacl import encoding, public
    except ImportError:
        print("未安装 PyNaCl，无法加密写回 GitHub Secret；新 Cookie 不会被保存")
        return False

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    try:
        key_response = py_requests.get(
            f"https://api.github.com/repos/{repo}/actions/secrets/public-key",
            headers=headers,
            timeout=15,
        )
        if key_response.status_code != 200:
            print(f"GitHub Secret 公钥获取失败: HTTP {key_response.status_code}")
            return False

        key_data = key_response.json()
        public_key = public.PublicKey(
            key_data["key"].encode("utf-8"), encoding.Base64Encoder()
        )
        encrypted = public.SealedBox(public_key).encrypt(cookie.encode("utf-8"))
        payload = {
            "encrypted_value": base64.b64encode(encrypted).decode("utf-8"),
            "key_id": key_data["key_id"],
        }
        response = py_requests.put(
            f"https://api.github.com/repos/{repo}/actions/secrets/{secret_name}",
            headers=headers,
            json=payload,
            timeout=15,
        )
    except Exception as e:
        # 只报告异常类型，避免把请求细节或凭证带进日志。
        print(f"GitHub Secret 更新异常: {type(e).__name__}")
        return False

    if response.status_code in (201, 204):
        print(f"GitHub Secret {secret_name} 更新成功，将在下次运行生效")
        return True

    print(f"GitHub Secret 更新失败: HTTP {response.status_code}")
    return False

# ---------------- 青龙面板变量更新函数 ----------------
def _ql_api_base_url() -> str:
    return _get_env_str("QL_URL", "http://localhost:5700").rstrip("/")


def save_cookie_to_ql(var_name: str, cookie: str):
    """通过青龙 OpenAPI 保存 Cookie。

    需要在青龙面板创建应用并配置 QL_CLIENT_ID / QL_CLIENT_SECRET，
    QL_URL 默认 http://localhost:5700。未配置时返回 None（未启用回写），
    不再调用仓库中不存在的 QLAPI 全局对象。
    """
    client_id = _get_env_str("QL_CLIENT_ID", "")
    client_secret = os.getenv("QL_CLIENT_SECRET") or ""
    if not client_id or not client_secret.strip():
        print("未配置 QL_CLIENT_ID / QL_CLIENT_SECRET，跳过青龙 Cookie 回写")
        return None

    import requests as py_requests

    base_url = _ql_api_base_url()
    try:
        token_response = py_requests.get(
            f"{base_url}/open/auth/token",
            params={"client_id": client_id, "client_secret": client_secret},
            timeout=10,
        )
        token_data = token_response.json()
        token = ((token_data or {}).get("data") or {}).get("token")
        if token_response.status_code != 200 or not token:
            print(f"青龙 OpenAPI 鉴权失败: HTTP {token_response.status_code}")
            return False

        headers = {"Authorization": f"Bearer {token}"}
        list_response = py_requests.get(
            f"{base_url}/open/envs",
            params={"searchValue": var_name},
            headers=headers,
            timeout=10,
        )
        list_data = list_response.json()
        if list_response.status_code != 200 or (list_data or {}).get("code") != 200:
            print(f"青龙环境变量查询失败: HTTP {list_response.status_code}")
            return False

        existing = [
            env for env in ((list_data or {}).get("data") or [])
            if isinstance(env, dict) and env.get("name") == var_name
        ]
        remarks = "NodeSeek签到自动更新"
        if existing:
            env_id = existing[0].get("id", existing[0].get("_id"))
            response = py_requests.put(
                f"{base_url}/open/envs",
                json={
                    "id": env_id,
                    "name": var_name,
                    "value": cookie,
                    "remarks": remarks,
                },
                headers=headers,
                timeout=10,
            )
            # 清理同名重复变量，避免下次读到旧值；清理失败只警告。
            duplicate_ids = [
                env.get("id", env.get("_id")) for env in existing[1:]
            ]
            duplicate_ids = [i for i in duplicate_ids if i is not None]
            if duplicate_ids:
                try:
                    py_requests.delete(
                        f"{base_url}/open/envs",
                        json=duplicate_ids,
                        headers=headers,
                        timeout=10,
                    )
                except Exception:
                    print("警告: 青龙同名重复变量清理失败")
        else:
            response = py_requests.post(
                f"{base_url}/open/envs",
                json=[{"name": var_name, "value": cookie, "remarks": remarks}],
                headers=headers,
                timeout=10,
            )

        result = response.json()
        if response.status_code == 200 and (result or {}).get("code") == 200:
            print(f"青龙面板环境变量 {var_name} 保存成功")
            return True
        print(f"青龙面板环境变量保存失败: HTTP {response.status_code}")
        return False
    except Exception as e:
        # 异常文本可能包含带 client_secret 的请求 URL，只报告类型。
        print(f"青龙面板环境变量操作异常: {type(e).__name__}")
        return False

# ---------------- Docker Cookie 文件保存 ----------------
COOKIE_FILE_PATH = "./cookie/NS_COOKIE.txt"

def save_cookie_to_file(cookie_str: str):
    """将 Cookie 原子写入文件，并限制为仅当前用户可读写。"""
    directory = os.path.dirname(COOKIE_FILE_PATH) or "."
    tmp_path = None
    try:
        os.makedirs(directory, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".NS_COOKIE.", dir=directory)
        with os.fdopen(fd, "w") as f:
            f.write(cookie_str)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, COOKIE_FILE_PATH)
        tmp_path = None
        print(f"Cookie 已成功保存到文件: {COOKIE_FILE_PATH}")
        return True
    except Exception as e:
        print(f"保存Cookie到文件失败: {type(e).__name__}: {e}")
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

# ---------------- 统一变量保存函数 ----------------
def save_cookie(var_name: str, cookie: str):
    """根据当前环境保存Cookie到相应位置"""
    env_type = detect_environment()
    
    if env_type == "docker":
        print("检测到Docker环境，保存Cookie到文件...")
        return save_cookie_to_file(cookie)
    elif env_type == "qinglong":
        print("检测到青龙环境，保存变量到青龙面板...")
        return save_cookie_to_ql(var_name, cookie)
    elif env_type == "github":
        print("检测到GitHub环境，加密保存 Cookie 到 GitHub Actions Secret...")
        return save_cookie_to_github_secret(var_name, cookie)
    else:
        print("未检测到支持的 Cookie 持久化环境，跳过保存")
        return None

# ---------------- 登录逻辑 ----------------
def session_login(user, password, solver_type, api_base_url, client_key):
    try:
        if solver_type.lower() == "yescaptcha":
            print("正在使用 YesCaptcha 解决验证码...")
            solver = YesCaptchaSolver(
                api_base_url=api_base_url or "https://api.yescaptcha.com",
                client_key=client_key
            )
        elif solver_type.lower() == "turnstile":
            print("正在使用 TurnstileSolver 解决验证码...")
            solver = TurnstileSolver(
                api_base_url=api_base_url,
                client_key=client_key
            )
        else:
            print(f"不支持的 SOLVER_TYPE: {solver_type!r}，可选 turnstile / yescaptcha")
            return None

        token = solver.solve(
            url="https://www.nodeseek.com/signIn.html",
            sitekey="0x4AAAAAAAaNy7leGjewpVyR",
            verbose=False
        )
        if not token:
            print("验证码解析失败")
            return None
    except Exception as e:
        print(f"验证码错误: {e}")
        return None

    # 优先使用环境变量指定的 IMPERSONATE_VERSION（若未设置则使用默认值），作为首次尝试的指纹
    initial_impersonate = IMPERSONATE_VERSION
    session = requests.Session(impersonate=initial_impersonate)
    print(f"[INFO] 使用初始 impersonate: {initial_impersonate}")
    try:
        session.get("https://www.nodeseek.com/signIn.html", timeout=25)
    except Exception as e:
        print(f"打开登录页失败: {type(e).__name__}: {e}")
        return None

    data = {
        "username": user,
        "password": password,
        "token": token,
        "source": "turnstile"
    }
    headers = {
        'User-Agent': "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
        'sec-ch-ua': "\"Not A(Brand\";v=\"99\", \"Microsoft Edge\";v=\"121\", \"Chromium\";v=\"121\"",
        'sec-ch-ua-mobile': "?0",
        'sec-ch-ua-platform': "\"Windows\"",
        'origin': "https://www.nodeseek.com",
        'sec-fetch-site': "same-origin",
        'sec-fetch-mode': "cors",
        'sec-fetch-dest': "empty",
        'referer': "https://www.nodeseek.com/signIn.html",
        'accept-language': "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",
        'Content-Type': "application/json"
    }
    try:
        response = session.post("https://www.nodeseek.com/api/account/signIn", json=data, headers=headers, timeout=25)
        try:
            resp_json = response.json()
        except Exception:
            print(f"登录响应不是 JSON (HTTP {response.status_code})")
            return None
        if not isinstance(resp_json, dict):
            print("登录响应格式异常")
            return None
        if resp_json.get("success"):
            cookies = session.cookies.get_dict()
            cookie_string = '; '.join([f"{k}={v}" for k, v in cookies.items()])
            if not cookie_string:
                print("登录接口返回成功，但未获得 Cookie")
                return None
            return cookie_string
        else:
            print("登录失败:", resp_json.get("message"))
            return None
    except Exception as e:
        print("登录异常:", e)
        return None

# ---------------- 签到逻辑 ----------------
def _is_cloudflare_challenge(text: str) -> bool:
    if not text:
        return False
    t = text.lower()
    # 常见挑战页特征
    return ("just a moment" in t) or ("cf-chl" in t) or ("challenge" in t and "cloudflare" in t)

def _request_with_impersonate_fallback(method: str, url: str, *, headers: dict, json_data=None, timeout: int = 25):
    """有限指纹兜底：记住上次成功指纹，超时不换指纹重复等待。"""
    global _LAST_GOOD_IMPERSONATE
    last_resp = None
    last_err = None
    ordered_candidates = []
    for v in [_LAST_GOOD_IMPERSONATE, IMPERSONATE_VERSION] + IMPERSONATE_CANDIDATES:
        if v and v not in ordered_candidates:
            ordered_candidates.append(v)

    for ver in ordered_candidates:
        try:
            resp = requests.request(
                method, url, headers=headers, json=json_data,
                impersonate=ver, timeout=timeout,
            )
        except Exception as e:
            last_err = e
            message = str(e).lower()
            print(f"[WARN] 请求异常 (impersonate={ver}): {e}")
            if "timeout" in message or "timed out" in message:
                return None, ver, e
            continue

        last_resp = resp
        if resp.status_code != 403:
            _LAST_GOOD_IMPERSONATE = ver
            return resp, ver, None
        if _is_cloudflare_challenge(resp.text):
            print(f"[WARN] 403 Cloudflare challenge (impersonate={ver})，尝试切换指纹...")
            continue
        # 非挑战页 403 说明已到达服务端，记住该指纹，后续统计不再逐个重试。
        _LAST_GOOD_IMPERSONATE = ver
        return resp, ver, None

    # 有 403 响应时优先报告 forbidden，不要被后续网络异常覆盖成 error。
    if last_resp is not None:
        return last_resp, ordered_candidates[-1], None
    return None, (ordered_candidates[-1] if ordered_candidates else IMPERSONATE_VERSION), last_err

def sign(ns_cookie, ns_random):
    if not ns_cookie:
        return "invalid", "无有效Cookie"

    headers = {
        'User-Agent': "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
        'origin': "https://www.nodeseek.com",
        'referer': "https://www.nodeseek.com/board",
        'Content-Type': 'application/json',
        'Cookie': ns_cookie
    }
    try:
        url = f"https://www.nodeseek.com/api/attendance?random={ns_random}"
        response, used_impersonate, req_err = _request_with_impersonate_fallback(
            "POST", url, headers=headers, json_data={}, timeout=25
        )
        if req_err is not None:
            return "error", f"请求异常: {req_err}"
        if response is None:
            return "error", "请求失败：无响应"
        if response.status_code == 403:
            if _is_cloudflare_challenge(response.text):
                return "forbidden", f"403 Cloudflare challenge (最后尝试 impersonate={used_impersonate})"
            return "forbidden", f"403 Forbidden (impersonate={used_impersonate})"
        if response.status_code in (401, 404):
            return "invalid", f"HTTP {response.status_code}，Cookie 可能已失效"
        if response.status_code == 429 or response.status_code >= 500:
            return "error", f"HTTP {response.status_code}，服务端错误或请求被限流"

        try:
            data = response.json()
        except Exception:
            result = "error" if response.status_code >= 400 else "fail"
            return result, f"响应不是 JSON (HTTP {response.status_code})"
        if not isinstance(data, dict):
            return "fail", "响应格式异常"

        msg = str(data.get("message", "") or "")
        # “已签到”必须先于成功判断，避免把重复签到误报成新签到。
        if "已完成签到" in msg or "已经签到" in msg:
            return "already", msg
        if data.get("success") or "鸡腿" in msg:
            return "success", msg
        if (
            data.get("status") in (401, 404)
            or "请先登录" in msg
            or "未登录" in msg
            or "登录已过期" in msg
            or "Cookie已失效" in msg
            or "Cookie 已失效" in msg
        ):
            return "invalid", msg or "Cookie已失效"
        if response.status_code >= 400:
            return "fail", msg or f"HTTP {response.status_code}"
        return "fail", msg or "签到失败"
    except Exception as e:
        return "error", str(e)

# ---------------- 查询签到收益统计函数 ----------------
def get_signin_stats(ns_cookie, days=30):
    """查询近 days 天签到收益；统计失败不影响签到结果。"""
    if not ns_cookie:
        return None, "无有效Cookie"
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 30
    days = min(max(days, 1), 90)

    headers = {
        'User-Agent': "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
        'origin': "https://www.nodeseek.com",
        'referer': "https://www.nodeseek.com/board",
        'Cookie': ns_cookie
    }

    try:
        shanghai_tz = ZoneInfo("Asia/Shanghai")
        now_shanghai = datetime.now(shanghai_tz)
        query_start_time = now_shanghai - timedelta(days=days)
        signin_records = []
        seen_pages = set()

        for page in range(1, 21):
            url = f"https://www.nodeseek.com/api/account/credit/page-{page}"
            response, _used, req_err = _request_with_impersonate_fallback(
                "GET", url, headers=headers, json_data=None, timeout=10
            )
            if req_err is not None:
                return None, f"请求异常: {req_err}"
            if response is None:
                return None, "请求失败：无响应"
            if response.status_code != 200:
                return None, f"统计接口 HTTP {response.status_code}"
            try:
                data = response.json()
            except Exception:
                return None, "统计接口响应不是 JSON"
            if not isinstance(data, dict) or not data.get("success"):
                break
            records = data.get("data") or []
            if not isinstance(records, list) or not records:
                break
            # 接口异常时可能重复返回同一页；检测到重复就停止，避免重复计数。
            page_signature = repr((records[0], records[-1], len(records)))
            if page_signature in seen_pages:
                break
            seen_pages.add(page_signature)

            page_oldest = None
            for record in records:
                try:
                    amount, _balance, description, timestamp = record
                    record_time = datetime.fromisoformat(
                        str(timestamp).replace('Z', '+00:00')
                    ).astimezone(shanghai_tz)
                    amount_value = float(amount)
                except (TypeError, ValueError):
                    continue
                if page_oldest is None or record_time < page_oldest:
                    page_oldest = record_time
                if (
                    record_time >= query_start_time
                    and "签到收益" in str(description)
                    and "鸡腿" in str(description)
                ):
                    signin_records.append({
                        'amount': amount_value,
                        'date': record_time.strftime('%Y-%m-%d'),
                        'description': str(description),
                    })

            if page_oldest is not None and page_oldest < query_start_time:
                break
            if page < 20:
                time.sleep(0.5)

        period_desc = "今天" if days == 1 else f"近{days}天"
        total_amount = sum(r['amount'] for r in signin_records)
        if float(total_amount).is_integer():
            total_amount = int(total_amount)
        days_count = len(signin_records)
        stats = {
            'total_amount': total_amount,
            'average': round(total_amount / days_count, 2) if days_count else 0,
            'days_count': days_count,
            'records': signin_records,
            'period': period_desc,
        }
        return stats, "查询成功"
    except Exception as e:
        return None, f"查询异常: {type(e).__name__}: {e}"

# ---------------- 显示签到统计信息 ----------------
def print_signin_stats(stats, account_name):
    """打印签到统计信息"""
    if not stats:
        return
        
    print(f"\n==== {account_name} 签到收益统计 ({stats['period']}) ====")
    print(f"签到天数: {stats['days_count']} 天")
    print(f"总获得鸡腿: {stats['total_amount']} 个")
    print(f"平均每日鸡腿: {stats['average']} 个")
    

# ---------------- 主流程 ----------------
def _notify(title, message):
    if not hadsend:
        return
    try:
        send(title, message)
    except Exception as e:
        print(f"发送通知失败: {e}")


def _env_bool(name: str, default: bool) -> bool:
    value = _get_env_str(name, "")
    if not value:
        return default
    lowered = value.lower()
    if lowered in ("true", "1", "yes", "on"):
        return True
    if lowered in ("false", "0", "no", "off"):
        return False
    print(f"{name} 配置无效: {value!r}，将使用 {str(default).lower()}")
    return default


def _parse_cookie_list(value: str) -> list[str]:
    """按 & 或换行拆 Cookie，并保留中间空槽位以免账号错位。

    例如 "cookie1&&cookie3" 表示第 2 个账号没有 Cookie，而不是把
    cookie3 错配给第 2 个账号。末尾分隔符产生的空槽位会被去掉。
    """
    if not value or not value.strip():
        return []
    parts = [
        part.strip()
        for part in value.replace("\r", "\n").replace("\n", "&").split("&")
    ]
    while parts and not parts[-1]:
        parts.pop()
    return parts


def _load_accounts() -> list[dict]:
    """读取 USER/PASS 与 USER1..USER10/PASS1..PASS10，跳过编号空缺。

    只要用户名或密码任一存在就保留该槽位；配置不完整会在需要重新登录时
    明确报错，而不是静默把后面的账号提前、与 Cookie 错位。
    """
    accounts = []
    pairs = [("USER", "PASS")] + [
        (f"USER{index}", f"PASS{index}") for index in range(1, 11)
    ]
    for user_name, pass_name in pairs:
        user = _get_env_str(user_name, "")
        password = os.getenv(pass_name) or ""
        if user or password.strip():
            accounts.append({"user": user, "password": password})
    return accounts


def _report_success(display_user, msg, cookie):
    print(f"账号 {display_user} 签到成功: {msg}")
    stats = None
    if _env_bool("NS_STATS", True):
        print("正在查询签到收益统计...")
        try:
            stats_days = int(_get_env_str("NS_STATS_DAYS", "30"))
        except ValueError:
            print("NS_STATS_DAYS 配置无效，将使用 30")
            stats_days = 30
        stats, stats_msg = get_signin_stats(cookie, stats_days)
        if stats:
            print_signin_stats(stats, display_user)
        else:
            print(f"统计查询失败: {stats_msg}")

    notification_msg = f"账号 {display_user} 签到成功：{msg}"
    if stats:
        notification_msg += (
            f"\n{stats['period']}已签到{stats['days_count']}天，"
            f"共获得{stats['total_amount']}个鸡腿，平均{stats['average']}个/天"
        )
    _notify("NodeSeek 签到", notification_msg)


def main() -> int:
    solver_type = _get_env_str("SOLVER_TYPE", "turnstile").lower()
    api_base_url = _get_env_str("API_BASE_URL", "")
    # CLIENTT_KEY 是历史拼写；同时兼容正确拼写 CLIENT_KEY。
    client_key = _get_env_str("CLIENTT_KEY", "") or _get_env_str("CLIENT_KEY", "")
    ns_random = _get_env_str("NS_RANDOM", "true").lower()
    if ns_random not in ("true", "false"):
        print(f"NS_RANDOM 配置无效: {ns_random!r}，将使用 true")
        ns_random = "true"

    env_type = detect_environment()
    print(f"当前运行环境: {env_type}")

    accounts = _load_accounts()

    all_cookies = ""
    if env_type == "docker":
        print(f"Docker环境，尝试从 {COOKIE_FILE_PATH} 读取Cookie...")
        if os.path.exists(COOKIE_FILE_PATH):
            try:
                with open(COOKIE_FILE_PATH, "r") as f:
                    all_cookies = f.read().strip()
                print("成功从文件加载Cookie。")
            except Exception as e:
                print(f"从文件读取Cookie失败: {e}")
        else:
            print("Cookie文件不存在，将使用空Cookie。")
    else:
        all_cookies = os.getenv("NS_COOKIE", "") or ""

    cookie_list = _parse_cookie_list(all_cookies)
    cookie_count = sum(1 for c in cookie_list if c)
    print(f"共发现 {len(accounts)} 个账户配置，{cookie_count} 个现有Cookie")

    max_count = max(len(accounts), len(cookie_list))
    if max_count == 0:
        message = "未配置任何账号或 Cookie，未执行签到"
        print(message)
        _notify("NodeSeek 签到失败", message)
        return 1

    while len(accounts) < max_count:
        accounts.append({"user": "", "password": ""})
    while len(cookie_list) < max_count:
        cookie_list.append("")

    failures = []
    successes = 0
    cookies_updated = False

    for i in range(max_count):
        account_index = i + 1
        account = accounts[i]
        user = account["user"]
        password = account["password"]
        cookie = cookie_list[i]
        display_user = user if user else f"账号{account_index}"

        print(f"\n==== 账号 {display_user} 开始签到 ====")

        if cookie:
            result, msg = sign(cookie, ns_random)
        else:
            result, msg = "invalid", "无Cookie"

        if result in ("success", "already"):
            successes += 1
            _report_success(display_user, msg, cookie)
            continue

        # 只有明确判断 Cookie 失效时才重新登录。
        # 403、网络错误、限流和服务端错误不触发验证码登录，避免浪费费用和加重风控。
        if result != "invalid":
            failure = f"账号 {display_user} 签到失败（{result}）：{msg}；未触发重新登录"
            print(failure)
            failures.append(failure)
            continue

        print(f"Cookie 无效或已失效: {msg}")

        if not user or not password:
            failure = f"账号 {display_user} Cookie 已失效，且未配置用户名或密码，无法重新登录"
            print(failure)
            failures.append(failure)
            continue

        api_url_valid = api_base_url.startswith(("http://", "https://"))
        if (
            solver_type not in ("turnstile", "yescaptcha")
            or not client_key
            or (solver_type == "turnstile" and not api_url_valid)
            or (api_base_url and not api_url_valid)
        ):
            failure = (
                f"账号 {display_user} Cookie 已失效，但验证码服务配置无效"
                "（SOLVER_TYPE 只能是 turnstile/yescaptcha，需要 CLIENTT_KEY，"
                "API_BASE_URL 必须是 http/https 地址），无法重新登录"
            )
            print(failure)
            failures.append(failure)
            continue

        print("尝试重新登录获取新Cookie...")
        new_cookie = session_login(
            user, password, solver_type, api_base_url, client_key
        )
        if not new_cookie:
            failure = f"账号 {display_user} 登录失败，无法获取新Cookie"
            print(failure)
            failures.append(failure)
            continue

        print("登录成功，使用新Cookie重新签到...")
        result, msg = sign(new_cookie, ns_random)
        if result in ("success", "already"):
            successes += 1
            cookies_updated = True
            cookie_list[i] = new_cookie
            _report_success(display_user, msg, new_cookie)
        else:
            failure = f"账号 {display_user} 重新登录后签到仍然失败（{result}）：{msg}"
            print(failure)
            failures.append(failure)

    if cookies_updated:
        print("\n==== 处理完毕，保存更新后的Cookie ====")
        # 保留空槽位拼接，下次解析时账号与 Cookie 仍一一对应。
        all_cookies_new = "&".join(c.strip() for c in cookie_list)
        try:
            saved = save_cookie("NS_COOKIE", all_cookies_new)
        except Exception as e:
            print(f"保存Cookie异常: {type(e).__name__}")
            saved = False
        if saved is False:
            failures.append(
                "签到已完成，但新 Cookie 未能安全保存，下次运行可能需要重新登录"
            )
        elif saved is None:
            print("Cookie 自动回写未启用；如需持久化，请配置安全的回写方式。")

    if failures:
        summary = "\n".join(failures)
        print("\n==== 签到失败汇总 ====")
        print(summary)
        _notify("NodeSeek 签到失败", summary)
        return 1

    print(f"\n==== 全部 {successes} 个账号签到完成 ====")
    return 0


if __name__ == "__main__":
    sys.exit(main())
