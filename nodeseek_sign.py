# -*- coding: utf-8 -*-

import base64
import os
import sys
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
    """生成 curl_cffi impersonate 版本候选列表。
    """
    primary = _get_env_str("NS_IMPERSONATE", "")
    defaults = [
    # Chrome (Desktop)
    "chrome99",
    "chrome100",
    "chrome101",
    "chrome104",
    "chrome107",
    "chrome110",
    "chrome116",
    "chrome119",
    "chrome120",
    "chrome123",
    "chrome124",
    "chrome131",
    "chrome133a",
    "chrome136",

    # Chrome (Android)
    "chrome99_android",
    "chrome131_android",

    # Edge
    "edge99",
    "edge101",

    # Safari
    "safari153",
    "safari155",
    "safari170",
    "safari172_ios",
    "safari180",
    "safari180_ios",
    "safari184",
    "safari184_ios",
    "safari260",
    "safari260_ios",

    # Firefox / Tor
    "firefox133",
    "tor145",
    ]

    candidates: list[str] = []
    for v in ([primary] if primary else []) + defaults:
        if v and v not in candidates:
            candidates.append(v)
    return candidates


IMPERSONATE_VERSION = _get_env_str("NS_IMPERSONATE", "chrome110")
IMPERSONATE_CANDIDATES = _get_impersonate_candidates()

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

# ---------------- 青龙面板变量删除函数 ----------------
def delete_ql_env(var_name: str):
    """删除青龙面板中的指定环境变量"""
    try:
        print(f"查询要删除的环境变量: {var_name}")
        env_result = QLAPI.getEnvs({"searchValue": var_name})
        
        env_ids = []
        if env_result.get("code") == 200 and env_result.get("data"):
            for env in env_result.get("data"):
                if env.get("name") == var_name:
                    env_ids.append(env.get("id"))
        
        if env_ids:
            print(f"找到 {len(env_ids)} 个环境变量需要删除: {env_ids}")
            delete_result = QLAPI.deleteEnvs({"ids": env_ids})
            if delete_result.get("code") == 200:
                print(f"成功删除环境变量: {var_name}")
                return True
            else:
                print(f"删除环境变量失败: {delete_result}")
                return False
        else:
            print(f"未找到环境变量: {var_name}")
            return True
    except (TurnstileSolverError, YesCaptchaSolverError) as e:
        print(f"验证码解析错误: {e}")
        return None
    except Exception as e:
        print(f"删除环境变量异常: {str(e)}")
        return False

# ---------------- 青龙面板变量更新函数 ----------------
def save_cookie_to_ql(var_name: str, cookie: str):
    """保存Cookie到青龙面板环境变量"""
    
    try:
        delete_result = delete_ql_env(var_name)
        if not delete_result:
            print("删除已有变量失败，但仍将尝试创建新变量")
        
        create_data = {
            "envs": [
                {
                    "name": var_name,
                    "value": cookie,
                    "remarks": "NodeSeek签到自动创建",
                    "status": 2  # 启用状态
                }
            ]
        }
        
        create_result = QLAPI.createEnv(create_data)
        if create_result.get("code") == 200:
            print(f"青龙面板环境变量 {var_name} 创建成功")
            return True
        else:
            print(f"青龙面板环境变量创建失败: {create_result}")
            return False
    except Exception as e:
        print(f"青龙面板环境变量操作异常: {str(e)}")
        return False

# ---------------- Docker Cookie 文件保存 ----------------
COOKIE_FILE_PATH = "./cookie/NS_COOKIE.txt"

def save_cookie_to_file(cookie_str: str):
    """将Cookie保存到文件"""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(COOKIE_FILE_PATH), exist_ok=True)
        with open(COOKIE_FILE_PATH, "w") as f:
            f.write(cookie_str)
        print(f"Cookie 已成功保存到文件: {COOKIE_FILE_PATH}")
        return True
    except Exception as e:
        print(f"保存Cookie到文件失败: {e}")
        return False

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
        else:  # 默认使用 turnstile_solver
            print("正在使用 TurnstileSolver 解决验证码...")
            solver = TurnstileSolver(
                api_base_url=api_base_url,
                client_key=client_key
            )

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
    session.get("https://www.nodeseek.com/signIn.html", timeout=25)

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
    last_resp = None
    last_err = None
    # 优先尝试 IMPERSONATE_VERSION，然后尝试 IMPERSONATE_CANDIDATES（去重）
    ordered_candidates = [IMPERSONATE_VERSION] + [v for v in IMPERSONATE_CANDIDATES if v != IMPERSONATE_VERSION]
    for ver in ordered_candidates:
        try:
            resp = requests.request(method, url, headers=headers, json=json_data, impersonate=ver, timeout=timeout)
            last_resp = resp
            if resp.status_code != 403:
                return resp, ver, None
            # 403：如果是 Cloudflare 挑战页特征，则尝试下一个指纹版本继续重试
            if _is_cloudflare_challenge(resp.text):
                print(f"[WARN] 403 Cloudflare challenge (impersonate={ver})，尝试切换指纹...")
                continue
            # 非挑战页 403，直接返回响应
            return resp, ver, None
        except Exception as e:
            last_err = e
            print(f"[WARN] 请求异常 (impersonate={ver}): {e}")
            continue
    # 所有候选都试过后返回最后一次响应或错误，并把最后尝试的指纹返回给调用方
    return last_resp, (ordered_candidates[-1] if ordered_candidates else IMPERSONATE_VERSION), last_err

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
    """查询前days天内的签到收益统计"""
    if not ns_cookie:
        return None, "无有效Cookie"
    
    if days <= 0:
        days = 1
    
    headers = {
        'User-Agent': "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
        'origin': "https://www.nodeseek.com",
        'referer': "https://www.nodeseek.com/board",
        'Cookie': ns_cookie
    }
    
    try:
        # 使用UTC+8时区（上海时区）
        shanghai_tz = ZoneInfo("Asia/Shanghai")
        now_shanghai = datetime.now(shanghai_tz)
        
        # 计算查询开始时间：当前时间减去指定天数
        query_start_time = now_shanghai - timedelta(days=days)
        
        # 获取多页数据以确保覆盖指定天数内的所有数据
        all_records = []
        page = 1
        
        while page <= 20:  # 最多查询20页，防止无限循环
            url = f"https://www.nodeseek.com/api/account/credit/page-{page}"
            response, used_impersonate, req_err = _request_with_impersonate_fallback(
                "GET", url, headers=headers, json_data=None, timeout=25
            )
            if req_err is not None:
                return None, f"请求异常: {req_err}"
            if response is None:
                return None, "请求失败：无响应"

            data = response.json()

            if not data.get("success") or not data.get("data"):
                break

            records = data.get("data", [])
            if not records:
                break

            # 检查最后一条记录的时间，如果超出查询范围就停止
            last_record_time = datetime.fromisoformat(
                records[-1][3].replace('Z', '+00:00'))
            last_record_time_shanghai = last_record_time.astimezone(shanghai_tz)
            if last_record_time_shanghai < query_start_time:
                # 只添加在查询范围内的记录
                for record in records:
                    record_time = datetime.fromisoformat(
                        record[3].replace('Z', '+00:00'))
                    record_time_shanghai = record_time.astimezone(shanghai_tz)
                    if record_time_shanghai >= query_start_time:
                        all_records.append(record)
                break
            else:
                all_records.extend(records)

            page += 1
            time.sleep(0.5)
        
        # 筛选指定天数内的签到收益记录
        signin_records = []
        for record in all_records:
            amount, balance, description, timestamp = record
            record_time = datetime.fromisoformat(
                timestamp.replace('Z', '+00:00'))
            record_time_shanghai = record_time.astimezone(shanghai_tz)
            
            # 只统计指定天数内的签到收益
            if (record_time_shanghai >= query_start_time and
                    "签到收益" in description and "鸡腿" in description):
                signin_records.append({
                    'amount': amount,
                    'date': record_time_shanghai.strftime('%Y-%m-%d'),
                    'description': description
                })
        
        # 生成时间范围描述
        period_desc = f"近{days}天"
        if days == 1:
            period_desc = "今天"
        
        if not signin_records:
            return {
                'total_amount': 0,
                'average': 0,
                'days_count': 0,
                'records': [],
                'period': period_desc,
            }, f"查询成功，但没有找到{period_desc}的签到记录"
        
        # 统计数据
        total_amount = sum(record['amount'] for record in signin_records)
        days_count = len(signin_records)
        average = round(total_amount / days_count, 2) if days_count > 0 else 0
        
        stats = {
            'total_amount': total_amount,
            'average': average,
            'days_count': days_count,
            'records': signin_records,
            'period': period_desc
        }
        
        return stats, "查询成功"
        
    except Exception as e:
        return None, f"查询异常: {str(e)}"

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


def _report_success(display_user, msg, cookie):
    print(f"账号 {display_user} 签到成功: {msg}")
    print("正在查询签到收益统计...")
    stats, stats_msg = get_signin_stats(cookie, 30)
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

    accounts = []

    user = _get_env_str("USER", "")
    password = os.getenv("PASS") or ""
    if user and password.strip():
        accounts.append({"user": user, "password": password})

    index = 1
    while True:
        user = _get_env_str(f"USER{index}", "")
        password = os.getenv(f"PASS{index}") or ""
        if user and password.strip():
            accounts.append({"user": user, "password": password})
            index += 1
        else:
            break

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

    # 文档约定同时支持 & 和换行分隔。
    cookie_list = [
        c.strip()
        for c in all_cookies.replace("\r", "\n").replace("\n", "&").split("&")
        if c.strip()
    ]

    print(f"共发现 {len(accounts)} 个账户配置，{len(cookie_list)} 个现有Cookie")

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

        if not client_key or (solver_type != "yescaptcha" and not api_base_url):
            failure = (
                f"账号 {display_user} Cookie 已失效，但验证码服务配置不完整"
                "（需要 CLIENTT_KEY，turnstile 模式还需要 API_BASE_URL），无法重新登录"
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
        if any(not c.strip() for c in cookie_list):
            # 过滤空值后拼接会让账号与 Cookie 错位；宁可不保存并明确报错。
            failure = "有账号的 Cookie 为空，为避免账号与 Cookie 错位，未保存更新后的 Cookie"
            print(failure)
            failures.append(failure)
        else:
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
