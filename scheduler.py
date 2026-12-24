import datetime
import os
import random
import re
import subprocess
import sys
import time
from datetime import timedelta, timezone
from pathlib import Path

GMT8 = timezone(timedelta(hours=8))
DEFAULT_RUN_AT = "08:00-10:59"
# 固定时间模式下，容器在计划时间后 30 分钟内启动仍补跑一次。
FIXED_CATCH_UP = timedelta(minutes=30)
SCRIPT_PATH = Path(__file__).resolve().parent / "nodeseek_sign.py"


def _parse_time(value):
    """解析 HH:MM 并校验范围；无效返回 None。"""
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", (value or "").strip())
    if not match:
        return None
    hour, minute = int(match.group(1)), int(match.group(2))
    if hour > 23 or minute > 59:
        return None
    return datetime.time(hour, minute)


def _format_time(value):
    return value.strftime("%H:%M")


def get_run_config(env=None):
    """
    从 RUN_AT 读取运行时间配置。
    - 'HH:MM': 固定时间
    - 'HH:MM-HH:MM': 随机时间范围，可跨午夜，如 '23:00-01:00'
    - 未设置、为空或格式/范围错误: 默认 '08:00-10:59'
    返回 (mode, value)，value 已规范化为 HH:MM 或 HH:MM-HH:MM。
    """
    env = os.environ if env is None else env
    run_at_env = (env.get("RUN_AT") or "").strip()
    if not run_at_env:
        print(f"未设置 RUN_AT，将使用默认随机时间范围 '{DEFAULT_RUN_AT}'。", flush=True)
        return "range", DEFAULT_RUN_AT

    fixed = _parse_time(run_at_env)
    if fixed is not None:
        value = _format_time(fixed)
        print(f"检测到固定时间模式: {value}", flush=True)
        return "fixed", value

    parts = run_at_env.split("-")
    if len(parts) == 2:
        start, end = _parse_time(parts[0]), _parse_time(parts[1])
        if start is not None and end is not None and start != end:
            value = f"{_format_time(start)}-{_format_time(end)}"
            print(f"检测到随机时间范围模式: {value}", flush=True)
            return "range", value

    print(
        f"警告: 环境变量 RUN_AT 的格式或时间范围 '{run_at_env}' 无效，"
        f"将使用默认随机时间范围 '{DEFAULT_RUN_AT}'。",
        flush=True,
    )
    return "range", DEFAULT_RUN_AT


def calculate_next_run_time(mode, value, now=None, rng=None, last_run_key=None):
    """
    计算下一次运行时间，返回 (datetime, window_key)。

    window_key 标识这次计划属于哪一天/哪个窗口，主循环据此避免
    补跑或窗口内重启时同一天重复执行。
    """
    now = now or datetime.datetime.now(GMT8)
    rng = rng or random

    if mode == "fixed":
        target_time = _parse_time(value)
        for day_offset in (-1, 0, 1, 2):
            target_date = now.date() + timedelta(days=day_offset)
            scheduled = datetime.datetime.combine(target_date, target_time, tzinfo=GMT8)
            key = f"fixed:{target_date.isoformat()}"
            if key == last_run_key:
                continue
            if scheduled > now:
                return scheduled, key
            if now - scheduled <= FIXED_CATCH_UP:
                return now, key
        raise RuntimeError("无法计算下一次固定运行时间")

    if mode != "range":
        raise ValueError(f"未知调度模式: {mode!r}")

    start_str, end_str = value.split("-")
    start_time, end_time = _parse_time(start_str), _parse_time(end_str)

    for day_offset in (-1, 0, 1, 2):
        start_date = now.date() + timedelta(days=day_offset)
        window_start = datetime.datetime.combine(start_date, start_time, tzinfo=GMT8)
        window_end = datetime.datetime.combine(start_date, end_time, tzinfo=GMT8)
        if window_end <= window_start:
            window_end += timedelta(days=1)
        key = f"range:{start_date.isoformat()}:{value}"
        if key == last_run_key:
            continue
        if now < window_start:
            chosen = rng.randint(
                int(window_start.timestamp()), int(window_end.timestamp())
            )
            return datetime.datetime.fromtimestamp(chosen, tz=GMT8), key
        if window_start <= now <= window_end:
            # 已在窗口内启动：在剩余窗口内随机选点，而不是错过整天。
            remaining = int((window_end - now).total_seconds())
            if remaining <= 60:
                return now, key
            chosen = rng.randint(int(now.timestamp()), int(window_end.timestamp()))
            return datetime.datetime.fromtimestamp(chosen, tz=GMT8), key

    raise RuntimeError("无法计算下一次随机运行时间")


def _checkin_timeout_seconds(env=None):
    env = os.environ if env is None else env
    raw = (env.get("CHECKIN_TIMEOUT_SECONDS") or "").strip()
    if not raw:
        return 1200
    try:
        value = int(raw)
    except ValueError:
        print(f"警告: CHECKIN_TIMEOUT_SECONDS={raw!r} 无效，将使用 1200 秒。", flush=True)
        return 1200
    return min(max(value, 60), 7200)


def run_checkin_task(timeout=None):
    """执行签到脚本；返回 True 表示子进程成功退出。"""
    timeout = _checkin_timeout_seconds() if timeout is None else timeout
    stamp = datetime.datetime.now(GMT8).strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{stamp}] 开始执行签到任务...", flush=True)
    try:
        subprocess.run(
            [sys.executable, str(SCRIPT_PATH)],
            cwd=str(SCRIPT_PATH.parent),
            timeout=timeout,
            check=True,
        )
        print("签到任务执行完毕。", flush=True)
        return True
    except FileNotFoundError:
        print(f"错误: 未找到签到脚本 {SCRIPT_PATH}。", flush=True)
    except subprocess.TimeoutExpired:
        print(f"签到任务超时（{timeout} 秒），已终止子进程。", flush=True)
    except subprocess.CalledProcessError as e:
        print(f"签到任务执行失败，返回码: {e.returncode}", flush=True)
    except Exception as e:
        print(f"执行签到任务时发生未知错误: {type(e).__name__}: {e}", flush=True)
    return False


def main():
    print("调度器启动...", flush=True)
    mode, value = get_run_config()
    print(f"调度模式: '{mode}', 配置值: '{value}'", flush=True)

    last_run_key = None
    while True:
        next_run_time, window_key = calculate_next_run_time(
            mode, value, last_run_key=last_run_key
        )
        now = datetime.datetime.now(GMT8)
        sleep_duration = max(0, (next_run_time - now).total_seconds())
        print(
            f"下一次签到任务计划在: {next_run_time.strftime('%Y-%m-%d %H:%M:%S')} (GMT+8)",
            flush=True,
        )
        if sleep_duration > 0:
            hours, remainder = divmod(int(sleep_duration), 3600)
            minutes, seconds = divmod(remainder, 60)
            print(
                f"程序将休眠 {hours} 小时 {minutes} 分钟 {seconds} 秒。",
                flush=True,
            )
            try:
                time.sleep(sleep_duration)
            except KeyboardInterrupt:
                print("调度器已停止。", flush=True)
                return 0

        run_checkin_task()
        last_run_key = window_key


if __name__ == "__main__":
    sys.exit(main())
