"""本地手动运行入口。

注意：这会真实登录/签到 NodeSeek，并可能消耗验证码服务。
只想验证代码逻辑时请运行 `python -m unittest discover -s tests -v`。
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    try:
        from dotenv import load_dotenv
    except ImportError:
        print(
            "未安装 python-dotenv，请先运行: "
            "python -m pip install -r requirements-dev.txt",
            file=sys.stderr,
        )
        return 2

    load_dotenv(ROOT / ".env")
    print(".env 文件已加载，正在执行真实签到脚本...")
    try:
        completed = subprocess.run(
            [sys.executable, str(ROOT / "nodeseek_sign.py")],
            cwd=str(ROOT),
            timeout=1200,
        )
    except subprocess.TimeoutExpired:
        print("签到脚本超时（1200 秒），已终止。", file=sys.stderr)
        return 124
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
