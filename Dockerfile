# 与 GitHub Actions 保持同一 Python 大版本
FROM python:3.11-alpine

# 设置时区为 GMT+8
RUN apk add --no-cache tzdata ca-certificates
ENV TZ=Asia/Shanghai \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -r requirements.txt

# 只复制运行时需要的脚本，避免把测试和本地调试入口打进镜像
COPY nodeseek_sign.py notify.py scheduler.py turnstile_solver.py yescaptcha.py ./

RUN mkdir -p /app/cookie

CMD ["python", "scheduler.py"]
