# Goods Eye v2 — image Docker CLI-first (VPS/Linux)
# Goods Eye · Developed by Geng
#
# Build dari root repo:
#   docker build -f scripts/docker/Dockerfile -t goodseye:2.0.0 .
#
# Pemakaian:
#   docker run --rm -it -v goodseye-data:/data goodseye:2.0.0
#   docker run --rm -it -v goodseye-data:/data goodseye:2.0.0 --version
#   docker run --rm -it -v goodseye-data:/data goodseye:2.0.0 scan https://example.com --profile web-full --scope example.com
#
# Untuk cron (monitoring terjadwal):
#   docker run --rm -v goodseye-data:/data goodseye:2.0.0 monitor run-due
#
# Dashboard web sudah dipensiunkan; image ini tidak membuka port apa pun.

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    GOODSEYE_HOME=/data

WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin goodseye \
    && mkdir -p /data \
    && chown -R goodseye:goodseye /data

COPY requirements.txt pyproject.toml README.md ./
COPY goodseye ./goodseye
COPY wordlists ./wordlists

RUN python -m pip install --upgrade pip \
    && python -m pip install -r requirements.txt \
    && python -m pip install --no-deps . \
    && chown -R goodseye:goodseye /app

USER goodseye

VOLUME ["/data"]

ENTRYPOINT ["goodseye"]
CMD ["shell"]
