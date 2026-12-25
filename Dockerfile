FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RC_INSTANCE_DIR=/data

# tzdata so the TZ variable works (logger timestamps are local time)
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata mosquitto \
    && apt-get clean

# cloudflared for Remote Access (Cloudflare Tunnel); Flxin RC runs it itself, see cloudflare_tunnel.py
ARG TARGETARCH
ADD --chmod=755 https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${TARGETARCH:-amd64} /usr/local/bin/cloudflared

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN useradd --system --uid 1000 rc \
    && mkdir -p /data && chown rc /data
USER rc
VOLUME ["/data"]

EXPOSE 8080 4840 5020 9002
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:%s/login' % os.environ.get('RC_WEB_PORT', '8080'), timeout=4)"

CMD ["python", "app.py"]
