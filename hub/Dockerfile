FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# /data is the mounted volume (docker/threatx-hub/data on the NAS). The process runs as the
# container's default user so it can always write there regardless of DSM folder ownership.
RUN mkdir -p /data

EXPOSE 8787/tcp 5514/udp 5514/tcp
HEALTHCHECK --interval=60s --timeout=20s --start-period=60s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/', timeout=15)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8787", "--proxy-headers"]
