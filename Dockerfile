FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 mahd \
    && mkdir -p /data/backups \
    && chown mahd:mahd /data /data/backups \
    && chmod 700 /data /data/backups
COPY main.py .
COPY core ./core
COPY static ./static
COPY docker-entrypoint.py /usr/local/bin/docker-entrypoint.py
RUN chmod 555 /usr/local/bin/docker-entrypoint.py
# No USER directive: a freshly mounted Railway volume hides the image's
# /data ownership, so the entrypoint starts as root only to hand /data and
# /data/backups to mahd, then drops privileges and execs uvicorn as mahd.
# The application itself never runs as root.
ENV PORT=8000 \
    MAHD_ENV=production \
    DB_PATH=/data/mahd_memory.db \
    MAHD_BACKUP_DIR=/data/backups \
    PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','8000')+'/', timeout=4)"
ENTRYPOINT ["python3", "/usr/local/bin/docker-entrypoint.py"]
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
