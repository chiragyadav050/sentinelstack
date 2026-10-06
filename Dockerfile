# ---- Build stage: compile wheels so the runtime image needs no compiler ----
FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

# ---- Runtime stage: minimal, non-root ----
FROM python:3.12-slim
LABEL org.opencontainers.image.title="sentinelstack" \
      org.opencontainers.image.description="SentinelStack secure Flask workload" \
      org.opencontainers.image.source="https://github.com/sentinelstack/sentinelstack"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOME=/app

RUN groupadd --system app && useradd --system --gid app --home-dir /app --shell /usr/sbin/nologin app
WORKDIR $APP_HOME

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels

COPY --chown=app:app app ./app
COPY --chown=app:app scripts ./scripts
COPY --chown=app:app run.py .
RUN mkdir -p logs reports && chown -R app:app logs reports

USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"

# --preload: create the app (and DB schema) once in the master before forking workers.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "3", "--preload", "--access-logfile", "-", "run:app"]
