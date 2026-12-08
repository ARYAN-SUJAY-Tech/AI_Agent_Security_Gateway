FROM python:3.12.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/asg

RUN groupadd --system --gid 10001 asg \
    && useradd --system --uid 10001 --gid asg --home-dir /srv/asg --shell /usr/sbin/nologin asg

COPY pyproject.toml README.md constraints.txt ./
COPY alembic.ini ./alembic.ini
COPY backend ./backend

RUN python -m pip install --upgrade pip==25.3 \
    && python -m pip install --constraint constraints.txt .

USER 10001:10001
EXPOSE 8000

# Graceful drain (WP8.2): on SIGTERM stop accepting connections and give
# in-flight tool calls up to 30 s to finish before the lifespan shuts down.
STOPSIGNAL SIGTERM
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--timeout-graceful-shutdown", "30"]
