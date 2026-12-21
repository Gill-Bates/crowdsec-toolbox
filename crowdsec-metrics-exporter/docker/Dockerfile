# Builder and runtime share one Python base digest (.github/docker/Dockerfile.wheels).
ARG PYTHON_IMAGE=python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f

# This tool's own gillbates-* wheels arrive as the named context `wheels` (ci.yml job `wheels`,
# staged per tool); this empty stage is only the default, so the file parses without it.
FROM scratch AS wheels

# uv only exports the locked public requirements here; it never reaches the runtime stage.
FROM ${UV_IMAGE} AS uv
FROM ${PYTHON_IMAGE} AS requirements
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=uv /uv /usr/local/bin/uv
RUN --mount=type=bind,source=crowdsec-metrics-exporter/pyproject.toml,target=/src/pyproject.toml \
    --mount=type=bind,source=crowdsec-metrics-exporter/uv.lock,target=/src/uv.lock \
    cd /src \
    && uv export --frozen --no-dev --group default --no-emit-project --no-annotate --no-header \
        | { grep -v '^gillbates-' || true; } > /requirements.txt \
    && test -s /requirements.txt

FROM ${PYTHON_IMAGE} AS runtime

# Always supplied via `docker buildx build --build-arg ...` (see the root setup.conf);
# no defaults, this image is never built without them.
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1 \
    RUN_INTERVAL=60 \
    RUN_ONCE=false \
    APP_VERSION=${APP_VERSION} \
    GIT_SHA=${GIT_SHA}

LABEL org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MPL-2.0"

WORKDIR /app

# ca-certificates plus tini (PID 1: reaps children, forwards signals).
# No Docker CLI: the exporter reaches CrowdSec over the Local API.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

# The public requirements install from the hashed export of uv.lock; this tool's wheels (the
# context `wheels`, verified by CI) are checked against its lock and installed as files. pip goes
# at the end: its SBOM makes Trivy report setuptools 70.3.0 (CVE-2025-47273).
RUN --mount=type=bind,from=wheels,target=/tmp/libs-wheels \
    --mount=type=bind,from=requirements,source=/requirements.txt,target=/tmp/requirements.txt \
    --mount=type=bind,source=.github/scripts/private_wheels.py,target=/tmp/private_wheels.py \
    --mount=type=bind,source=crowdsec-metrics-exporter/uv.lock,target=/tmp/uv.lock \
    --mount=type=bind,source=crowdsec-metrics-exporter/pyproject.toml,target=/tmp/pyproject.toml \
    set -eu; \
    pip install --no-cache-dir --root-user-action=ignore --require-hashes --only-binary :all: --no-deps -r /tmp/requirements.txt; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock --pyproject /tmp/pyproject.toml wheels /tmp/libs-wheels > /tmp/wheel-paths; \
    pip install --no-cache-dir --root-user-action=ignore --no-deps $(cat /tmp/wheel-paths); \
    pip check; \
    python -c 'import importlib, pathlib; [importlib.import_module(w.name.split("-")[0]) for w in pathlib.Path("/tmp/libs-wheels").glob("gillbates_*.whl")]'; \
    find /usr/local/lib -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +; \
    rm -f /tmp/wheel-paths; \
    python -m pip uninstall -y pip
# Copy only the runtime files required by the application. Secrets and
# mutable state (settings.env, the heartbeat file) stay outside the image, in
# the environment and on the tmpfs respectively.
COPY --chmod=u=rwX,go=rX crowdsec-metrics-exporter/app ./app
COPY --chmod=0644 crowdsec-metrics-exporter/main.py ./
COPY --chmod=0755 crowdsec-metrics-exporter/docker/entrypoint.sh ./entrypoint.sh

# The heartbeat directory is a fixed path on the tmpfs Compose mounts at /tmp
# (/tmp/state, see entrypoint.sh); the image cannot pre-create it, because it
# lives inside a mount that only exists at container start.
# /app stays root-owned and read-only for the app user on purpose: a
# compromised process must not be able to plant code that the next start runs.
# COPY --chmod above normalises the application files to world-readable
# (directories traversable) independent of the checkout's umask, so a 0600
# source file cannot break imports for the unprivileged app user.
USER 10001:10001

# The entrypoint atomically writes the validated schedule limit before the run.
# Both that limit and the heartbeat live only on the existing /tmp tmpfs.
HEALTHCHECK --interval=5m --timeout=10s --start-period=3m --retries=3 \
    CMD sh -ec '\
        if test "${RUN_ONCE:-false}" = true; then exit 0; fi; \
        read -r max_age < /tmp/health_limits || exit 1; \
        case "$max_age" in ""|*[!0-9]*) exit 1;; esac; \
        test -f /tmp/state/heartbeat || exit 1; \
        age=$(($(date +%s) - $(stat -c %Y /tmp/state/heartbeat))); \
        test "$age" -ge 0 && test "$age" -lt "$max_age"'

ENTRYPOINT ["/usr/bin/tini", "--", "./entrypoint.sh"]
