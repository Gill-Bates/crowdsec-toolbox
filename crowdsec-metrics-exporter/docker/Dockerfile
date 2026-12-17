# The tested gillbates-* wheels arrive as the named context `wheels` (ci.yml job `wheels`); this
# empty stage is only the default, so the file parses without it.
FROM scratch AS wheels

FROM python:3.14-slim AS runtime

# Always supplied via `docker buildx build --build-arg ...` (see the root setup.conf);
# no defaults, this image is never built without them.
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE

ENV PYTHONDONTWRITEBYTECODE=1 \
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

# Only this tool's wheels are installed, from /tmp/libs-wheels as check_private_packages.py expects;
# `--group` needs pip >= 25.1. pip goes at the end: its SBOM makes Trivy report setuptools 70.3.0 (CVE-2025-47273).
RUN --mount=type=bind,source=crowdsec-metrics-exporter/pyproject.toml,target=/tmp/pyproject.toml \
    --mount=type=bind,source=.github/scripts/private_requirements.py,target=/tmp/private_requirements.py \
    --mount=type=bind,from=wheels,target=/tmp/libs-wheels \
    set -eu; \
    python /tmp/private_requirements.py wheels /tmp/libs-wheels /tmp/pyproject.toml > /tmp/private-wheels.txt; \
    { python /tmp/private_requirements.py public /tmp/pyproject.toml; cat /tmp/private-wheels.txt; } > /tmp/requirements.txt; \
    pip install --no-cache-dir --root-user-action=ignore -r /tmp/requirements.txt --group /tmp/pyproject.toml:default; \
    pip check; \
    python -c 'import importlib, pathlib; [importlib.import_module(pathlib.Path(w).name.split("-")[0]) for w in open("/tmp/private-wheels.txt").read().split()]'; \
    find /usr/local/lib -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +; \
    rm -f /tmp/requirements.txt /tmp/private-wheels.txt; \
    python -m pip uninstall -y pip
# Copy only the runtime files required by the application. Secrets and
# mutable state (settings.env, the heartbeat file) stay outside the image, in
# the environment and on the tmpfs respectively.
COPY --chmod=0755 crowdsec-metrics-exporter/app ./app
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
