# syntax=docker/dockerfile:1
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
RUN --mount=type=bind,source=crowdsec-abuse-reporter/pyproject.toml,target=/src/pyproject.toml \
    --mount=type=bind,source=crowdsec-abuse-reporter/uv.lock,target=/src/uv.lock \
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

# Loop timing and health limits are not settings: the entrypoint derives the limits
# from the schedule and writes them to /tmp/health_limits, which the HEALTHCHECK reads.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONUNBUFFERED=1 \
    ABUSE_DB_PATH=/data/abuse_alerts.db \
    GEOIP_DIR=/tmp/geoip \
    RUN_INTERVAL=21600 \
    RUN_ONCE=false \
    APP_VERSION=${APP_VERSION} \
    GIT_SHA=${GIT_SHA}

LABEL org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MPL-2.0"

WORKDIR /app

# tini is PID 1: it reaps orphaned children and forwards the stop signal.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates gosu tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

# The public requirements install from the hashed export of uv.lock; this tool's wheels (the
# context `wheels`, verified by CI) are checked against its lock and installed as files. pip goes
# at the end: its SBOM makes Trivy report setuptools 70.3.0 (CVE-2025-47273).
RUN --mount=type=bind,from=wheels,target=/tmp/libs-wheels \
    --mount=type=bind,from=requirements,source=/requirements.txt,target=/tmp/requirements.txt \
    --mount=type=bind,source=.github/scripts/private_wheels.py,target=/tmp/private_wheels.py \
    --mount=type=bind,source=crowdsec-abuse-reporter/uv.lock,target=/tmp/uv.lock \
    --mount=type=bind,source=crowdsec-abuse-reporter/pyproject.toml,target=/tmp/pyproject.toml \
    set -eu; \
    pip install --no-cache-dir --root-user-action=ignore --require-hashes --only-binary :all: --no-deps -r /tmp/requirements.txt; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock --pyproject /tmp/pyproject.toml wheels /tmp/libs-wheels > /tmp/wheel-paths; \
    pip install --no-cache-dir --root-user-action=ignore --no-deps $(cat /tmp/wheel-paths); \
    pip check; \
    python -c 'import importlib, pathlib; [importlib.import_module(w.name.split("-")[0]) for w in pathlib.Path("/tmp/libs-wheels").glob("gillbates_*.whl")]'; \
    find /usr/local/lib -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +; \
    rm -f /tmp/wheel-paths; \
    python -m pip uninstall -y pip
# Copy only the runtime files required by the application. Secrets and mutable
# state stay outside the image in the mounted data volume.
# --chmod normalises modes independent of the checkout's umask without a
# separate chmod layer duplicating the files; the symbolic form keeps modules 0644
# and directories 0755 (an octal mode would make every .py file executable).
COPY --chmod=u=rwX,go=rX crowdsec-abuse-reporter/app ./app
COPY --chmod=0644 crowdsec-abuse-reporter/run.py ./
COPY --chmod=0755 crowdsec-abuse-reporter/docker/entrypoint.sh ./entrypoint.sh

# GeoLite2 baseline, fetched at build time so a fresh container always has a
# usable database even before the first update check — and so the databases
# never need a persistent volume. The entrypoint copies these into $GEOIP_DIR
# (a tmpfs) at start; the gillbates-geoip updater (bound in app/geoip.py) overwrites that copy in place
# when the mirror has a newer release.
# P3TERX's download branch is force-pushed as a single orphan commit; pin SHA-256s
# here (override via --build-arg) so an upstream change fails loudly until bumped.
ARG GEOLITE_CITY_SHA256=df31cb440ed13ce2c080d1f84193013c2bce96164e8433a729fa01bb9d1cd147
ARG GEOLITE_ASN_SHA256=f406b8f3273f39cb53432309a71d2ca1d8ca77d981720f944733b37f321459b3
ADD --checksum=sha256:${GEOLITE_CITY_SHA256} --chmod=0644 \
    https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb \
    /opt/geoip-baseline/GeoLite2-City.mmdb
ADD --checksum=sha256:${GEOLITE_ASN_SHA256} --chmod=0644 \
    https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb \
    /opt/geoip-baseline/GeoLite2-ASN.mmdb

# The image-local /data only matters for a run without a mounted volume; in
# Compose it is overlaid by the host-mounted ./data, whose ownership the
# entrypoint fixes at container start (see entrypoint.sh) since Docker
# creates missing bind-mount directories as root.
# /app stays root-owned and read-only for the app user on purpose: the
# container starts as root and executes entrypoint.sh before dropping
# privileges, so an app-writable entrypoint would let a compromised
# unprivileged process plant code that the next start runs as root.
RUN mkdir -p /data \
    && chown -R app:app /data

# Stays root so the entrypoint can chown /data on start, then drops to
# uid:gid 10001:10001 via gosu before running any application code.

VOLUME ["/data"]

# Liveness of the container's own work, no dependency probe: both heartbeat files
# must be fresh, and while metrics are enabled (same condition as entrypoint.sh)
# so must the metrics snapshot file, which only makes the container unhealthy on
# a backend outage. The limits come from /tmp/health_limits (written by the
# entrypoint, so the rule lives there once); a missing file means unhealthy.
# Each helper pid file holds "<pid> <start time>"; the pid must exist, not be a
# zombie and keep its start time (guards against pid reuse).
HEALTHCHECK --interval=5m --timeout=10s --start-period=7m --retries=3 \
    CMD sh -ec '\
        read -r main_max api_max metrics_max < /tmp/health_limits || exit 1; \
        test -f /data/heartbeat || exit 1; \
        age=$(($(date +%s) - $(stat -c %Y /data/heartbeat))); \
        test "$age" -ge 0 && test "$age" -lt "$main_max" || exit 1; \
        test -f /data/api_heartbeat || exit 1; \
        api_age=$(($(date +%s) - $(stat -c %Y /data/api_heartbeat))); \
        test "$api_age" -ge 0 && test "$api_age" -lt "$api_max" || exit 1; \
        alive() { read -r p t < "$1" || return 1; read -r l < "/proc/$p/stat" || return 1; set -- ${l##*) }; test "$1" != Z || return 1; shift 19; test "$1" = "$t"; }; \
        alive /tmp/api_heartbeat.pid || exit 1; \
        if test "$metrics_max" -gt 0; then \
            alive /tmp/metrics.pid || exit 1; \
            test -f /tmp/metrics_heartbeat || exit 1; \
            m_age=$(($(date +%s) - $(stat -c %Y /tmp/metrics_heartbeat))); \
            test "$m_age" -ge 0 && test "$m_age" -lt "$metrics_max" || exit 1; \
        fi'

ENTRYPOINT ["/usr/bin/tini", "--", "./entrypoint.sh"]
