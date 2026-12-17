# syntax=docker/dockerfile:1
# --- Private packages: built as stripped wheels and checked before any layer is kept ---
FROM python:3.14-slim AS libs
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    build-essential ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY crowdsec-abuse-reporter/pyproject.toml ./
COPY .github/scripts/check_private_packages.py /opt/check_private_packages.py
# The token is a BuildKit secret, scoped by a credential helper to this RUN; the check runs in
# the same RUN, so no unchecked layer is cached.
RUN --mount=type=secret,id=python_libraries_token,required=true \
    set -euo pipefail; \
    export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 \
        GIT_CONFIG_KEY_0=credential.https://github.com/Gill-Bates/python-libraries.git.helper \
        GIT_CONFIG_VALUE_0='!f() { echo username=x-access-token; echo "password=$(cat /run/secrets/python_libraries_token)"; }; f' \
        GIT_CONFIG_KEY_1=credential.useHttpPath GIT_CONFIG_VALUE_1=true; \
    python -c 'import tomllib; print("\n".join(r for r in tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"] if r.lower().startswith("gillbates-")))' \
        > /tmp/private-requirements.txt; \
    expected="$(wc -l < /tmp/private-requirements.txt)"; \
    (( expected > 0 )) || { echo "pyproject.toml lists no gillbates-* requirement" >&2; exit 1; }; \
    tr '\n' '\0' < /tmp/private-requirements.txt \
        | xargs -0 -n1 -P"$expected" pip wheel --no-cache-dir --no-deps --wheel-dir /wheels; \
    built="$(find /wheels -name 'gillbates_*.whl' | wc -l)"; \
    (( built == expected )) || { echo "built ${built} gillbates wheels, expected ${expected}" >&2; exit 1; }; \
    python /opt/check_private_packages.py --require-stripped wheels /wheels; \
    rm -f /tmp/private-requirements.txt
FROM python:3.14-slim AS runtime

# Always supplied via `docker buildx build --build-arg ...` (see the root setup.conf);
# no defaults, this image is never built without them.
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE

# Loop timing and health limits are not settings: the entrypoint derives the limits
# from the schedule and writes them to /tmp/health_limits, which the HEALTHCHECK reads.
ENV PYTHONDONTWRITEBYTECODE=1 \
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

# iproute2 provides `ip` for the local-address fallback in app/crowdsec.py;
# tini is PID 1: it reaps orphaned children and forwards the stop signal.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates gosu iproute2 tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app

# Only the stripped wheels from libs are installed (no git, compiler or token here); release.yml
# expects them at /tmp/libs-wheels in direct_url.json. `--group` needs pip >= 25.1.
# pip is removed at the end: its bundled SBOM makes Trivy report setuptools 70.3.0 (CVE-2025-47273).
RUN --mount=type=bind,source=crowdsec-abuse-reporter/pyproject.toml,target=/tmp/pyproject.toml \
    --mount=type=bind,from=libs,source=/wheels,target=/tmp/libs-wheels \
    set -eu; \
    python -c 'import tomllib; print("\n".join(r for r in tomllib.load(open("/tmp/pyproject.toml", "rb"))["project"]["dependencies"] if not r.lower().startswith("gillbates-")))' \
        > /tmp/requirements.txt; \
    pip install --no-cache-dir --root-user-action=ignore -r /tmp/requirements.txt /tmp/libs-wheels/gillbates_*.whl --group /tmp/pyproject.toml:default; \
    pip check; \
    python -c 'import importlib, pathlib; [importlib.import_module(w.name.split("-")[0]) for w in pathlib.Path("/tmp/libs-wheels").glob("gillbates_*.whl")]'; \
    find /usr/local/lib -type d -name __pycache__ -path "*/gillbates_*" -prune -exec rm -rf {} +; \
    rm -f /tmp/requirements.txt; \
    python -m pip uninstall -y pip
# Copy only the runtime files required by the application. Secrets and mutable
# state stay outside the image in the mounted data volume.
# --chmod normalises modes independent of the checkout's umask without a
# separate chmod layer duplicating the files.
COPY --chmod=0755 crowdsec-abuse-reporter/app ./app
COPY --chmod=0644 crowdsec-abuse-reporter/run.py ./
COPY --chmod=0755 crowdsec-abuse-reporter/docker/entrypoint.sh ./entrypoint.sh

# GeoLite2 baseline, fetched at build time so a fresh container always has a
# usable database even before the first update check — and so the databases
# never need a persistent volume. The entrypoint copies these into $GEOIP_DIR
# (a tmpfs) at start; the gillbates-geoip updater (bound in app/geoip.py) overwrites that copy in place
# when the mirror has a newer release.
# Follow P3TERX's moving paths so each image rebuild picks up the latest files;
# identical source commits may therefore contain different GeoIP data.
ADD --chmod=0644 \
    https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb \
    /opt/geoip-baseline/GeoLite2-City.mmdb
ADD --chmod=0644 \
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
        if test -n "${METRICS_BACKEND:-}" && test "${METRICS_BACKEND}" != none; then \
            alive /tmp/metrics.pid || exit 1; \
            test -f /tmp/metrics_heartbeat || exit 1; \
            m_age=$(($(date +%s) - $(stat -c %Y /tmp/metrics_heartbeat))); \
            test "$m_age" -ge 0 && test "$m_age" -lt "$metrics_max" || exit 1; \
        fi'

ENTRYPOINT ["/usr/bin/tini", "--", "./entrypoint.sh"]
