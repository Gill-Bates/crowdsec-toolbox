# --- Private packages: built as stripped wheels and checked before any layer is kept ---
FROM python:3.14-slim AS libs
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    build-essential ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY crowdsec-metrics-exporter/pyproject.toml ./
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

# Only the stripped wheels from libs are installed (no git, compiler or token here); release.yml
# expects them at /tmp/libs-wheels in direct_url.json. `--group` needs pip >= 25.1.
# pip is removed at the end: its bundled SBOM makes Trivy report setuptools 70.3.0 (CVE-2025-47273).
RUN --mount=type=bind,source=crowdsec-metrics-exporter/pyproject.toml,target=/tmp/pyproject.toml \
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
