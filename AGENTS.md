<!-- Generated: 2026-09-23 | Updated: 2026-12-17 -->

# crowdsec-toolbox

## Purpose
A small collection of standalone tools that extend CrowdSec deployments. Each
tool lives in its own top-level directory, has its own README and deployment
path, and shares no application code with its siblings. Each tool has its own
`pyproject.toml` for independent dependency management.

## Key Files
| File | Description |
|------|-------------|
| `README.md` | Project overview linking to each tool's README |
| `LICENSE` | MPL-2.0 for the repository (the private `gillbates-*` packages in the images are proprietary and ship only compiled); `docs/license.md` is generated from it in CI |
| `ruff.toml` | Shared ruff baseline (rules, `BLE001` ignore, formatter); the tools and `.github/scripts/ruff.toml` extend it. Not a Python manifest, so the root-`pyproject.toml` ban does not apply |
| `setup.conf` | Reference of the local setup and manual build/push commands; the only `setup.conf` in the repository (tools have none of their own) |
| `.gitignore` | Repo-wide ignores: caches, venvs (`.venv/`, `.venv.*`), `*.db*`, `*.sqlite*`, `*.log`, `settings.env`, `settings-*.env`, `BUILD_INFO`, generated `site/` and `docs/license.md`, `.omc/`, `.claude/`, `.github/skills/`, `*.backup` |
| `.dockerignore` | Fallback denylist for legacy (non-BuildKit) builders (secrets, databases, logs, `data/`, `BUILD_INFO`, `.git/`, `.github/`, `docs/`, `site/`, tests, `AGENTS.md`/`CLAUDE.md`, `grafana/`); each tool's own `docker/Dockerfile.dockerignore` (e.g. `crowdsec-abuse-reporter/docker/Dockerfile.dockerignore`, `crowdsec-metrics-exporter/docker/Dockerfile.dockerignore`) is the primary allowlist under BuildKit |
| `.trivyignore` | Trivy ignore list used by the `ci.yml`, `docs-build.yml`, and `release.yml` scans; currently empty on purpose. Every entry added later needs a reason |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `crowdsec-abuse-reporter/` | CrowdSec LAPI bans → Abusix contact lookup → X-ARF abuse mail, at-most-once (see `crowdsec-abuse-reporter/AGENTS.md`) |
| `crowdsec-metrics-exporter/` | CrowdSec decisions via the Local API → InfluxDB 2.x or QuestDB time series (see `crowdsec-metrics-exporter/AGENTS.md`) |
| `docs/` | Central documentation site (Zensical) — see `docs/AGENTS.md` |
| `.github/` | `workflows/` (`ci.yml` PR gate and release gate, `release.yml`, `docs-build.yml`), `docker/` (`Dockerfile.wheels` and its allowlist: the one build of the `gillbates-*` wheels), `scripts/` (`check_private_packages.py` (allowlist and strip check for the `gillbates-*` packages, run by `Dockerfile.wheels` and by `release.yml` on the finished image), `private_requirements.py` (splits a manifest into `gillbates-*` and other requirements and selects a tool's wheels; used by `ci.yml` and both tool Dockerfiles), `ci_job_setup.py`, `ci_output.py`, `trivy_report.py`, `failure_issue.py`, `release_tags.py`, `prune_replaced.py`, `release_notes.py`, `release_publish.cjs` and their tests), `zizmor.yml` (reasoned ignores for the zizmor job), `img/` (logos); pipelines are documented in `docs/development/pipelines.md`. `.github/skills/` is gitignored local tooling |

## For AI Agents

### Working In This Directory
- Every component manages its own dependencies:
  `crowdsec-abuse-reporter/pyproject.toml`,
  `crowdsec-metrics-exporter/pyproject.toml` and `docs/pyproject.toml` (the Zensical
  toolchain). Do not add a root `pyproject.toml` or per-tool `requirements.txt`;
  CI rejects both. Code shared between the tools is never imported across tool
  directories: either it is duplicated on purpose (`banner.py`, `version.py`, the
  `settings.env` parser and the QuestDB downsampling definitions in `config.py`, kept in sync by
  `.github/scripts/test_shared_code.py`), or it lives in a package of the private
  `Gill-Bates/python-libraries` repository:

  | Package | Path in `python-libraries` | Used by |
  |---------|----------------------------|---------|
  | `gillbates-crowdsec-lapi-client` | `packages/crowdsec-lapi-client/` | both tools (`app/crowdsec.py` binds it in each) |
  | `gillbates-logging` | `packages/logging/` | both tools (`logger.py`, `banner.py` are thin bindings) |
  | `gillbates-influxdb-client` | `packages/influxdb-client/` | metrics exporter (`app/influxdb.py`), abuse reporter (`app/metrics.py`) |
  | `gillbates-questdb-client` | `packages/questdb-client/` | both tools |
  | `gillbates-smtp-client` | `packages/smtp-client/` | abuse reporter |
  | `gillbates-shutdown-handler` | `packages/shutdown-handler/` | both tools (SIGINT/SIGTERM handling in `main.py`) |
  | `gillbates-geoip` | `packages/geoip/` | abuse reporter (`app/geoip.py` is a thin binding) |
  | `gillbates-public-ip` | `packages/public-ip/` | abuse reporter (`get_node_ip()` in `app/crowdsec.py`, `app/autowhitelist.py`) |

  The tool manifests declare the library release tags in `[project].dependencies`. For local
  development, an editable install from `/opt/python-libraries/packages/<name>` is available.
  The current CI builder reads the tag from the tool manifest and receives `RELEASE_TOKEN` as
  the BuildKit secret `python_libraries_token`.
- Private packages are built once and shipped as tested: `ci.yml` job `wheels` builds every
  `gillbates-*` requirement of all tools into wheels per architecture (`Dockerfile.wheels`, native
  runner, `python:3.14-slim`) and runs `check_private_packages.py --require-stripped wheels` there;
  the artifact `wheels-<arch>` (flat `gillbates_*.whl`) is what the `check` job installs
  (`pip install --find-links`, no git or token) and what `release.yml` passes to each image build as
  the named context `wheels`. The Dockerfiles never build them: the runtime stage installs only its
  tool's wheels from `/tmp/libs-wheels` (no git, compiler or token), and `release.yml` re-checks the
  finished image with the `tree` mode. Use the same library release in both tools when they
  share a package. Local builds produce
  `./wheels` first (root `setup.conf`).
- Each tool's runtime group is called `default`, its tooling group `dev`. Each
  manifest also carries that component's `[project].version`, its `[tool.pytest.ini_options]`
  and a `[tool.ruff]` that only sets `extend = "../ruff.toml"` plus tool-specific
  per-file ignores. Shared rules (including the deliberate `BLE001` ignore) live in the
  root `ruff.toml`; `.github/scripts/ruff.toml` extends it too. `ruff check .` from the
  repo root resolves these per-directory configs by itself.
- A Dockerfile bind-mounts its own tool's manifest, and the build context is the
  repository root because the `COPY` paths are repo-relative. The neighbouring
  `docker/Dockerfile.dockerignore` allowlist must therefore name
  `<tool>/pyproject.toml` — a root-level `!pyproject.toml` leaves it outside the
  context and the pip layer fails with "not found".
- Python 3.14+. Comments/docstrings in English; user-facing strings are often
  German and must keep their wording and non-ASCII characters.
- Real configuration (`settings.env`, `settings-*.env`) is gitignored; only
  `settings.env.example` templates are tracked. Never commit secrets.
- Do not add Claude co-author trailers to commits or PR descriptions.
- Releases run from a `vX.Y.Z` tag via `.github/workflows/release.yml` (gated by `ci.yml` through `workflow_call`) and require
  **both** `pyproject.toml` files to declare that exact version; the tagged commit
  must also be contained in `main`. Both images go to one Docker Hub repository
  (`crowdsec-toolbox`), tagged `<tool>-<version>` and `<tool>-latest` — there is
  deliberately no bare `latest`, since it could only mean one of the two tools.
  A rebuilt tag replaces its `<tool>-<version>` images and its GitHub Release; after a new
  stable release older version tags are deleted from Docker Hub, and objects no tag reaches any
  more are pruned (`prune_replaced.py`), so `DOCKERHUB_TOKEN` needs Delete permission.

### Testing Requirements
```bash
ruff check .                                           # per-tool configs, plus .github/scripts
ruff format --check .                                  # formatter is enforced too
cd crowdsec-abuse-reporter && python -m pytest
cd crowdsec-metrics-exporter && python -m pytest
```
There is no typechecker configured. Run the suites with each tool's `dev`
group installed: the abuse reporter's X-ARF conformance tests need `jsonschema`
and validate against the X-ARF v4.2.0 schemas vendored in
`crowdsec-abuse-reporter/tests/fixtures/`. The exporter's suite is offline: it uses
mocked LAPI/QuestDB responses and a stub entrypoint to cover configuration,
line protocol, fetch completeness, deduplication and scheduling; it needs no
live services.

### Build and Deploy
The root `setup.conf` is the single source of truth for local setup, building and
deploying; no tool has its own. It is a block-by-block reference, not a script:
never `source` or `bash` the whole file, since it also pushes images and
cleans up. Each build block reads the version from the tool's own
`pyproject.toml` and supplies `APP_VERSION`, `GIT_SHA` and `BUILD_DATE` to the
Docker image as build args.

## Dependencies

### External
- CrowdSec Local API (both tools; each authenticates with its own watcher
  credentials)
- InfluxDB 2.x or QuestDB (exporter), SMTP + Abusix DNS (abuse reporter)

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->

## Build and release artifacts

Use the `ci-pipelines` release and Trivy gate rules for pipeline changes. Build each release
image once per target platform. Smoke-test and scan that image in the local Docker store, verify
its image ID before pushing, and build the multi-arch index from the platform digests returned by
the pushes. Attach attestations to the published digest. Use the scanner supplied by a reviewed,
SHA-pinned Trivy action, or a release CLI verified by checksum or signature. Retain the full
vulnerability report before filtering the blocking verdict. A scheduled rescan, where configured,
scans the published platform digests.

Use the `python` compiled-distributions, `docker`, and `ci-pipelines` rules for `gillbates-*`.
Build the stripped Cython wheels once per run, source revision, target platform and Python ABI.
Use the locked source commit or an explicitly pinned commit for the build. Release tags name the
versions. Before export, check the expected names and versions, the wheel content allowlist,
and native ELF modules without `.symtab`, `.debug_*` or `.zdebug_*` sections. Use the producer
repository's versioned wheel and installed-tree checker. Where a local copy is still needed,
generate it from the shared source and check it for drift. Tests and the image build reuse the
same artifact for their variant and verify the exact file set and SHA-256 hashes.
Pass wheels as a named build context and scope Git credentials to the wheel builder as a BuildKit
secret. Keep private implementation sources out of all shipped layers. Check the installed
packages and native imports in the finished image on each shipped platform. Align the builder
and runtime base by digest. Use the same locked public runtime dependencies and install them
from hash-checked wheels in tests and the image.

**Current implementation**

`ci.yml` exports one `wheels-<arch>` set for both tools. Tests install `wheels-amd64`.
`release.yml` selects each tool's wheels from its target artifact and records the platform digest
from `docker push`. The build still uses the manifest tags and pip resolves public dependencies
in CI and Docker. The wheel handoff still needs a file hash list, and Trivy uses a moving scanner
version and filtered reports.
