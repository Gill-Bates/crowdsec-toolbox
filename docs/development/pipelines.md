# Build Pipelines

Four GitHub Actions workflows live in `.github/workflows/`.

| Workflow | File | Trigger | Purpose |
|---|---|---|---|
| CI | `ci.yml` | push to any branch, PR to `main`, manual, called by `release.yml` | The gate: lint, tests, Dockerfiles, manifest invariants, workflow lint, source secret scan |
| Deploy Documentation | `docs-build.yml` | docs changes, manual, after a successful release | Builds this site `--strict`, scans its dependencies, deploys to GitHub Pages |
| Release | `release.yml` | `v*` tag, manual | Runs the CI gate, builds both images multi-arch, publishes them to Docker Hub, creates the GitHub Release |
| Security rescan | `security.yml` | manual | Rescans the published `-latest` images; a failed run opens or updates a tracking issue |

Every job starts with `.github/scripts/ci_job_setup.py`, which prints the agent
banner and points `TMPDIR`, `TMP` and `TEMP` at the job temp directory. All actions
are pinned to a commit SHA. A pull request or branch push run is cancelled by a newer
run for the same ref; the release gate on a tag ref is never cancelled.

## CI

`discover` lists the tools for `manifest`, `container` and `check`, which wait for it;
`check` also waits for `wheels`. The other jobs start at once.

### `discover` — the tool list

`.github/scripts/tool_list.py` is the one list of tools, used by `ci.yml` and
`release.yml`. A tool is a top-level `crowdsec-<name>` directory with its own
`pyproject.toml`. Each tool needs `docker/Dockerfile`, `docker/entrypoint.sh`,
`docker/smoke-imports.txt` (the modules the release smoke test imports,
comma-separated) and `CHANGELOG.md`; the job fails when the list is empty, a name
breaks the pattern or a file is missing. A new tool then joins the gate, the build
matrix, the release notes and the attestation without a workflow edit.

### `wheels` — the one build of the private packages

Builds every `gillbates-*` package of all tools from the commits recorded in the
tools' `uv.lock` files, once per architecture (`amd64` on `ubuntu-26.04`, `arm64`
on `ubuntu-26.04-arm`), with `.github/docker/Dockerfile.wheels`. The private
`python-libraries` repository is read with `RELEASE_TOKEN`, passed as the BuildKit
secret `python_libraries_token`. The wheels are checked, sealed and uploaded as
`wheels-<arch>` (kept one day). The test jobs and the image builds verify and
install this artifact.

Build dependencies are pinned with hashes in
`.github/docker/wheel-build-requirements.txt`. The job fails when two tools' locks
disagree on a package, or when a pinned tag does not build to a compiled, stripped
wheel.

### `check` — Ruff + pytest

Two parallel legs install the `default` and `dev` groups of every tool and the
`gillbates-*` wheels of `wheels-amd64`. One runs
`ruff check --output-format=github` and `ruff format --check --diff`. The other
runs each tool's pytest suite from its own directory; every tool runs even after a
failure. See [Testing](testing.md#entrypoint-validation-tests) for the entrypoint
tests.

### `container` — Dockerfiles + entrypoints

For each tool: `bash -n` and `shellcheck` on `docker/entrypoint.sh`, and
`docker build --check` on the Dockerfile. No image is built here; images are built
by the Release workflow.

### `workflows` and `zizmor` — workflow lint

`actionlint` (pinned release, checksum verified) with `shellcheck` over every inline
`run:` block, and `zizmor`, configured in `.github/zizmor.yml`.

### `source-scan` — committed secrets

Trivy scans the source tree for secrets. The job fails on HIGH or CRITICAL secrets
without an unexpired `.trivyignore` entry. Dockerfile misconfiguration is not
scanned.

### `manifest` — single-manifest invariants

Fails on a committed `requirements*.txt`, `BUILD_INFO` or `docs/license.md`, a root
`pyproject.toml`, or a `[project].version` that is not release-shaped (`X.Y`,
`X.Y.Z`, optionally with a `-suffix`). It also runs the tests of the CI helper
scripts in `.github/scripts/`.

## Documentation deployment

`docs-build.yml` builds the site and publishes it to
<https://gill-bates.github.io/crowdsec-toolbox/>.

### Triggers

| Trigger | Behaviour |
|---|---|
| Push to `main` touching `docs/**`, `zensical.toml`, `LICENSE`, `ci_job_setup.py`, `ci_output.py`, `trivy_report.py`, `.trivyignore` or the workflow | Build, scan, deploy |
| Pull request touching the same paths | Build and scan only, no deploy |
| `workflow_dispatch` | Build, scan; deploy from `main`, or from another branch with the `deploy` input |
| Successful `Release` run for a `v*` tag | Rebuild, scan, deploy |

### Jobs

**`build`** installs the `default` group from `docs/pyproject.toml`, generates
`docs/license.md` from the root `LICENSE`, runs
`zensical build --config-file zensical.toml --strict --clean`, then checks every
link in the built site with lychee. The link check excludes `img.shields.io`,
`x-arf.org`, `fonts.gstatic.com` and the site's own Pages URL.

!!! warning "`--strict` is the gate"
    It fails on broken internal links and on a page missing from the `nav`. Add
    every new page to `zensical.toml`.

**`security-scan`** runs Trivy over the package set that `build` actually installed.

**`deploy`** needs both jobs to pass, so a failing dependency scan blocks it.

### GitHub Pages setup

The repository's Pages source has to be set to **GitHub Actions** (Settings → Pages).

## Release

`release.yml` publishes both tools to Docker Hub from a version tag.

### One repository, two tools

Both images go into the **same** Docker Hub repository, so the tool name is part
of the tag:

| Tag | Contents |
|---|---|
| `giiibates/crowdsec-toolbox:abuse-reporter-1.0.2` | Version tag, replaced when the tag is rebuilt |
| `giiibates/crowdsec-toolbox:abuse-reporter-latest` | Moving pointer |
| `giiibates/crowdsec-toolbox:metrics-exporter-1.0.2` | Version tag, replaced when the tag is rebuilt |
| `giiibates/crowdsec-toolbox:metrics-exporter-latest` | Moving pointer |

!!! warning "There is no bare `latest`"
    With two tools in one repository it could only mean one of them.

### What the release refuses to do

A `vX.Y.Z` tag releases **both** tools. `meta` checks the following, and `gate`
runs `ci.yml` on the tagged commit; nothing is built or published unless both pass:

- the run comes from a tag, not a branch
- both `pyproject.toml` versions equal the tag
- the tagged commit is contained in `main`

`-latest` moves only for a stable release with no newer stable release on Docker
Hub.

!!! danger "Docker Hub listings are fail-closed"
    The newest-release decision and the deletion of older releases read the
    complete tag listing. A 401, 429, 5xx or an unexpected pagination link fails
    the job.

### Build, verify, publish

| Job | Does |
|---|---|
| `meta` | Tag, version and `main` checks |
| `gate` | `ci.yml` on the tagged commit |
| `registry-snapshot` | Records the digests the existing tags reach; a failure only disables pruning |
| `build` | Tool × architecture, native runners: builds the image from the gate's wheels, smoke-tests it, checks that the private packages hold no sources, scans it with Trivy and pushes the scanned image |
| `create-manifest` | Writes `<tool>-<version>` for both tools, and moves both `-latest` tags when the release is stable and newest |
| `cleanup-arch-tags` | Deletes the per-architecture tags of this run; runs always |
| `attest` | Attests each published index digest |
| `cleanup-dockerhub-tags` | Deletes older releases, only when both `-latest` tags moved |
| `release` | Replaces the GitHub Release |
| `prune-replaced` | Deletes snapshot digests that no tag reaches any more |

!!! note "The image scan blocks the release"
    Fixable CRITICAL or HIGH findings block the push; unfixed ones are only
    counted. Rebuilding on a fresh base image usually clears a block. An accepted
    exception goes into `.trivyignore` with a reason and an `exp:` date. The JSON
    report is uploaded as an artifact.

### Manual rescan

`security.yml` resolves each tool's `<tool>-latest` to its platform digests, scans
each one, uploads the reports and fails when a tool has no complete published
image or a scan blocks. A failed run opens or updates one tracking issue.

### Existing images are replaced

Docker Hub keeps only the newest release:

- A rebuilt version replaces its `<tool>-<version>` image and its GitHub Release,
  drafts included.
- Older `<tool>-<version>` tags (stable and prerelease) are deleted once the new
  `-latest` tags of **both** tools are verified. A prerelease, or a newer release
  on Docker Hub, deletes nothing.
- Objects that no tag reaches any more are pruned.

The GitHub Release holds both changelogs, the Trivy verdict per tool and
architecture, the four Trivy reports and code statistics. It is marked as latest
only when the `-latest` tags moved.

### Secrets

Release jobs use the GitHub Environment `release`. Configure its tag restrictions
and protection rules in GitHub settings, and provide these as repository or
environment secrets.

| Secret | Used for |
|---|---|
| `DOCKERHUB_USERNAME` | Namespace and registry login |
| `DOCKERHUB_TOKEN` | Tag listing, pushes and tag deletion; needs Read, Write and Delete permissions |
| `RELEASE_TOKEN` | Creating the GitHub Release, and `Contents: read` on the private `Gill-Bates/python-libraries` repository for the `wheels` job |

Every `gillbates-*` tag pinned in a tool's `[project].dependencies` must exist in
`python-libraries`. A classic PAT with `repo` scope covers both uses of
`RELEASE_TOKEN`. Pull requests from forks have no access to the secret, so the
`wheels` job fails there with "Missing RELEASE_TOKEN secret".

### Cutting a release

1. Set the same version in both `pyproject.toml` files.
2. Merge to `main`.
3. `git tag v1.0.2 && git push --tags`.

`workflow_dispatch` is for re-runs — select the tag as the ref, not a branch.
A re-run replaces that version's images and its GitHub Release.

## The private registry stays manual

The `docker buildx build` commands in the root `setup.conf` push to
`docker.cirrio.de`. The release pipeline publishes to Docker Hub instead, which is
what the tracked Compose files reference; the two paths are independent.

See [Docker Deployment](../getting-started/docker.md#building-the-images) for the
manual commands.
