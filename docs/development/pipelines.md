# Build Pipelines

Four GitHub Actions workflows live in `.github/workflows/`.

| Workflow | File | Trigger | Purpose |
|---|---|---|---|
| CI | `ci.yml` | push to any branch, PR to `main`, manual, called by `release.yml` | The gate: lint, tests, Dockerfiles, manifest invariants, workflow lint, source secret scan |
| Deploy Documentation | `docs-build.yml` | docs changes, manual, after a successful release | Builds this site `--strict`, scans its dependencies, deploys to GitHub Pages |
| Release | `release.yml` | `v*` tag, manual | Runs the CI gate, builds both images multi-arch, publishes them to Docker Hub, creates the GitHub Release |
| Security rescan | `security.yml` | manual | Rescans the published `-latest` images; a failed run opens or updates a tracking issue |

Every job starts with `.github/scripts/ci_job_setup.py`, which prints the agent
banner and points `TMPDIR`, `TMP` and `TEMP` at the job temp directory. It installs
nothing: the private runner IPs appear only when `psutil` is already importable,
otherwise the banner says so and carries on. All actions
are pinned to a commit SHA. A pull request or branch push run is cancelled by a newer
run for the same ref; the release gate on a tag ref is never cancelled.

## CI

`discover` lists the tools for `manifest`, `container` and `check`, which wait for it; `check` also waits for `wheels`. The other jobs start at once. `release.yml` calls the same workflow as its gate.

### `discover` — the tool list

`.github/scripts/tool_list.py` is the one list of tools, used by `ci.yml` and `release.yml`
(and by `release_tags.py` through its `TOOLS`). A tool is a top-level `crowdsec-<name>`
directory with its own `pyproject.toml`, except `docs/` (the Zensical toolchain). Each tool
must carry `docker/Dockerfile`, `docker/entrypoint.sh`, `docker/smoke-imports.txt` (the
modules the release smoke test imports, comma-separated) and `CHANGELOG.md`; the job fails
when the list is empty, a name breaks the pattern or a file is missing. A new tool then joins
the gate, the build matrix, the release notes and the attestation without a workflow edit.
The result is a JSON list (`["crowdsec-abuse-reporter", "crowdsec-metrics-exporter"]`) that
the `manifest`, `container` and `check` jobs read.

### `wheels` — the one build of the private packages
Builds every `gillbates-*` package of all tools from the commits that the tools' `uv.lock` files record
for the pinned tags in the private `python-libraries` repository, once per architecture (`amd64` on `ubuntu-26.04`, `arm64` on
`ubuntu-26.04-arm`, native runners). `.github/docker/Dockerfile.wheels` runs in `python:3.14-slim`,
the base image of the runtime images, because a wheel built on a CI runner (Ubuntu libc, `linux_x86_64`)
is not valid for the Debian image and arm64 needs its own. The token is the BuildKit secret
`python_libraries_token` (from `RELEASE_TOKEN`). In the same step the shared checker (fetched at the commit `SHARED_CHECKER_COMMIT` of the Dockerfile)
checks the wheels against the locked set, and `private_wheels.py` seals and verifies the artifact. It holds
`wheels/`, `checker/` and `SHA256SUMS` and is uploaded as `wheels-<arch>` (one day). Build dependencies
(`setuptools`, `wheel`, `Cython`, `mypy` for stub generation, and their transitive runtime packages)
are pinned with exact versions and SHA-256 hashes for both `x86_64` and `aarch64` cp314 wheels in
`.github/docker/wheel-build-requirements.txt`, allowlisted in `Dockerfile.wheels.dockerignore`, and
installed with `--require-hashes --only-binary :all: --no-deps` before `pip wheel --no-build-isolation`.
Two tools whose locks disagree on a package fail the job. Consumers verify the artifact on the runner,
then `stage_wheels.py` copies one tool's own wheels into a fresh directory.
### `check` — Ruff + pytest

Two parallel legs. Both install the `default` and `dev` groups of every discovered tool (plus the `gillbates-*` packages of the tools' `[project].dependencies`, installed from the artifact `wheels-amd64`) so ruff
can resolve imports across the whole repository; one runs
`ruff check --output-format=github` followed by `ruff format --check --diff`, the
other runs each tool's full pytest suite from its own directory, one after another in a
single step. Every tool runs even after a failure, and any failed tool fails the step. The abuse
reporter's entrypoint tests use temporary paths and stub commands; see
[Testing](testing.md#entrypoint-validation-tests).

### `container` — Dockerfiles + entrypoints

Matrixed over the tools from `discover`:

- `bash -n <tool>/docker/entrypoint.sh` parses the script without executing it,
  and `shellcheck` lints it. The entrypoints are bash (per their shebang).
- `docker build --check -f <tool>/docker/Dockerfile .` runs BuildKit's own linter,
  which resolves stages, `ARG`/`ENV` references and `COPY --from` targets without
  running a single build step.

!!! note "Why not a full build"
    Images are only built by the Release workflow (or manually from `setup.conf`),
    so without these two cheap checks a broken entrypoint or Dockerfile would
    stay invisible until the release build itself — the one run where a failure is most expensive. A full
    multi-arch build is far too slow for a PR; this is the half that still catches
    a typo.

### `workflows` and `zizmor` — workflow lint

`actionlint` (pinned release, checked against its published sha256) with `shellcheck`
over every inline `run:` block, and `zizmor` for unpinned actions, template injection
and over-broad permissions. `zizmor` reads `.github/zizmor.yml`; every ignore there
carries its reason.

### `source-scan` — committed secrets

Trivy (CLI 0.70.0, installed by `install_trivy.py` against a pinned SHA-256) scans the source tree for secrets; `.github/scripts/trivy_report.py` fails the
job on HIGH/CRITICAL secrets without an unexpired `.trivyignore` entry and verifies that the secret scanner was enabled and received a
non-empty input tree. Trivy's clean JSON report has no per-file scan count, so this
is activation/input evidence rather than proof of every scanned file. Dockerfile
misconfiguration is not scanned because the abuse reporter's image starts as root on
purpose and drops to `app` through `gosu`, which Trivy reports as a HIGH finding.

### `manifest` — single-manifest invariants

Rejects a reintroduced per-tool `requirements.txt` or a committed `BUILD_INFO`,
and checks that `[project].version` is release-shaped
(`X.Y`, `X.Y.Z`, optionally with a `-suffix`). It also rejects a committed
`docs/license.md` and runs the tests of the CI helper scripts in `.github/scripts/`.

!!! warning "Why `requirements.txt` is rejected"
    It would give the manual build in the root `setup.conf` and the tool's own
    `pyproject.toml` two dependency sets to disagree about. The job also rejects a
    reintroduced **root** `pyproject.toml`, since every component owns its
    manifest. `BUILD_INFO` is no longer generated; it stays gitignored and CI rejects a committed copy.

## Documentation deployment

`docs-build.yml` builds the site and publishes it to
<https://gill-bates.github.io/crowdsec-toolbox/>.

### Triggers

| Trigger | Behaviour |
|---|---|
| Push to `main` touching `docs/**`, `zensical.toml`, `LICENSE`, `ci_job_setup.py`, `ci_output.py`, `trivy_report.py`, `.trivyignore` or the workflow | Build, scan, deploy |
| Pull request touching the same paths | Build and scan only, no deploy |
| `workflow_dispatch` | Build, scan; deploy from `main`, or from another branch with the `deploy` input |
| Successful `Release` run for a `v*` tag | Rebuild, scan, deploy, so the site follows what was published |

### Jobs

**`build`** installs the `default` group from `docs/pyproject.toml`, generates `docs/license.md` from the root
`LICENSE`, runs `zensical build --config-file zensical.toml --strict --clean`, then checks every link in the built site
with lychee.

!!! warning "`--strict` is the gate"
    It fails on broken internal links and on a page missing from the `nav`. Add
    every new page to `zensical.toml`.

The link check excludes `img.shields.io` (badges are generated on demand by a
throttling third party, and a 503 says nothing about the documentation),
`x-arf.org` (repeated timeouts), `fonts.gstatic.com` and the site's own Pages URL
(absent on the very first deploy).

**`security-scan`** scans the environment the `build` job froze (uploaded as an
artifact) with the default scanner of the SHA-pinned Trivy action (complete report), and `trivy_report.py` applies the verdict and proves the report
named that file with packages.

!!! note "Why the frozen list rather than the manifest"
    Trivy reports on what a manifest *names*, while Zensical resolves additional
    packages. Scanning only `docs/pyproject.toml` would leave the resolved build
    environment unscanned.

    The frozen file is a scan inventory, not an installation pin: the build job
    resolves the group itself, and Zensical is pinned in `docs/pyproject.toml`.

    The filename must contain "requirement" or Trivy's pip analyzer does not pick
    it up at all.

**`deploy`** needs both `build` and `security-scan`, and only runs for `main` on a
push or manual dispatch. A failing dependency scan blocks the deploy.

### GitHub Pages setup

The `deploy` job uses `actions/deploy-pages`, so the repository's Pages source has
to be set to **GitHub Actions** (Settings → Pages). It requests the `pages: write`
and `id-token: write` permissions for that job only.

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
    With two tools in one repository it could only ever mean one of them, and
    silently picking one would hand the wrong image to anyone who omits the tag.

### The tag is the contract

A `vX.Y.Z` tag releases **both** tools, and the `meta` job requires both
manifests to declare exactly that version. That keeps one git tag mapped to one
reviewable state of the repository.

!!! note "This couples the two version numbers"
    It is the one place where the tools are not fully independent. The tradeoff
    buys a single reviewable release; if they ever need to ship separately, the
    `meta` job is what to split into per-tool tags such as
    `abuse-reporter-v1.1.0`.

### What the release refuses to do

A tag can be pushed from any commit, so `meta`
re-establishes what a tag alone cannot prove, and `gate` runs `ci.yml` on the
tagged commit before the build; nothing is built or published unless it succeeded:

- the run must come from a tag, not a branch — otherwise a manual run could
  republish a version from a different commit and move the `-latest` tags with it
- both `pyproject.toml` versions must equal the tag, or the image would
  misreport its own version through `app/version.py`
- the tagged commit must be **contained in `main`**, so a tag cut from an
  unreviewed commit cannot publish
- `-latest` moves only for a stable release with no newer stable release on
  Docker Hub. An older re-run still republishes its own version tag, but never
  drags `-latest` backwards.

!!! danger "Every Docker Hub listing is fail-closed"
    The newest-release decision and the deletion of older releases read the
    complete tag listing. A 401, 429, 5xx or an unexpected pagination link fails
    the job instead of reading as "no tags", which would otherwise let an old
    re-run move `-latest` or delete the wrong release.

### Build, verify, publish

| Job | Runs | Does |
|---|---|---|
| `meta` | first | Tag, version and `main` checks above |
| `gate` | after `meta`, before the build | `ci.yml` on the tagged commit |
| `registry-snapshot` | after `meta` | Records every digest the existing tags reach (`prune_replaced.py snapshot`); a failure only disables pruning |
| `build` | after the snapshot and a successful gate; tool × architecture, 4 legs | Downloads `wheels-<arch>` of the gate, builds the image from them (named build context `wheels`), smoke-tests, checks the private packages and scans one image, declares its fragment tag `<tool>-<version>-<arch>`, then pushes the scanned image ID and records the one digest the push reports |
| `create-manifest` | when `build` and `gate` succeeded | Checks both tools' indexes with an `imagetools` dry run, writes `<tool>-<version>` for both from the build digests, reads them back, then moves both `<tool>-latest` tags when the release is stable and newest |
| `cleanup-arch-tags` | always | Deletes exactly the declared fragment tags; 404 is fine, any other answer fails the job and blocks the release |
| `cleanup-dockerhub-tags` | when both `-latest` tags moved | Deletes older releases (see below) |
| `release` | when publication and fragment cleanup succeeded and the prune did not fail | Replaces the GitHub Release |
| `prune-replaced` | last, after a published release | Deletes the snapshot digests no tag reaches any more |

`build` runs on **native** runners rather than QEMU, because these images
install apt packages and fetch two GeoLite2 databases, all of which emulate
poorly. Each image is smoke-tested before it can become part of a manifest: the
runtime imports must resolve inside the image and the entrypoint must be present
and executable. The Dockerfile runs `pip check` before it removes pip. A further step runs the verified checker of the artifact against the
recorded image ID in `tree` mode over `site-packages` (read-only mounts, no network, the tool's own expected set): every `gillbates-*` package
must consist of compiled, stripped modules, the re-export `__init__.py` stubs,
`py.typed` and its license files, and must come from the local wheel in
`/tmp/libs-wheels`. A package that ships sources fails the job before the Trivy
scan and the push.

!!! note "What is tested is what ships"
    The `gillbates-*` wheels are built once per run: in the `wheels` job of the gate that
    `release.yml` calls on the tagged commit. The `check` legs install the `amd64` set, and each
    `build` leg downloads the `wheels-<arch>` artifact of the same run, verifies it and passes the staged wheels of its
    tool to the image build as the named context `wheels`. No release step builds or fetches them again, so a
    re-run of the workflow builds a new set, tests it and ships that one. The `check` legs run on the
    runner OS while the image is Debian: the import check in the install step fails the leg when a
    wheel cannot load there.

!!! note "The image scan blocks the release"
    Each recorded image ID is scanned with the default scanner of the SHA-pinned Trivy action
    (complete report, `TRIVY_IGNOREFILE: /dev/null`) before it is pushed. `trivy_report.py` blocks on
    fixable CRITICAL/HIGH findings and only counts unfixed ones; rebuilding on a fresh base image
    usually clears a block, and an accepted exception goes into `.trivyignore` with a reason and an
    `exp:` date (applied and counted by the verdict). The push step refuses a tag that no longer names
    the scanned ID. `trivy_report.py` also fails
    the job when a report is unreadable or covers no OS and Python packages. The
    JSON report is uploaded as an artifact, also after a failed scan.

### Attestation and the manual rescan

After `create-manifest`, job `attest` (matrix over the tools) logs in to Docker Hub and attests
the index digest this run created with `actions/attest` (`push-to-registry`, no storage
record); only that job has the `id-token` and `attestations` scopes. Pruning older release tags
and the GitHub Release wait for every attestation. The tag cleanup only deletes
`<tool>-<version>[-<arch>]` tags and legacy candidates, and `prune_replaced.py` only digests
that were reachable before the run, so the `sha256-<digest>` objects of the attestations stay.

`security.yml` runs on demand only. It resolves each tool's `<tool>-latest` to its
index and platform digests (`release_tags.py resolve-published`), scans every platform by
digest with the pinned trivy-action (`TRIVY_IGNOREFILE: /dev/null`), uploads the complete
report and takes the verdict from `trivy_report.py`. A tool without a complete published
image fails the run; a failed run opens or updates one tracking issue.

### Existing images are replaced

Docker Hub keeps only the newest release:

- **A rebuilt version replaces its image.** `create-manifest` writes
  `<tool>-<version>` from this run's digests whether or not the tag exists, then
  verifies every platform and child digest of the new index.
- **`-latest` follows the newest stable release.** It is copied from the
  verified version index; a prerelease or an older re-run leaves it in place.
- **Older releases are deleted.** Once `<tool>-<version>` and `<tool>-latest`
  carry one digest for **both** tools, `cleanup-dockerhub-tags` deletes every
  older `<tool>-<version>` (stable and prerelease), its `-<arch>` fragments and
  the `<tool>-candidate-<run>` tags of the former promotion pipeline. Other tags
  stay. A prerelease, or a newer release on Docker Hub, deletes nothing.
- **Replaced objects are pruned.** `prune-replaced` deletes every digest from
  the snapshot that no tag reaches any more, such as the previous index of a
  rebuilt version and its platform images. A digest still reachable from any tag
  is never deleted.

The GitHub Release is replaced the same way: every release of the tag, drafts
included, is deleted, a fresh draft gets the combined notes (both changelogs, a
Trivy verdict per tool and architecture, the cloc statistics) and the four Trivy
reports as assets, and it is published only when the asset list matches. It is
marked as the latest GitHub release only when the `-latest` tags moved. A
missing or empty Trivy report stops the notes before a release exists.

### Secrets

Release jobs reference the GitHub Environment `release`. Configure its tag
restrictions and protection rules in GitHub settings. Make the following secrets
available to release jobs as repository or environment secrets.

| Secret | Used for |
|---|---|
| `DOCKERHUB_USERNAME` | Namespace and registry login |
| `DOCKERHUB_TOKEN` | Docker Hub API tag listing, image pushes, and deletion of fragment tags, older release tags and replaced untagged objects; needs the Read, Write and Delete permissions |
| `RELEASE_TOKEN` | Creating the GitHub Release, and read access to the private `Gill-Bates/python-libraries` repository for the `gillbates-*` wheel build in the `wheels` job |

!!! note "Why `RELEASE_TOKEN` and not the default token"
    A release created with `GITHUB_TOKEN` does not emit a `release` event, so no
    other workflow could ever react to a publish. Everything else uses the
    default token.

!!! note "`RELEASE_TOKEN` also reads `python-libraries`"
    Both tools depend on `gillbates-*` packages, git dependencies on the private
    `Gill-Bates/python-libraries` repository. `ci.yml` (the `wheels` job, also when called
    from `release.yml`, which passes the secret explicitly)
    use `RELEASE_TOKEN` for it, only in the `wheels` job, as the BuildKit secret
    `python_libraries_token` of `Dockerfile.wheels`. The test jobs and the image builds
    download the wheels and need no token.
    A fine-grained PAT therefore needs `Contents: read` on `Gill-Bates/python-libraries` in
    addition to its release permissions (add that repository to its repository access); a
    classic PAT with `repo` scope already covers it. Pull requests from forks have no
    access to the secret, so the install step fails there with a "Missing RELEASE_TOKEN
    secret" message. The `wheels` job fails when a pinned tag does not
    build to a compiled, stripped wheel, so every pinned tag must be a Cython release of
    `python-libraries`. Every tag pinned in a tool's `[project].dependencies` must therefore exist in `python-libraries`.

### Cutting a release

1. Set the same version in both `pyproject.toml` files.
2. Merge to `main`.
3. `git tag v1.0.2 && git push --tags`.

`workflow_dispatch` is for re-runs — select the tag as the ref, not a branch.
A re-run replaces that version's images and its GitHub Release.

## The private registry stays manual

The `docker buildx build` commands in the root `setup.conf` still push to
`docker.cirrio.de`, and the tracked Compose files reference that registry. The
release pipeline publishes to Docker Hub instead; the two paths are independent.

See [Docker Deployment](../getting-started/docker.md#building-the-images) for the
manual commands.
