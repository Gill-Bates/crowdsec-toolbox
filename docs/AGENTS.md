<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-23 | Updated: 2026-11-18 -->

# docs

## Purpose
Sources of the central CrowdSec Toolbox **user documentation**, built with Zensical
and deployed to GitHub Pages
(https://gill-bates.github.io/crowdsec-toolbox/). The readers install, configure and
operate the tools; they do not change the code. Write for them: tasks, settings and
symptoms, not internal design, class or function names, tests or pipelines. This is
the one place in the repository where the two otherwise independent tools are
documented together: shared concerns (metrics backends, health checks, security,
dashboards) live in `reference/`, while per-tool behaviour stays in `abuse-reporter/` and
`metrics-exporter/`.

Zensical runs from the repository root: `docs_dir = "docs"` and the site is
written to `site/` there.

## Key Files
| File | Description |
|------|-------------|
| `../zensical.toml` | Zensical config: site metadata, light/dark palette (custom teal/indigo colours from `extra.css`), navigation, plugins and Markdown extensions; built with `--strict --clean` in CI |
| `index.md` | Landing page: what the toolbox is, per-tool cards, the at-a-glance comparison table, quick start |
| `troubleshooting.md` | Symptom-driven fixes across both tools, grouped by subsystem (container start, LAPI, DNS, mail, backends, Grafana, GeoIP) |
| `stylesheets/extra.css` | Theme tokens (`--cst-*` per colour scheme mapped onto Material's variables), landing-page hero, card and flow grids; the logo light/dark switch is done in `index.md` markup |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `getting-started/` | Shared prerequisites and LAPI credentials, host installation, Docker deployment |
| `abuse-reporter/` | Per-tool pages: overview, configuration, delivery guarantees, GeoIP |
| `metrics-exporter/` | Per-tool pages: overview, configuration, per-event export |
| `reference/` | Cross-tool reference: metrics backends, Grafana dashboards, health checks, security model |
| `development/` | Maintainer pages (setup, testing, build pipelines, design system). Excluded from the site through `exclude_docs`; do not link to them from user pages |

## For AI Agents

### Working In This Directory
- Keep architecture, test and pipeline content out of the user pages; it belongs in the
  `AGENTS.md` files or in `development/`.
- Every new page must be added to the `nav` in `../zensical.toml`; the strict build fails on
  broken links and on a page missing from the nav.
- `docs/license.md` is generated in CI from the root `LICENSE`; do not create or
  commit it by hand. The tools' own
  `CHANGELOG.md` files are not part of the site, and there is no root changelog.
- Documentation is in **English**, including the pages describing German
  user-facing strings. Do not translate the quoted strings themselves.
- Never include real secrets, tokens or hostnames in examples. The registry
  `docker.cirrio.de` and the deployment paths from `setup.conf` are already
  public in the repo and may be shown as-is.
- Content must stay traceable to the code or the operator READMEs. The tools'
  `app/config.py` files are authoritative for configuration variables — the
  `settings.env.example` templates have known drift (see
  `../crowdsec-abuse-reporter/docker/AGENTS.md`).
- Keep the precedence difference between the two tools intact wherever settings
  loading is described: the abuse reporter loads `settings.env` with
  `override=False` (environment wins), the exporter with `override=True` (file
  wins).
- Invariants that must not be softened into "best practice" advice: the
  at-most-once claim protocol, the never-retry rule for `unknown_send_state`,
  the no-Docker-socket rule, and that a QuestDB upsert key must be a tag column.

### Testing Requirements
```bash
pip install --group docs/pyproject.toml:default   # needs pip >= 25.1
zensical build --config-file zensical.toml --strict --clean  # what CI runs
zensical serve --config-file zensical.toml                    # live preview
```
CI also runs a lychee link check over the built site and a Trivy scan of the
frozen docs environment; see `.github/workflows/docs-build.yml`. The site is
deployed from `main` and rebuilt after a successful release; a failed weekly
run opens a tracking issue.

### Common Patterns
- Task-oriented Markdown with fenced shell examples, Material admonitions
  (`!!! note` / `!!! warning` / `!!! danger`), `=== "Tab"` blocks for per-tool
  variants, and "Next steps" links at the end of guides.
- Configuration is documented as tables of variable / default / description.
- `!!! danger` is reserved for things that cause data loss, duplicate abuse
  reports, or a privilege-escalation path — not for ordinary misconfiguration.

## Dependencies

### Internal
- Root `LICENSE`, `README.md`, this directory's own `pyproject.toml` (`default`
  dependency group; there is no root manifest),
  `.github/workflows/docs-build.yml`, `.github/img/` logos
- Both tools' `README.md`, `AGENTS.md` and `docker/AGENTS.md` files are the
  upstream sources for most of this content

### External
- Zensical (pinned in the `default` group of `pyproject.toml`), GitHub Pages,
  lychee, Trivy

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->
