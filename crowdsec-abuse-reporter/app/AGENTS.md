<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-09-18 | Updated: 2026-11-19 -->

# app

## Purpose
The complete application package. A run flows in one direction:
`main` orchestrates → `crowdsec` fetches decisions → `geoip` + `abusix` enrich
and resolve the abuse contact → `reportbody` renders the mail body and X-ARF
JSON → `abuse` delivers it over SMTP → `database` records the outcome.
With metrics enabled, `metrics` exports the finalized report outcome.
`config`, `logger`, `banner` and `version` are cross-cutting support modules.

## Key Files
| File | Description |
|------|-------------|
| `__init__.py` | Package marker only |
| `main.py` | Orchestrator: fetch, filter, subnet-dedup, claim, send, finalize, summary, exit code; `GracefulInterruptHandler` binds the SIGINT/SIGTERM flag of `gillbates-shutdown-handler` to the log line |
| `crowdsec.py` | Binds `gillbates-crowdsec-lapi-client` to the settings (`_build_lapi_client()`, `_fetch_lapi_alerts()`: an incomplete fetch warns and continues with the partial alerts, failed details keep the summary alert, `check_lapi_health()` logs in only), decision derivation (one decision per non-CAPI ban), context extraction, reporting-identity IP via `gillbates-public-ip` (`get_node_ip()`) |
| `abusix.py` | Abuse-contact lookup via the Abusix DNS contact DB, backed by the SQLite contact cache |
| `abuse.py` | Thin adapter over the external `gillbates-smtp-client` package (connection, TLS/AUTH, retry and error classification, recipient validation, MIME skeleton): binds it to the SMTP settings and log helpers and adds the XARF parts (multipart/report with feedback-report and `xarf.json` per the XARF e-mail transport guide) |
| `reportbody.py` | Human-readable mail body (wrapped to 76 columns) and X-ARF v4.2.0 JSON (category/type mapping, evidence items), incl. secret redaction of context |
| `database.py` | SQLite schema, `gillbates-sqlite-toolkit` connection (strict private-file policy, WAL, `synchronous=NORMAL`), the claim/finalize idempotency protocol, permanent `abuse_alert_tombstones`, contact cache, reaper, retention; imports the former in-database `metrics_outbox` rows once into the new spool (`outbox.import_legacy_points()`) |
| `outbox.py` | Durable spool for metrics points not yet accepted by the backend: binds the record queue of `gillbates-tsdb-sqlite` to `metrics-outbox.db` next to the main database (`spool_metric_points()`, `load_metric_points()`, `ack_metric_points()`, `prune_metric_outbox()`, `close_outbox()` registered at exit); raises `OutboxError` when the spool is unreadable |
| `metrics.py` | Optional InfluxDB or QuestDB export of report outcomes; the InfluxDB write and the line-protocol escaping come from `gillbates-influxdb-client` (`send_to_influxdb()` with the package's default retry policy, a backslash line protocol cannot store becomes `/`), the QuestDB `/write` (`send_to_questdb()`, three retries) goes through `gillbates-questdb-client`; gates every QuestDB write on a version check (10 or newer, `ensure_questdb_version()`) and verified dedup (`ensure_questdb_table()`, `DEDUP_KEYS`) and applies retention after it (`apply_questdb_retention()`, optional `QUESTDB_DOWNSAMPLING` rollup `ROLLUP`, implemented by the external `gillbates-questdb-client` package); `flush_points()` is the durable path via the outbox of `outbox.py` |
| `geoip.py` | Thin adapter over the external `gillbates-geoip` package (download, verification, readers, LRU lookups): binds it to `GEOIP_DIR`, the app's log helpers and resolver, and keeps `lookup`, `lookup_asn_providers`, `ensure_geoip_databases`, `GeoInfo`, `GeoIPUnavailableError` |
| `autowhitelist.py` | `AUTOWHITELIST`: detects the own public IPs with `gillbates-public-ip`, resolves their ASN through `geoip.lookup` and exposes it via `auto_whitelisted_asns()`; `main._effective_whitelisted_asn()` unions it with `WHITELISTED_ASN`. First detection in `detect_own_asns()`, re-check after the derived interval (`autowhitelist_interval()`) on access; a failure keeps the last entry and never aborts |
| `dns_utils.py` | Resolver selection and bounded hostname resolution shared by geoip/abusix |
| `adaptive.py` | Pure derivation of the former tuning settings from observed facts, each clamped to safety bounds: LAPI timeout and detail cap (`lapi_timeout()`, `detail_limit()`), `MailPacer` (send latency, server pushback, run budget), pending-reap age, retention fallback, backend endpoint from a URL (`parse_endpoint()`); must not import `config` |
| `config.py` | Reads and validates process environment settings at import |
| `logger.py` | Binds the external `gillbates-logging` package to the `crowdsec_abuse` source: tagged console output (`print_*`) plus `setup_logging()` for stdlib `logger.*` records |
| `heartbeat.py` | `python -m app.heartbeat` — LAPI liveness probe that refreshes `/data/api_heartbeat` |
| `banner.py` | ASCII startup banner, followed by the release notice from `gillbates_logging` |
| `version.py` | Reads `APP_VERSION` (build arg), falls back to the version in this tool's `pyproject.toml`, then `dev` |

## Subdirectories
None.

## For AI Agents

### Working In This Directory
- `config.py` is import-time: it reads the process environment and calls `_fail_clean()`
  (SystemExit 1) on invalid configuration. Importing any module that pulls in
  `config` therefore needs a valid environment — tests patch module attributes
  rather than re-importing.
- Two logging styles coexist on purpose. `print_*` helpers in `logger.py` are
  user-facing console output; `logging.getLogger(__name__)` is used inside
  `crowdsec.py`, `geoip.py` and `reportbody.py` for API/debug traces.
  `setup_logging()` routes both through the same tagged format.
- `logger.split_recipients` imports from `app.abuse` lazily — `abuse` imports
  `logger`, so a module-level import would be circular. Keep it lazy.
- `database.py` holds one connection per thread in `threading.local()` with
  lazy schema init. Do not introduce a module-level shared connection and do not
  hold long write transactions.
- The `gillbates-geoip` package downloads only from the hosts in its `allowed_hosts`
  (default: the P3TERX mirror hosts), validating scheme and host before **every**
  request including each redirect hop. That is an SSRF/egress guard — do not widen
  `allowed_hosts` in `geoip.py` or relax the check.
- `metrics.DEDUP_KEYS` makes repeated *writes* idempotent in QuestDB (InfluxDB
  does it inherently). It is **not** a substitute for the claim protocol in
  `database.py`: storage dedup cannot gate an outbound mail, since that
  decision precedes the write and needs an atomic compare-and-set. Every key
  except the designated `timestamp` must be a tag column of
  `format_report_line()`; QuestDB rejects a field key used for deduplication.
- That idempotency is also what the metrics outbox (`outbox.py`, file `metrics-outbox.db`) relies on.
  `metrics.flush_points()` attempts to spool points before network access and
  deletes spooled rows only after the backend acknowledges their batch. If the
  spool write fails, it tries one direct write; if that fails too, the points
  are lost. Pending rows are read in bounded batches, and a failed batch is
  retried as a whole because its timestamp is part of the line and dedup keys.
  Do not add per-point success tracking or bypass a successful spool.
- A deferred batch is a **warning**, not a failed run: nothing is lost, and
  failing would withhold the heartbeat and eventually flip the container
  unhealthy for a recoverable condition. Only a spool at ≥90% of
  its row bound (`outbox_limits()`) sets `stats.metrics_errors` (exit 1), because the
  remaining capacity is small and a new batch may exceed the bound. Reaching
  that threshold does not itself mean points were lost. Points actually dropped
  by pruning are lost: `flush_points()` raises `MetricsPrunedError` (a
  `MetricsLostError`) after flushing the rest, and `main` counts one metrics error.
- QuestDB 10 or newer is required (the package's minimum major), with no fallback for older
  servers. `ensure_questdb_version()` (from `gillbates-questdb-client`)
  reads `SELECT build()` and caches the verdict per process. `main._run()` calls
  it right after the banner when `METRICS_BACKEND=questdb`, so a mismatch, an
  unreachable server or an unparsable answer exits `1` before mail, SQLite or the
  outbox is touched; `write_points()` repeats it and raises `MetricsGateError`
  before writing. `flush_points()` keeps pending rows in its outbox. It never runs
  for `influxdb2` or `none`.
- QuestDB dedup is a hard precondition: `write_points()` runs
  `ensure_questdb_table()` (from `gillbates-questdb-client`) before the
  first write of the table per process and raises `MetricsGateError` without
  writing when it fails. `flush_points()` then keeps every outbox row and the run
  exits `1` at once through `stats.metrics_errors`; this is deliberately not an
  outage (warning, exit `0`) and not a `MetricsLostError`, since nothing is lost.
  `write_points()` returns a `WriteStatus`: `WRITTEN_TTL_FAILED` is truthy (rows
  are delivered and deleted, never resent) and surfaces as `MetricsTtlError` /
  exit `1`. Keep "data written" and "database configured" apart. The gate's SQL
  facts rest on QuestDB's documentation and the test fake, not a live server.
- `METRICS_ONLY` snapshots stay on the bare `write_points()` path on purpose
  (no spool: they run every 60 seconds and the next snapshot
  supersedes them), but they pass the same gate; a gate or TTL failure exits `1`.
- Untrusted input reaches mail headers and report bodies. `_validate_email()`
  and `sanitize_header_value()` in `main.py`, and `_is_sensitive_key()` /
  `_redact_context_value()` in `reportbody.py`, are security controls, not
  cosmetics.

### Testing Requirements
```bash
cd crowdsec-abuse-reporter && python -m pytest
```
`test_hardening.py` covers most app modules. `metrics.py` is covered in
`test_metrics.py`, `main.py` mainly in `test_main.py`, and `banner.py` in
`test_banner.py` (which also covers the release notice wiring); `version.py` has no dedicated test. `config.py` is covered by
the surrounding configuration tests, including `normalize_asn`; `geoip.py` is only the adapter, checked by one
test in `GeoipBindingTest`, while download, verification and lookup are covered by the
`gillbates-geoip` package suite. A behavioural change to the claim/finalize protocol,
the reaper, or report rendering needs a matching test
there.

### Common Patterns
- Extraction helpers cover known alternate shapes from CrowdSec: missing or
  non-dict source/context values fall back, and malformed decision-list items
  are skipped. Keep fallback claims tied to shapes the code handles.
- Returning `"unknown"` is the documented "cannot determine" sentinel.
- `_limit_value()` bounds only the strings, lists and dictionaries passed to it
  (`MAX_FIELD_LENGTH`, `MAX_LIST_ITEMS`, `MAX_DICT_ITEMS`). Apply it explicitly
  to untrusted free-form values before rendering them.
- The LRU lookup caches live in `gillbates-geoip` and are cleared there when a DB file is replaced.

## Dependencies

### Internal
- `../tests/` — the hardening suite imports every module in this package
- `../docker/entrypoint.sh` — invokes `run.py` and `python -m app.heartbeat`
- `../run.py` — thin shim over `app.main:main`

### External
- `gillbates-crowdsec-lapi-client` (`crowdsec.py`; brings `httpx2`), `gillbates-influxdb-client` (`metrics.py`),
  `gillbates-questdb-client` (`config.py`, `metrics.py`), `gillbates-logging` (`banner.py`, `logger.py`),
  `gillbates-geoip` (`geoip.py`), `gillbates-github-release-checker` (`version.py`),
  `gillbates-public-ip` (`autowhitelist.py`, `crowdsec.py`), `gillbates-shutdown-handler` (`main.py`),
  `gillbates-smtp-client` (`abuse.py`, `config.py`, `main.py`), `gillbates-sqlite-toolkit` (`database.py`, `outbox.py`),
  `gillbates-tsdb-sqlite` (`outbox.py`), `dnspython` / `dns.resolver` (`abusix.py`, `dns_utils.py`),
  stdlib `sqlite3` and `email.message` / `email.mime.base` (X-ARF parts in `abuse.py`; `smtplib` lives in `gillbates-smtp-client`).

<!-- MANUAL: Any manually added notes below this line are preserved on regeneration -->

- **Log layout.** `logger.py` renders `<UTC time> | LEVEL | <source> | message` on a single line (see `docs/reference/log-format.md`); WARNING and above go to stderr, colour only on a TTY with `NO_COLOR` unset. Do not add emoji or multi-line output.

### Code shared with the exporter
`banner.py` (`print_banner`), the QuestDB downsampling constants in `config.py`, `_format_lapi_auth_hint` and the bindings `ensure_questdb_table` and `_execute_retention` are deliberate copies of the sibling tool's code, never imports. The QuestDB client (`/exec` retries, dedup gate, version check, TTL, rollup retention) is no longer copied: it comes from the external `gillbates-questdb-client` package and `app/metrics.py` only binds it to the tool's settings and log helpers. Change one copy only together with the other: `.github/scripts/test_shared_code.py` compares them by AST and fails on drift.
