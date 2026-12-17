<!-- Parent: ../AGENTS.md -->
<!-- Generated: 2026-11-18 | Updated: 2026-11-18 -->

# tests

## Purpose
Plain pytest functions over the exporter's logic. No network, no backend,
no CrowdSec instance; QuestDB is an in-memory fake behind `httpx2.MockTransport`.

## Key Files
| File | Description |
|------|-------------|
| `conftest.py` | Removes the exporter's environment variables before `app.config` is first imported (it reads them at import time and exits on invalid values); shared fixtures `isolated_main` (stubs `main`'s process wiring) and `sent_payloads` (captures `main._send`) |
| `test_config.py` | 55 tests: `settings.env` line parser and loader precedence, blank path and table settings fall back to defaults, the influxdb2 token requirement (fresh-process import), strict boolean and QuestDB table-name validation, bare-host validation, URL endpoint derivation with the bare-host fallback, removed-setting warnings |
| `test_derived.py` | Bounds and adaptation direction of the derived timeouts and event window; the timeout-ladder retry of the LAPI fetch |
| `test_crowdsec.py` | 20 tests: LAPI fetch behavior, retry logging, the fetch ceiling and the incomplete-fetch policy for missing event details (the completeness rules are tested in the package), with `main()` exit codes |
| `test_entrypoint.py` | 35 tests: `docker/entrypoint.sh` run through bash with a stub `python` and a patched copy (private state dir): `RUN_EVERY_HOUR`/`RUN_INTERVAL` leading zeros read as decimal, automatic jitter (`min(interval / 10, 300)`, start offset, next-run bounds, skipped slots of an overrunning run, `sleep` is stubbed), validation messages and exit code `1`, oversized values (above 8760 hours or 31536000 seconds) rejected and the maximum accepted, `RUN_ONCE` heartbeat and exit-code propagation |
| `test_line_protocol.py` | 73 tests: InfluxDB line-protocol escaping, a null event meta value stays empty, unrepresentable backslashes skipped, control-character replacement, non-integer `events_count` dropped, timestamp handling, malformed event and scenario handling, invalid coordinates, record ids, transport warnings, the InfluxDB write against an in-memory `httpx2.MockTransport` (status, TLS, error mapping), and the invariant that every dedup key is a **tag** column |
| `test_questdb.py` | 48 tests: the dedup and version gates before the first write, verified keys/mode/WAL, retries (also of the write) and polling, failed TTL/downsampling retention, and independent alert and event passes |

## For AI Agents

### Working In This Directory
- Run from the tool directory: `cd crowdsec-metrics-exporter && python -m pytest`
  (`pythonpath = ["."]` makes `app` and `main` importable).
- Do not re-import `app.config` with changed environment variables; test the
  helper functions directly or patch module attributes.
- Tests assert contracts (escaping, validation, dedup keys), not implementation
  details. Keep them offline.
