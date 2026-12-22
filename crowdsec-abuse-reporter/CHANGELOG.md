## [Unreleased]

- `Changed` **Breaking:** An existing `metrics-outbox.db` is rejected and not migrated. Before the first start, stop the reporter and delete `metrics-outbox.db` with its `-wal` and `-shm` files. Metrics points still waiting in it are lost. Keep `abuse_alerts.db`.

## [1.2.0] - 2026-12-21

- `Changed` **Breaking:** Export the settings as environment variables before starting the reporter directly. `SETTINGS_PATH` is removed. Docker Compose still loads `settings.env`.
- `Changed` QuestDB downsampling creates new rollup views from the available raw data. Existing views remain available under their old names.
- `Changed` A CrowdSec LAPI that rejects the token with 401 or 403 while alert details are fetched now stops the fetch with the authentication hint instead of silently continuing with the summary alert.
- `Changed` A SMTP server certificate that fails verification is reported at once and not retried. A temporary DNS failure or an unreachable network is retried.

<details markdown="1">
<summary>Previous versions...</summary>


## [1.1.0] - 2026-12-17

- `New` `AUTOWHITELIST` (on by default) whitelists the ASN of the host's own public IP and re-checks it at an interval derived from the run interval, so the host never reports itself.
- `New` `WHITELISTED_NETWORKS` lists own IP addresses and CIDR ranges that are never reported; an invalid entry stops startup.
- `New` After the start banner, a release check shows whether a newer crowdsec-toolbox release exists. It stays silent when offline and never delays or fails the start.
- `Changed` **Breaking:** SMTP always uses STARTTLS and the server must present a certificate (self-signed works with `SMTP_VALIDATE_CERTIFICATE=false`); `SMTP_USE_TLS` is removed. Permanent SMTP errors are no longer retried.
- `Changed` A run handles every alert that passes the filters; `MAX_ALERTS_PER_RUN` is removed.
- `Changed` Timeouts, retries, heartbeats, the metrics spool limits and the health limits are built in; the health limits follow `RUN_INTERVAL` or `RUN_EVERY_HOUR`. `PUBLIC_IP_TIMEOUT`, `ABUSIX_TIMEOUT`, `ABUSIX_DNS_LIFETIME`, `REQUEST_TIMEOUT`, `METRICS_WRITE_RETRIES`, `METRICS_RETRY_BACKOFF`, `METRICS_OUTBOX_MAX_ROWS`, `METRICS_OUTBOX_MAX_AGE_DAYS`, `HEALTHCHECK_MAX_AGE_SECONDS`, `API_HEARTBEAT_MAX_AGE_SECONDS`, `METRICS_HEARTBEAT_MAX_AGE_SECONDS`, `API_HEARTBEAT_INTERVAL` and `METRICS_INTERVAL` are removed; old values are ignored.
- `Changed` Tuning settings are derived at runtime instead of configured; old values are ignored with one warning each. `CROWDSEC_LAPI_TIMEOUT` follows the measured LAPI round trip, `CROWDSEC_DETAIL_LIMIT` the run interval and that round trip, `CROWDSEC_FETCH_ALERT_DETAILS` is always on, `SLEEP_BETWEEN_MAILS`, `MAIL_CHUNK_SIZE` and `SLEEP_BETWEEN_CHUNKS` become adaptive send pacing (SMTP latency, refusals, run budget), `AUTOWHITELIST_INTERVAL` follows the run interval, `PENDING_REAP_MINUTES` the worst-case duration of one send, and `PUBLIC_IP_DETECTION` is always on with the local address as fallback. `DB_RETENTION_DAYS` is optional and defaults to the `QUESTDB_TTL` with QuestDB, otherwise 365.
- `Changed` `INFLUXDB_URL` and `QUESTDB_URL` accept `scheme://host:port`, which replaces `INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `QUESTDB_PORT` and `QUESTDB_USE_HTTPS`; a leftover value still fills what the URL leaves open and warns.
- `Changed` The public IP of the reporting identity is detected through several HTTPS and DNS services and uses IPv6 when there is no IPv4.
- `Changed` QuestDB, InfluxDB and LAPI alert-detail requests retry transient errors, including HTTP 429 and 5xx with `Retry-After`; alert details are used only when their events are complete.
- `Changed` QuestDB 10 or newer is accepted instead of exactly 10.x.
- `Changed` Docker Hub keeps only the newest release: a rebuilt version replaces its image, and older version tags are removed once a newer stable release is out.
- `Fix` Reports of different alerts with the same tags and time no longer overwrite each other in InfluxDB and QuestDB.
- `Fix` `local_api_credentials.yaml` is read correctly when it contains nested `url`, `login` or `password` keys or quoted values, and a blank LAPI URL is rejected.
- `Security` Credentials embedded in a URL (`https://user:secret@host/path`) in report fields are masked in the mail text and the X-ARF evidence.

## [1.0.3] - 2026-11-20

- `New` `QUESTDB_DOWNSAMPLING=low|medium|high` (off by default) adds a QuestDB rollup of the report table with the same profiles as the metrics exporter; the rollup keeps `host`, `country`, `scenario` and `status` and aggregates counts and processing time.
- `Changed` **Breaking:** X-ARF reports now follow XARF v4.2.0: reporter and sender carry a `domain`, CrowdSec data travels as a base64 evidence item, and scenarios map to valid category/type pairs. Brute-force reports without a known source port and unmapped scenarios are filed as `reputation/threat_intelligence`.
- `Changed` **Breaking:** Report mails use the XARF e-mail layout (`multipart/report` with a feedback-report part and an `xarf.json` attachment instead of `abuse-report.xarf`); the text body is wrapped to 76 columns.
- `Changed` Abuse contacts that the mail sender would reject are now skipped as "No contact found" before claiming and sending, instead of failing at SMTP; the alert is looked up again next run.
- `Changed` The first start of this version drops two redundant SQLite indexes once; stored reports are unchanged.
- `Changed` **Breaking:** `CROWDSEC_LAPI_VERIFY_TLS` is now `CROWDSEC_LAPI_VALIDATE_CERTIFICATE` and `SMTP_VERIFY_SSL` is now `SMTP_VALIDATE_CERTIFICATE`, matching the `*_VALIDATE_CERTIFICATE` names of the metrics backends; the old names are no longer read.
- `Changed` QuestDB dedup verification now requires the table DDL to show `DEDUP UPSERT KEYS`; a table whose DDL cannot be read blocks the write instead of passing on the key check alone.
- `Changed` Report mails use the subject `XARF Abuse Report - <type> from <ip> (<scenario>)` and a `Date` header with an explicit `+0000` offset; a report whose source is not a valid IP address is recorded as failed instead of being sent.
- `Changed` Quieter INFO log: the static feature block becomes one `Settings:` line, and per-mail details, GeoIP/QuestDB checks, the whitelist table, the sent-mail list and the LAPI heartbeat move to DEBUG; all `print_*` helpers now honour `LOG_LEVEL`. SMTP TLS without certificate verification warns once per run, and error paths log at ERROR/WARNING. LAPI requests log their duration and size at DEBUG, and `Retrieved N alerts` shows the elapsed time.
- `Fix` QuestDB rollup readiness is judged against the base-table state before this run's write, so the asynchronous refresh no longer keeps the raw TTL at full length with a warning on every run; a lag persisting over five runs warns, and NULL symbols in the state table no longer re-insert a state row each run.
- `Fix` The entrypoint's chown warning now names the affected paths, and the container exits `1` with a clear error when `/data` or the database file is not writable by the app user.
- `Fix` A failed flush of spooled metrics at startup now fails the run (exit `1`) even when there are no new alerts to report.
- `Fix` The run summary counts only reports that actually failed as `failed`.
- `Fix` An alert without a usable `start_at` or `created_at`, or with X-ARF evidence above the 5 MiB item limit, is now recorded as failed instead of being mailed with an invented incident time or an invalid attachment.
- `Fix` A locked database gives up after five seconds, and a connection whose setup failed is no longer reused.
- `Fix` X-ARF scenario classification matches whole name tokens instead of substrings: `http-wordpress-*` is no longer reported as service `rdp`, `*-sqli-probing` maps to `sql_injection`, `*-xss-probing` and `*-path-traversal-probing` to a web vulnerability scan, and `rce`/`c2` no longer match inside words such as `resource`.
- `Fix` The `From` header is built from a proper address object, so a `SENDER_NAME` with non-ASCII characters, commas or parentheses yields one valid sender address.
- `Fix` Alerts whose source IP is only present in the alert context or event meta are now reported instead of failing on every run.
- `Security` Folded (multi-line) `Authorization`, `Cookie` and similar header values are now redacted completely in mail text and X-ARF evidence.
- `Security` `SMTP_SENDER` must be a plain e-mail address; anything else (empty, `Name <addr>`, no domain) stops startup instead of producing invalid X-ARF reports.
- `Security` Control characters in log messages (ESC, tab, Unicode line separators) are escaped, so untrusted values cannot forge log lines or terminal output.

## [1.0.2] - 2026-11-19

- `New` Container health checks now monitor helper loops and successful metrics snapshots. A dead loop stops the container for restart, while service outages only mark it unhealthy.
- `Changed` **Breaking:** QuestDB 10.x is required for report metrics. Older servers fail before mail or metric writes, and their stored data is not migrated.
- `Changed` **Breaking:** `RUN_JITTER` is no longer supported; scheduling uses a fixed interval with automatic jitter capped at 300 seconds.
- `Changed` Python and entrypoint logs now use a consistent single-line UTC format. Compose uses `unless-stopped`; run one-shot jobs with `docker compose run --rm -e RUN_ONCE=true crowdsec-abuse-reporter`.
- `Changed` Image rebuilds fetch the current GeoLite2 City and ASN databases from P3TERX, so identical commits can use different database releases.
- `Fix` Healthcheck limits now follow configured intervals and jitter; leading-zero values are decimal, and oversized settings fail startup.
- `Fix` Full LAPI responses retry with tenfold limits; if completeness remains unproven, usable reports still process and the run exits nonzero. Malformed decisions are skipped.
- `Fix` Outbox saturation, dropped points, or simultaneous spool/backend failures now fail the run; delivered points are not resent when post-write TTL setup fails.
- `Fix` Invalid whitelist entries stop startup; local GeoIP ASN is checked when CrowdSec has none, and reports are still sent if both sources lack an ASN. Expired negative-cache entries become misses even when database cleanup is disabled.
- `Security` Permanent tombstones keep expired sent and `unknown_send_state` reports unclaimable after retention cleanup; ambiguous SMTP outcomes are never retried.
- `Security` Sensitive `Name: value` headers are masked in report emails and X-ARF attachments.

## [1.0.1] - 2026-09-25

- ``New`` Grafana dashboard: added `scenario` and `country` filter variables, now available on every panel like on the metrics-exporter dashboard.
- ``Fix`` Grafana dashboard: "Success rate" and "Total reports" no longer count `METRICS_ONLY` observation snapshots as delivery attempts, so both KPIs reflect actual send outcomes.
- ``Fix`` Grafana dashboard: the "Alert" column in the report detail table no longer renders the alert ID as a compressed value (e.g. "6.43 K").
- ``Fix`` Grafana dashboard: removed the "Top abuse recipients" panel, whose data was unreliable, and cleaned up the layout.

## [1.0.0] - 2026-09-24
- Project initialization
</details>
