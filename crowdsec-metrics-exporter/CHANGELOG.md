## [1.2.0] - 2026-12-21

- `Changed` **Breaking:** Export the settings as environment variables before starting the tool directly. Docker Compose still loads `settings.env`.
- `Changed` QuestDB downsampling creates new rollup views from the available raw data. Existing views remain available under their old names.
- `Changed` A CrowdSec LAPI that rejects the token with 401 or 403 while alert details are fetched now stops the fetch with the authentication hint instead of silently continuing with the summary alert.
- `Fix` A `QUESTDB_TTL` shorter than one day, such as `12h`, stops startup with an error. It used to switch the QuestDB retention off without a message.
- `Fix` A port of `0` in `INFLUXDB_URL` or `QUESTDB_URL` is rejected instead of silently becoming port 80 or 443.
- `Fix` A line break or NUL character in `INFLUXDB_TOKEN`, `QUESTDB_TOKEN`, `QUESTDB_USERNAME` or `QUESTDB_PASSWORD` stops startup with an error that names the setting.
- `Fix` `RUN_ONCE` counts only when it is exactly `true`, as in the container entrypoint and health check.

<details markdown="1">
<summary>Previous versions...</summary>

## [1.1.0] - 2026-12-17

- `New` After the start banner, a release check shows whether a newer crowdsec-toolbox release exists. It stays silent when offline and never delays or fails the start.
- `Changed` The settings template shrinks from 34 to 22 variables. `CROWDSEC_LAPI_TIMEOUT`, `REQUEST_TIMEOUT`, `CROWDSEC_ALERT_LIMIT` and `EVENTS_SINCE` are derived at runtime from the run interval, the payload size, the LAPI's own pagination and the QuestDB retention (see the configuration page); a leftover value is named in one startup warning and not read.
- `Changed` `INFLUXDB_URL` and `QUESTDB_URL` take an `http(s)://host[:port]` URL that carries scheme and port. A bare host keeps working with `*_PORT` and `*_USE_HTTPS`, which are deprecated and logged. `RUN_EVERY_HOUR` is a deprecated alias of `RUN_INTERVAL`.
- `Changed` `METRICS_BACKEND=influxdb2` requires `INFLUXDB_TOKEN`; an empty token stops startup instead of failing at the first write.
- `Changed` QuestDB writes retry connection errors, HTTP 429 and 5xx (honouring `Retry-After`), and InfluxDB writes are sent in batches of at most 5000 lines.
- `Changed` QuestDB 10 or newer is accepted instead of exactly 10.x.
- `Changed` `HEALTHCHECK_MAX_AGE_SECONDS` is removed: the health limit follows `RUN_INTERVAL` or `RUN_EVERY_HOUR` (at least 900 s), and an old value only logs a warning.
- `Changed` Docker Hub keeps only the newest release: a rebuilt version replaces its image, and older version tags are removed once a newer stable release is out.
- `Fix` A record with a misplaced backslash in a tag value, wrongly typed `meta` or `events` data, or a timestamp outside 1678–2262 is skipped with a warning instead of breaking the whole write batch; the run is rated failed.
- `Fix` An empty `INFLUXDB_URL`, `QUESTDB_URL`, `QUESTDB_TABLE`, `EVENTS_TABLE` or `CROWDSEC_LAPI_CREDENTIALS_PATH` falls back to the default, and URLs with a query, fragment, user info or malformed IPv6 address are rejected at startup.
- `Fix` `local_api_credentials.yaml` is read correctly when it contains nested `url`, `login` or `password` keys or quoted values, and a blank LAPI URL is rejected.
- `Fix` `KEY="value" # note` in `settings.env` is read without quotes and comment, and an event meta value of `null` is no longer exported as `None`.
- `Fix` A heartbeat that cannot be written now fails the run.

<details markdown="1">
<summary>Previous versions...</summary>

## [1.0.3] - 2026-11-20

- `Changed` **Breaking:** Invalid `INFLUXDB_PORT`, `QUESTDB_PORT`, `CROWDSEC_ALERT_LIMIT` or `EVENTS_ENABLED` values now abort startup with a `Config Error` instead of silently falling back to the default. `INFLUXDB_URL` must be a bare host name, like `QUESTDB_URL`.
- `Changed` **Breaking:** `CROWDSEC_LAPI_VERIFY_TLS` is now `CROWDSEC_LAPI_VALIDATE_CERTIFICATE`, matching the abuse reporter; the old name is no longer read. The `INFLUXDB_URL` default is `localhost` instead of a private host.
- `Changed` Log lines now come from the same logger as the abuse reporter: the layout is unchanged, but all control characters (not only line breaks) are escaped, `NO_COLOR` also disables the banner colour, and `httpx`/`urllib3` stay quiet below WARNING.
- `Changed` Quieter INFO log: QuestDB version/dedup checks and `Writing data to QuestDB` move to DEBUG. LAPI requests log their duration and size at DEBUG, and `Retrieved N alerts` shows the elapsed time.
- `Fix` QuestDB rollup readiness is judged against the base-table state before this run's write, so the asynchronous refresh no longer keeps the raw TTL at full length with a warning on every run; NULL symbols in the state table no longer re-insert a state row each run.
- `Fix` QuestDB downsampling publishes `_crowdsec_downsampling` only after the raw TTL is in force and reports a refreshing or failed rollup as `disabled`; `QUESTDB_TTL=0` now removes an existing TTL from the raw table and the rollup view.
- `Fix` `EVENTS_ENABLED` ignores case and surrounding whitespace, and the entrypoint's `EVENTS_SINCE` warning applies the same rule.
- `Fix` The event export validates alert IDs before fetching missing event details, like the alert export.
- `Fix` A non-integer `events_count` in a LAPI alert no longer invalidates the whole write batch; the field is left out for that point and the rest is exported.
- `Security` Error responses from InfluxDB and QuestDB are cut to 300 characters in the log.

## [1.0.2] - 2026-11-19

- `New` QuestDB `low`/`medium`/`high` downsampling keeps 90/30/7 days of raw alerts, then rolls up older data at 1h/1h/6h; effective retention is recorded in `_crowdsec_downsampling`.
- `New` A QuestDB event dashboard adds “Top Endpoints” and “Top Target FQDNs” panels for per-event exports.
- `Changed` **Breaking:** QuestDB 10.x is required. Other or unreadable versions fail before DDL or writes; data from older servers is not migrated.
- `Changed` **Breaking:** `RUN_JITTER` is no longer supported; the entrypoint schedules runs on a fixed interval with automatic jitter capped at 300 seconds.
- `Changed` Incomplete `EVENTS_SINCE` windows now warn when shorter than the interval plus jitter. Logs use single-line UTC formatting, and insecure InfluxDB transport warns without prompting.
- `Fix` QuestDB verifies WAL and the exact UPSERT keys before writing; failed retention or rollup setup keeps the full raw window, and delivered points are never resent.
- `Fix` Alert and event exports now run independently, and full alert responses retry with tenfold limits. Naive timestamps are treated as UTC; malformed IDs, scenarios, events, or timestamps are skipped while valid records still export and incomplete runs exit nonzero.
- `Fix` Invalid TLS booleans, timeouts, and colliding event/alert table names now fail configuration. Dashboard table selectors exclude rollups and internal tables.
- `Security` The exporter container now starts as uid `10001` with all capabilities dropped.
- `Security` InfluxDB writes no longer send a TLS self-test request to a third-party service; the exporter contacts only configured endpoints.

## [1.0.1] - 2026-09-25

- ``New`` Grafana dashboard: added chart overviews ("Alerts by Host", "Scenarios by Host", "Top 15 Networks / ASN") above the existing detail tables for a quicker at-a-glance read.
- ``Fix`` Guarded against a potential invalid Line Protocol payload if a data point were ever written without tags (not currently reachable, since every point always has at least one tag).

## [1.0.0] - 2026-09-24
- Project initialization
</details>
