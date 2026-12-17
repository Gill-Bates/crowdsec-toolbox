# Metrics Exporter Configuration

Configuration is read from `settings.env` when present. Environment variables are
also supported.

!!! warning "Precedence: the file wins"
    `app.config` loads `settings.env` at import time with `override=True`, so
    values in the file override an existing environment variable. This is the
    opposite of the [abuse reporter](../abuse-reporter/configuration.md).

## CrowdSec LAPI

| Variable | Default | Description |
|---|---|---|
| `CROWDSEC_LAPI_URL` | falls back to the credentials file, then `http://127.0.0.1:8080` | LAPI base URL |
| `CROWDSEC_LAPI_MACHINE_ID` | — | Watcher machine ID (`login` in CrowdSec's credentials file) |
| `CROWDSEC_LAPI_PASSWORD` | — | Watcher password; plaintext, and rejected if it contains CR, LF or NUL |
| `CROWDSEC_LAPI_CREDENTIALS_PATH` | `/etc/crowdsec/local_api_credentials.yaml` | Fallback credentials file for direct host runs |
| `CROWDSEC_LAPI_VALIDATE_CERTIFICATE` | `true` | Verify the LAPI TLS certificate |

Request timeouts and the alert fetch limit are not settings; see [Derived values](#derived-values).

## General

| Variable | Default | Description |
|---|---|---|
| `METRICS_BACKEND` | `influxdb2` | `influxdb2` or `questdb`; any other value aborts at startup |
| `HOSTNAME_OVERRIDE` | system hostname | Overrides the source host name. InfluxDB uses it as the measurement, QuestDB as the `host` tag. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`; any other value aborts at startup |

Under Docker the host name is read from the host's `/etc/hostname`, mounted
read-only at `/run/host/hostname`. `HOSTNAME_OVERRIDE` takes precedence.

An invalid integer or `true`/`false` value aborts startup with a `Config Error`
line (exit `1`) instead of falling back to the default.

## InfluxDB 2.x

Used when `METRICS_BACKEND=influxdb2`.

| Variable | Default | Description |
|---|---|---|
| `INFLUXDB_URL` | `localhost` | `http://` or `https://` URL with an optional port, such as `https://iflx.example.com`; the port defaults to 443 (`https`) or 80 (`http`). A path, query or credentials abort with a `Config Error`. Always set it |
| `INFLUXDB_VALIDATE_CERTIFICATE` | `true` | Validate the TLS certificate |
| `INFLUXDB_ORGANIZATION` | `myOrg` | InfluxDB organization |
| `INFLUXDB_BUCKET` | `crowdsec` | Bucket to write points to |
| `INFLUXDB_TOKEN` | — | API token — required, stored in plaintext |

!!! warning "Insecure transport only warns"
    An `http://` `INFLUXDB_URL` and `INFLUXDB_VALIDATE_CERTIFICATE=false` log a
    warning on every run and do not stop it. The exporter contacts no third
    party and never prompts; a TLS handshake the server rejects fails the write
    and exits `1`.

## QuestDB

Used when `METRICS_BACKEND=questdb`. **QuestDB 10 or newer** is required: the
exporter checks `SELECT build()` before any write and exits `1` for an older
version or when the version cannot be read. Data from older servers is not
migrated.

| Variable | Default | Description |
|---|---|---|
| `QUESTDB_URL` | `localhost` | `http://` or `https://` URL with an optional port, such as `http://questdb.example.com:9000`; the port defaults to 443 (`https`) or 80 (`http`) |
| `QUESTDB_VALIDATE_CERTIFICATE` | `true` | Validate the TLS certificate |
| `QUESTDB_TABLE` | `crowdsec` | Table written to |
| `QUESTDB_TTL` | `365d` | Retention applied after each write; `0` disables. If it cannot be set, the run exits `1` (data kept, not sent again) |
| `QUESTDB_DOWNSAMPLING` | — | Downsampling profile for the alert table: empty (off), `low`, `medium` or `high`; any other value aborts at startup |
| `QUESTDB_TOKEN` | — | Bearer token; takes precedence over username/password |
| `QUESTDB_USERNAME` / `QUESTDB_PASSWORD` | — | HTTP basic auth, used only when `QUESTDB_TOKEN` is unset |

!!! note "A bare host name still works"
    A value without a scheme keeps the previous behavior: the host is combined with
    `QUESTDB_PORT` (default `9000`) and `QUESTDB_USE_HTTPS` (default `false`), and
    `INFLUXDB_URL` likewise with `INFLUXDB_PORT` (default `443`) and
    `INFLUXDB_USE_HTTPS` (default `true`). These three-variable forms are deprecated
    and logged; with a scheme in the URL they are ignored.

`QUESTDB_TTL` accepts values such as `365d`, `12w`, `6M`, `1y` or `48h`, and is
applied with `ALTER TABLE ... SET TTL` after every successful write.

`QUESTDB_DOWNSAMPLING` trades per-IP detail for a smaller long-term history. See
[Retention and downsampling](../reference/metrics-backends.md#retention) for what
each profile keeps and what it drops.

## Per-event export

| Variable | Default | Description |
|---|---|---|
| `EVENTS_ENABLED` | `false` | Enable the second, per-event pass; only `true` or `false` (case-insensitive, surrounding whitespace ignored), anything else aborts with a `Config Error`. |
| `EVENTS_TABLE` | `<QUESTDB_TABLE>_events` | Table/measurement for event points |

See [Per-Event Export](events.md) before enabling this — the write amplification
and table growth are substantial.

## Scheduling

`RUN_ONCE` and `RUN_INTERVAL` are set in `docker/settings.env.example`. The container
entrypoint runs the loop; the application reads `RUN_INTERVAL` as the declared cadence to
derive the values below, so a direct host run under cron should set it to the cron period.

| Variable | Default | Description |
|---|---|---|
| `RUN_ONCE` | `false` | Perform one export and exit |
| `RUN_INTERVAL` | `60` | Interval in seconds (1 to 31536000) |

The heartbeat staleness limit is not a setting. The entrypoint always derives it as
`max(900, interval + max jitter + 300)` seconds. A leftover `HEALTHCHECK_MAX_AGE_SECONDS`
is ignored with one warning in the log.

Jitter is automatic: up to `min(RUN_INTERVAL / 10, 300)` seconds per run plus a
random start offset of the same size.

## Derived values

These variables of earlier releases are no longer read. A value that is still set is
named once in a startup warning (container) or on every run (direct host run).

| Removed variable | Now derived from |
|---|---|
| `CROWDSEC_LAPI_TIMEOUT` | Starts at 10 s and doubles after each LAPI timeout, up to half the run interval (30 s to 300 s); the retry is logged. Other failures are not retried with a longer timeout |
| `REQUEST_TIMEOUT` | InfluxDB: 10 s plus the payload size at an assumed 128 KiB/s, at most half the run interval (30 s to 300 s). QuestDB: that upper bound |
| `CROWDSEC_ALERT_LIMIT` | The LAPI client starts at its own default of 10000 and multiplies the limit until a response is shorter than the limit, which proves completeness; the ceiling is 100000 |
| `EVENTS_SINCE` | Two runs plus jitter plus 5 min (at least 10 min, 1 h with `RUN_ONCE`, at most 30 d), capped by `QUESTDB_TTL` for QuestDB, because older events would be dropped again |
| `INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `QUESTDB_PORT`, `QUESTDB_USE_HTTPS` | The scheme and port of the URL |
| `RUN_EVERY_HOUR` | Still honored as an alias of `RUN_INTERVAL` with a deprecation warning; use `RUN_INTERVAL` in seconds |

`QUESTDB_TABLE` and `EVENTS_TABLE` keep their defaults and are read when set, but are no longer in the template.

## Secrets

!!! danger
    `CROWDSEC_LAPI_PASSWORD`, `INFLUXDB_TOKEN` and the QuestDB credentials are
    read as plaintext from `settings.env`. The file is gitignored and must never
    be committed.
