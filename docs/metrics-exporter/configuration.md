# Metrics Exporter Configuration

The exporter reads configuration from its environment. Docker Compose loads the
values from `settings.env`.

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
    warning on every run and do not stop it. A TLS handshake the server rejects
    fails the write and exits `1`.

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
| `QUESTDB_TTL` | `365d` | Validated and applied only when `METRICS_BACKEND=questdb`; `0` disables, any other value must be at least `1d`. If it cannot be set, the run exits `1` (data kept, not sent again) |
| `QUESTDB_DOWNSAMPLING` | — | Downsampling profile for the alert table: empty (off), `low`, `medium` or `high`; any other value aborts at startup |
| `QUESTDB_TOKEN` | — | Bearer token; takes precedence over username/password |
| `QUESTDB_USERNAME` / `QUESTDB_PASSWORD` | — | HTTP basic auth, used only when `QUESTDB_TOKEN` is unset |

!!! note "A bare host name still works"
    A value without a scheme keeps the previous behavior: the host is combined with
    `QUESTDB_PORT` (default `9000`) and `QUESTDB_USE_HTTPS` (default `false`), and
    `INFLUXDB_URL` likewise with `INFLUXDB_PORT` (default `443`) and
    `INFLUXDB_USE_HTTPS` (default `true`). These three-variable forms are deprecated
    and logged; with a scheme in the URL they are ignored.

When `METRICS_BACKEND=questdb`, `QUESTDB_TTL` accepts values such as `365d`,
`12w`, `6M`, `1y` or `48h`, and is applied with `ALTER TABLE ... SET TTL` after
every successful write.

`QUESTDB_DOWNSAMPLING` trades per-IP detail for a smaller long-term history. See
[Retention and downsampling](../reference/metrics-backends.md#retention) for what
each profile keeps and what it drops.

## Per-event export

| Variable | Default | Description |
|---|---|---|
| `EVENTS_ENABLED` | `false` | Enable the second, per-event pass; only `true` or `false` (case-insensitive, surrounding whitespace ignored), anything else aborts with a `Config Error`. |
| `EVENTS_TABLE` | `<QUESTDB_TABLE>_events` | QuestDB table for event points; must differ from `QUESTDB_TABLE`. InfluxDB always uses `<host name>_events` |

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

The exporter derives these values itself. The variables of earlier releases are
no longer read; a value that is still set is named once in a startup warning
(container) or on every run (direct host run).

| Removed variable | What happens now |
|---|---|
| `CROWDSEC_LAPI_TIMEOUT` | Starts at 10 s and doubles after each LAPI timeout, up to half the run interval (at least 30 s, at most 300 s). With retries, an unresponsive LAPI can hold a run for much longer than one timeout |
| `REQUEST_TIMEOUT` | InfluxDB: grows with the size of the data, up to half the run interval (at least 30 s, at most 300 s). QuestDB: that upper bound |
| `CROWDSEC_ALERT_LIMIT` | All alerts are fetched, up to 100000 |
| `EVENTS_SINCE` | Two runs plus jitter plus 5 min (at least 10 min, 1 h with `RUN_ONCE`, at most 30 d). For QuestDB it does not exceed `QUESTDB_TTL` |

Deprecated variables are still honored and logged:

| Deprecated variable | Use instead |
|---|---|
| `INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `QUESTDB_PORT`, `QUESTDB_USE_HTTPS` | Scheme and port in the URL; these apply only while the URL has no scheme |
| `RUN_EVERY_HOUR` | `RUN_INTERVAL` in seconds. While set, `RUN_EVERY_HOUR` takes precedence |

`QUESTDB_TABLE` and `EVENTS_TABLE` are commented out in the template and keep
their defaults until you set them.

## Secrets

!!! danger
    `CROWDSEC_LAPI_PASSWORD`, `INFLUXDB_TOKEN` and the QuestDB credentials are
    plaintext values in the Compose `settings.env` file. Keep the file out of Git.
