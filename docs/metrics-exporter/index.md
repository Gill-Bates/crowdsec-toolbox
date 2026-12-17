# crowdsec-metrics-exporter

Exports CrowdSec ban decisions as time series to InfluxDB 2.x or QuestDB.

## What it does

On every run it reads the currently active decisions from the CrowdSec Local API
and writes the full list to your backend. Choose the backend with `METRICS_BACKEND`:
`influxdb2` (the default) or `questdb`. QuestDB creates the table on the first write.

## No local state

The exporter keeps no database and no persistent volume. Both backends discard
repeated points, so a failed run needs no special handling: the next run sends the
same data again. See [Metrics Backends](../reference/metrics-backends.md#deduplication).

## Requirements

- A CrowdSec instance whose Local API is reachable over HTTP, plus watcher
  credentials
- An InfluxDB 2.x write endpoint, or a **QuestDB 10 or newer** instance with
  ILP-over-HTTP enabled (default port `9000`); other QuestDB versions are
  rejected at startup with exit `1`
- For a host run, Python 3.14 or newer; see [Installation](../getting-started/installation.md#crowdsec-metrics-exporter)

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, including a run that found nothing new to export |
| `1` | The LAPI fetch or a backend write failed (including a rejected TLS handshake); for QuestDB, the server is older than QuestDB 10 (nothing is written), the deduplication gate could not be verified (nothing is written) or a configured `QUESTDB_TTL` could not be set (the data is kept and not sent again); or the data is incomplete: event details could not be fetched, the alert fetch hit its ceiling, an alert or event has no usable timestamp, or an alert or decision has a missing or invalid `id` and was skipped. Valid records are still exported, but the heartbeat is not refreshed. An invalid timeout setting also exits `1` with a `Config Error` before any fetch |

Cron and the container health check both see this exit code.

## Two export passes

| Pass | Enabled by | Granularity | Table |
|---|---|---|---|
| Alerts | always | one point per alert | `QUESTDB_TABLE` / the InfluxDB measurement |
| Events | `EVENTS_ENABLED=true` | one point per *event* | `EVENTS_TABLE` |

The alert pass carries aggregate information only. The per-event pass adds
request-level detail — HTTP verb, path, status, target FQDN — at a much higher
volume. See [Per-Event Export](events.md).

The passes are independent: if the alert table fails, the events pass still runs,
and the run exits `1` when either failed.

## Known limitations

!!! warning "The `abuse_email` field is a placeholder"
    The exporter writes the constant `abuse@example.com` into the `abuse_email`
    field of every point. Do not rely on it. The
    [abuse reporter](../abuse-reporter/index.md) resolves the real contact.

- With `METRICS_BACKEND=influxdb2`, plain HTTP and
  `INFLUXDB_VALIDATE_CERTIFICATE=false` log a warning on every run. A rejected
  TLS handshake fails the run with exit `1`.
- A QuestDB retention (`QUESTDB_TTL`) that cannot be set exits `1`. The data stays
  stored and is not sent again. A failed downsampling rollup only logs an error and
  keeps the full retention of the raw table.

## Documentation

- [Configuration](configuration.md) — every supported variable
- [Per-Event Export](events.md) — the second pass and its cost
- [Metrics Backends](../reference/metrics-backends.md) — deduplication, retention, point schema
- [Grafana Dashboards](../reference/dashboards.md)

!!! important
    crowdsec-metrics-exporter is an independent community project. It is not
    affiliated with, endorsed by, or sponsored by CrowdSec.
