# Metrics Backends

Both tools can write to InfluxDB 2.x or QuestDB, using the same variable names and
the same line-protocol payload. For the exporter this is its purpose; for the abuse
reporter it is optional and off by default.

| | crowdsec-abuse-reporter | crowdsec-metrics-exporter |
|---|---|---|
| `METRICS_BACKEND` default | `none` | `influxdb2` |
| Default QuestDB table (`QUESTDB_TABLE`) | `crowdsec-abuse` | `crowdsec` |
| What a point represents | one sent or failed report | one alert (or one event) |

Any other value aborts at startup; `none` exists only in the abuse reporter.

## Transport

Both backends receive the same InfluxDB Line Protocol payload over HTTP(S).
QuestDB accepts it on its own `/write` ILP endpoint and auto-creates the target
table and columns on first write.

Write behaviour you will notice:

- InfluxDB writes over HTTPS use TLS 1.2 or 1.3 with a fixed cipher list. Only
  HTTP 204 counts as stored.
- InfluxDB cannot store a tag value with a backslash before a separator or at its
  end. The exporter skips that alert or event with a warning and exits `1`; the
  abuse reporter replaces such a backslash with `/` and keeps the point.
- QuestDB stores every backslash in a tag value. A row whose tags contain a
  backslash and that an earlier release wrote gets a second row on the next write,
  because its key differs.

## Point schema

=== "Abuse reporter"

    Each sent or failed report becomes one point.

    | Kind | Columns |
    |---|---|
    | Tags | `ip_address`, `scenario`, `status`, `country`, `as_number`, `as_name`, `host` |
    | Fields | `alert_id`, `abuse_email`, `processing_time`, `error_message` |

    With `METRICS_ONLY=true` the current decisions are exported as points with
    `status=observed` and no mail is sent.

=== "Metrics exporter"

    Each alert becomes one point, tagged with the source IP, scenario and the
    AS/country enrichment. QuestDB adds a `host` tag; InfluxDB uses the host name
    as the measurement. With `EVENTS_ENABLED=true` a second
    pass writes one point per event into a separate table — see
    [Per-Event Export](../metrics-exporter/events.md).

    !!! warning "`abuse_email` is a placeholder"
        The exporter writes the constant `abuse@example.com` for every IP. The
        field carries no real information.

## Deduplication

Both tools rely on the backend for idempotency instead of a local watermark,
which is why the exporter needs no database and no persistent volume.

### InfluxDB 2.x

Inherent and requires no configuration: a point repeating an existing series
(measurement + tag set) at the same timestamp overwrites it rather than adding a
row.

!!! note "Records without a timestamp"
    The exporter takes the timestamp from the alert's `start_at` (events: the
    event's own timestamp, then `start_at`). A record with neither is skipped
    and the run exits `1`: the export time would differ on every run and defeat
    deduplication.

### QuestDB

**QuestDB 10 or newer is required.** There is no compatibility path for 9.x or
older releases and no migration: data an older server stored is out of scope,
and a server upgrade is the operator's task. With `METRICS_BACKEND=questdb`,
both tools read `SELECT build()` over `/exec` before any DDL or write and
accept a major version of 10 or higher. An older version stops the run with
exit code `1` and writes nothing; an unreachable server or an answer that does
not contain a version does the same, with a different reason in the same line
(see [Troubleshooting](../troubleshooting.md)):

```text
2026-11-19 12:24:36 UTC | ERROR    | crowdsec_metrics | QuestDB version check failed at http://localhost:9000: QuestDB 9.3.4 is not supported; version 10 or newer is required (nothing was written)
```

The reporter performs the same check before any mail is sent, in `METRICS_ONLY`
snapshots and before every outbox flush. If the check fails at the start of a
report run, the run exits `1` and sends no mail. Its SQLite outbox is never discarded
for this reason: the points stay until the server is QuestDB 10 or newer. The check
does not apply to `influxdb2` or `none`. In the container loop the next run
repeats the check, so upgrading the server is enough to recover.

QuestDB tables created through line protocol are **append-only** unless
deduplication is declared. Before the first write of each table, both tools create
the table if needed, run `ALTER TABLE ... DEDUP ENABLE UPSERT KEYS(...)` and read
the result back. The table must be a WAL table with dedup on and exactly the keys
listed below. If that cannot be verified, for example because another tool owns
the table with other keys, nothing is written and the run exits `1`.

When this check fails in the abuse reporter, it keeps **every** point in its SQLite
outbox, which is the only durable copy, and the run exits `1`. The next run
repeats the check and sends the outbox when it passes.

Two outcomes are kept apart in the log and in the result: *data written* and
*database correctly configured*. After a successful write, a `QUESTDB_TTL` or rollup that
cannot be set up exits `1` as well, but the data stays stored and is not sent again. A failed
rollup keeps the full raw TTL, so no data is lost. A rollup that is still
refreshing also keeps the full raw TTL, but does not fail the run.

| Table | Upsert keys |
|---|---|
| Exporter alerts (`QUESTDB_TABLE`) | `timestamp`, `host`, `ip_address`, `as_name`, `as_number`, `country`, `scenario` |
| Exporter events (`EVENTS_TABLE`) | `timestamp`, `host`, `alert_id`, `event_seq` |
| Abuse reports (`QUESTDB_TABLE`) | `timestamp`, `host`, `ip_address`, `scenario`, `status`, `country`, `as_number`, `as_name` |

!!! danger "An upsert key must be a tag column"
    QuestDB upsert keys have to be columns of the row identity. `alert_id` is a
    *field* in the alert and report tables, so it cannot be a key there — a field
    key is rejected outright.

#### The alert table's key is not exact

Because `alert_id` is unavailable as a key, two distinct exporter alerts that agree
on host, IP, scenario, AS and country *and* carry the same timestamp collapse into
one row.

In practice, alerts agreeing on all of those are the same alert. The case that
looks similar — one IP triggering several scenarios in the same second — differs
in `scenario` and is preserved.

The events table has no such compromise: `event_seq` makes its key exact.

#### Removing duplicates stored before dedup was enabled

Enabling dedup does not remove rows that are already stored; only new inserts
are deduplicated. When the exporter or the abuse reporter enables dedup on an
existing table it logs a warning pointing here. Neither cleans up by itself. To
remove the duplicates by hand (for the reporter, use its table and keys from the
table above):

1. Stop the tool that writes the table.
2. Create a new table with the same columns and `DEDUP UPSERT KEYS(...)` from the
   table above, and copy the rows with `INSERT INTO new SELECT * FROM old`; the
   upsert keys collapse the duplicates.
3. Rename the old table out of the way and the new one to the original name.
4. When downsampling is on, drop the rollup view of the table. The view name does
   not depend on the base table, so the existing view stays bound to the renamed
   old table. After the drop, the next write creates a view on the new table.
5. Start the tool and check that the gate reports dedup as verified.

## Retention

`QUESTDB_TTL` is validated and applied only when `METRICS_BACKEND=questdb`,
after each successful write with `ALTER TABLE ... SET TTL`; `0` removes an
existing TTL with `SET TTL 0 HOURS`
([TTL: removing](https://questdb.com/docs/concepts/ttl/)).

| Value | Meaning |
|---|---|
| `365d` | Default |
| `12w`, `6M`, `1y`, `48h` | Other accepted units |
| `0` | Retention disabled; an existing TTL on the table and on the rollup view is removed |

A failure logs a warning; both tools also exit `1` (the data stays
stored and is not sent again). InfluxDB retention is configured on the bucket, not
by these tools.

!!! warning "Set TTL before enabling the event export"
    The events table grows far faster than the alert table. See
    [Per-Event Export](../metrics-exporter/events.md#cost).

### Downsampling (QuestDB)

`QUESTDB_DOWNSAMPLING` is opt-in in both tools and takes the same profiles. It
keeps the raw rows for a short window and the long-term history in a
materialized rollup view. The view carries `QUESTDB_TTL`, the raw table the
profile's shorter window. Without a profile both tools keep the raw table at
`QUESTDB_TTL` and create no view. A view's TTL is independent of its base
table's TTL ([TTL: materialized views](https://questdb.com/docs/concepts/ttl/)).

| Profile | Raw window | Rollup interval |
|---|---|---|
| unset | `QUESTDB_TTL` | no rollup |
| `low` | 90 days | 1h |
| `medium` | 30 days | 1h |
| `high` | 7 days | 6h |

Exporter alert table: the rollup keeps `host`, `country` and `scenario` and
aggregates `count()` as `decisions_count` plus `sum`/`max` of `events_count`.
Dropping `ip_address`, `as_name` and `as_number` is what shrinks the history;
the per-IP coordinates are meaningless once IPs are collapsed and are not
carried over.

Abuse reporter report table: the rollup keeps `host`, `country`, `scenario` and
`status` and aggregates `count()` as `reports_count` plus `avg`/`max` of
`processing_time`. `abuse_email` and `error_message` are strings and `alert_id`
is an identity, so none of them has a meaningful aggregate and they are not
carried over. `METRICS_ONLY` snapshot points (`status=observed`) land in the
same table and are counted under that status. The dimensions are a subset of
the table's dedup keys, as QuestDB requires for a view over a deduplicated
table ([Materialized views](https://questdb.com/docs/concepts/materialized-views/)). The view is named
`<table>_rollup_<interval>_v<definition hash>`, so a later definition change
creates a new view. Upgrading keeps the old views under their existing names. New views fill from the raw rows still available in QuestDB.

After a successful write, the tool creates missing views, sets their TTL and waits
until the views contain the written rows before it applies the shorter raw TTL. A
pending view keeps the full raw window where the tool manages the TTL. A retention
failure exits with status `1` after the write.

The tools change a TTL only when there is none yet or when they set it themselves,
as recorded in the retention ledger below. TTLs from an earlier deployment without
a ledger entry stay in force. Switching a profile off restores the configured
window only when the tool manages the raw TTL. Previously expired rows remain unavailable in the raw table.

The events table has no rollup. It keeps full resolution for the whole
`QUESTDB_TTL` window.

### The effective retention is queryable

The exporter records retention in `_crowdsec_exporter_retention` and the reporter
in `_crowdsec_reporter_retention`. Each ledger records the managed TTL of the
raw table and rollup views. The raw-table row also reports the current status
(`active`, `pending`, `disabled` or `failed`) and the planned views.

```sql
SELECT table_name, status, ttl_days, views
FROM _crowdsec_exporter_retention
WHERE object = table_name
LATEST ON timestamp PARTITION BY table_name;
```

Check `tables()` for the actual TTL when the ledger has no managed value.

## Write behaviour and failure

The points of a run are written **at the end of the run**, even after an
interrupt.

| Tool | A failed write means |
|---|---|
| Abuse reporter | Backend unreachable during the write: points stay in the SQLite outbox and are re-sent on the next run; the run still exits `0`. QuestDB unreachable at the start check, older than 10, or dedup not verifiable: nothing is written, the outbox is kept, the run exits `1`. |
| Metrics exporter | Run exits `1`. The next run re-sends the same data. |

## Durability: the outbox

With a backend enabled, the abuse reporter keeps the report details only there. A
mail that has gone out must not lose its metrics point because the backend was down,
so every point is first written to a local spool (`metrics-outbox.db`, next to the
main database) and removed once the backend has accepted it. On startup, the abuse
reporter normalizes `metrics-outbox.db` and its `-wal`/`-shm` sidecars to mode
`0600`. The next run sends what an earlier run could not deliver. Sending a point
twice is harmless, because the backend discards the repeat.

Within one run, a failed write is repeated for transport errors and for HTTP 429 and
5xx, honouring `Retry-After`. Any other 4xx is final: the payload or the credentials
are wrong, and repeating cannot help. The exporter retries its QuestDB write the same
way and leaves a batch that still fails for the next run. Its InfluxDB write makes one
attempt per batch.

### Limits of the spool

A long outage must not fill the disk, so the spool is limited by age and by rows. Both
limits are derived, not configured. The age is 30 days, or the QuestDB retention
(`QUESTDB_TTL`) when that is shorter. The row limit is 2% of the free space of the
data volume (at most 128 MiB), between 10 000 and 500 000 rows. The oldest points are
dropped first.

!!! warning "A nearly full spool exits `1`"
    One unreachable-backend run loses nothing, so it exits `0` and the container
    stays healthy. Once the spool reaches 90% of its row limit, the run exits `1`,
    because the next cleanup would start discarding points. The same applies when
    points were dropped or when both the spool and the backend write fail. The run
    logs how many points were lost, and the remaining points are still sent.

Metrics-only snapshots (`METRICS_ONLY=true`) are not spooled. The next snapshot
replaces them anyway. A failed snapshot exits `1`.

!!! danger "Deduplication does not stop duplicate mails"
    The backend discarding a repeated row says nothing about whether a mail went out.
    See [Delivery Guarantees](../abuse-reporter/delivery.md). The spool holds metrics
    points, never pending mails.

## Variable reference

Both tools use these names (`QUESTDB_DOWNSAMPLING` is described under Retention):

| Variable | Applies to |
|---|---|
| `METRICS_BACKEND` | both backends |
| `INFLUXDB_URL`, `INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `INFLUXDB_VALIDATE_CERTIFICATE`, `INFLUXDB_ORGANIZATION`, `INFLUXDB_BUCKET`, `INFLUXDB_TOKEN` | `influxdb2` |
| `QUESTDB_URL`, `QUESTDB_PORT`, `QUESTDB_USE_HTTPS`, `QUESTDB_VALIDATE_CERTIFICATE`, `QUESTDB_TABLE`, `QUESTDB_TTL`, `QUESTDB_DOWNSAMPLING`, `QUESTDB_TOKEN`, `QUESTDB_USERNAME`, `QUESTDB_PASSWORD` | `questdb` |

`INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `QUESTDB_PORT` and `QUESTDB_USE_HTTPS` are
deprecated. Put scheme and port into the URL. The tools differ for a URL without a
port, so always set it:

| URL without a port | crowdsec-abuse-reporter | crowdsec-metrics-exporter |
|---|---|---|
| `https://host` | 443 | 443 |
| `http://host`, InfluxDB | 8086 | 80 |
| `http://host`, QuestDB | 9000 | 80 |

The reporter still applies a leftover `*_PORT` value here; the exporter applies it
only to a URL without a scheme.

Full descriptions: [exporter](../metrics-exporter/configuration.md) ·
[abuse reporter](../abuse-reporter/configuration.md#metrics-backend).
