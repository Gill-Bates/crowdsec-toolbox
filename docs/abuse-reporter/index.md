# crowdsec-abuse-reporter

An unattended collector and reporter that turns CrowdSec bans into abuse
reports.

## What it does

1. Fetches the current decisions from the CrowdSec Local API.
2. Enriches each source IP with GeoIP data (GeoLite2 City and ASN) when the
   databases are available.
3. Resolves the responsible abuse contact through the Abusix DNS contact
   database.
4. Emails an [X-ARF v4.2.0](https://www.x-arf.org/) report to that contact.
5. Remembers every handled ban, so the same ban is reported **at most once** per source IP.
   Only one address per IPv4 `/24` or IPv6 `/48` is reported within 30 days; see [Delivery Guarantees](delivery.md).

Alerts from a whitelisted ASN or network are never reported. Besides the manual
`WHITELISTED_ASN` and `WHITELISTED_NETWORKS` lists, `AUTOWHITELIST` adds the ASN of the
host's own public IP, so the host does not report itself; see
[Never-report list](configuration.md#never-report-list).

## Report format

The mail is a `multipart/report` message (RFC 6522) laid out as the XARF e-mail
transport guide describes: a plain-text description wrapped to 76 columns, a
`message/feedback-report` part with `Feedback-Type: xarf`, and the report as
base64 `application/json` attachment `xarf.json`. The JSON validates against the
XARF v4.2.0 schemas; the CrowdSec alert data is carried as a base64 JSON
evidence item.

Only facts the alert supports are reported. A brute-force login is filed as
`connection/login_attack` only when the alert states the source port, which the
v4.2.0 schema requires; otherwise, and for scenarios without a connection
mapping, the report is `reputation/threat_intelligence` with a `threat_type`.
Scans and exploit attempts use `connection/vulnerability_scan`.

## Run modes

| Mode | Trigger | Behaviour |
|---|---|---|
| Reporting | default | Resolves contacts and sends mail; writes metrics points if a backend is enabled |
| Metrics only | `METRICS_ONLY=true` | Exports current decisions as points with `status=observed`, sends **no mail** |
| One-shot | `RUN_ONCE=true` (container) | One run, then exit |

In the container, the scheduled report loop, the CrowdSec LAPI heartbeat loop,
and—when metrics are enabled—the separate metrics snapshot loop run alongside
each other. Their intervals come from `settings.env`; see
[Container scheduling](configuration.md#container-scheduling).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Normal run. Per-report DNS or send failures still exit 0. |
| `1` | Hard failure: configuration, GeoIP cold start, database init, LAPI fetch, a database error, metrics lost (outbox and backend both failed, or undelivered points dropped by the outbox bounds), metrics data rejected for good (discarded) or a metrics write refused for configuration reasons (kept), a QuestDB server that is older than 10, a QuestDB dedup gate that cannot be verified (nothing written, outbox kept), a QuestDB TTL that cannot be applied, or outbox saturation |
| `130` | Interrupted |

The container health check reports `unhealthy` while runs keep failing; see [Health Checks](../reference/health.md).

## What it keeps

The reporter records which bans were already handled in the SQLite file
`abuse_alerts.db` in the data directory, so keep that file when you move the
deployment; see [Delivery Guarantees](delivery.md). With a
[metrics backend](../reference/metrics-backends.md) enabled, the report details
(recipient, scenario, error) go to the backend instead. Points the backend has not
accepted yet wait in `metrics-outbox.db` next to it.

## Documentation

- [Configuration](configuration.md) — every supported variable
- [Delivery Guarantees](delivery.md) — what happens when a send fails or is interrupted
- [GeoIP Databases](geoip.md) — how the location data is kept current
- [Metrics Backends](../reference/metrics-backends.md) — optional time-series output
- [Grafana Dashboards](../reference/dashboards.md)
