# Health Checks

Both images define a `HEALTHCHECK`. It reports `healthy` while the last successful
run is recent. A repeatedly failing export or report run therefore turns the
container `unhealthy` instead of staying green.

## crowdsec-abuse-reporter

The container is healthy while all of these hold:

| Signal | Stale after |
|---|---|
| The last successful report run (`/data/heartbeat`) | run interval + maximum jitter + 7200 s (`29100` s at the 6 h default) |
| The last CrowdSec connection check (`/data/api_heartbeat`, every 300 s) | 700 s |
| The last metrics snapshot, only when a metrics backend is enabled | 900 s |
| The background loops are running | always checked; the metrics loop only with a metrics backend |

The limits are derived from your schedule and cannot be configured. The check runs
every 5 minutes with a 7 minute start period and 3 retries.

The connection check notices a CrowdSec outage between two report runs, long before
the main signal goes stale. A metrics backend outage only turns the container
`unhealthy`; it never restarts it. If a background loop itself dies, the container
logs an `ERROR` naming it and exits `1`, so the restart policy restarts it.

Only hard failures stop the main signal: configuration, GeoIP without any database,
database errors, the CrowdSec fetch, and metrics failures. A failed DNS lookup or
mail for one report exits `0` and does not turn the container unhealthy. Use the
logs or the metrics backend to see those.

## crowdsec-metrics-exporter

| Signal | Stale after |
|---|---|
| The last successful export | `max(900, run interval + maximum jitter + 300)` s (`900` s at the 60 s default) |

The check runs every 5 minutes with a 3 minute start period and 3 retries. The
exporter exits `1` when the CrowdSec fetch or a backend write fails, so the
container turns `unhealthy` once exports keep failing past the limit.

A restarted container is `unhealthy` until its first successful export.

## Interpreting an unhealthy container

| Symptom | Likely cause |
|---|---|
| Unhealthy shortly after start | Still inside the start period, or the first run has not succeeded yet |
| Exporter unhealthy after about 15 min | LAPI unreachable, a TLS handshake rejected, QuestDB older than 10, QuestDB deduplication unverified, or backend writes rejected |
| Reporter unhealthy on the connection check only | CrowdSec outage; main processing may still be fine |
| Reporter unhealthy on both | Main runs are failing hard; check configuration and the database |
| Reporter unhealthy with metrics enabled, other signals fresh | The metrics backend is unreachable: no snapshot succeeded within its limit |

See [Troubleshooting](../troubleshooting.md) for the diagnostic steps.
