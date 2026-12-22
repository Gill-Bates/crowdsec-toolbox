# Docker Deployment

Each tool has its own image, Compose file and entrypoint under its `docker/`
directory. They share nothing at runtime, so they are deployed and updated
separately.

## Running a tool

```bash
cd crowdsec-abuse-reporter/docker      # or crowdsec-metrics-exporter/docker
cp settings.env.example settings.env
# edit settings.env
docker compose pull && docker compose up -d
```

Released images are published to one Docker Hub repository, with the tool name in
the tag:

```bash
docker pull giiibates/crowdsec-toolbox:abuse-reporter-latest
docker pull giiibates/crowdsec-toolbox:metrics-exporter-latest
```

There is no bare `latest` tag — with two tools in one repository it could only
mean one of them. Docker Hub keeps only the newest release, so use
`<tool>-latest` or the current version tag.

The tracked Compose files pull the moving `latest` image tag rather than
building locally. Scheduling lives in `settings.env`; Compose does not override
those scheduling values.

To update an already running deployment:

```bash
docker compose down && docker compose pull && docker compose up -d
```

## Logs, timezone and shutdown

| Setting | Abuse reporter | Metrics exporter |
|---|---|---|
| Restart policy | `always` | `always` |
| Stop grace period | `180s` | `2m` |
| Timezone | UTC (no `TZ` setting) | UTC (no `TZ` setting) |
| Log rotation | `json-file`, `50m` per file, 5 files | `json-file`, `50m` per file, 5 files |

Read recent output with
`docker compose logs --tail=100`; add `-f` to follow it. The stop grace periods
allow an in-flight operation to finish before Docker sends SIGKILL. Each image
brings its own health check; see [Health Checks](../reference/health.md).

## Scheduling

Both containers repeat the run on a schedule. Set these variables in
`settings.env`; the templates list them with their defaults.

| Variable | Default | Meaning |
|---|---:|---|
| `RUN_ONCE` | `false` | `true` runs once and exits |
| `RUN_EVERY_HOUR` | `6` for reporter; unset for exporter | Interval in hours; takes precedence over `RUN_INTERVAL` |
| `RUN_INTERVAL` | `21600` for reporter; `60` for exporter | Interval in seconds |

In periodic mode, invalid numeric scheduling values stop the entrypoint before
the scheduled loop starts. Loop timing and health limits are fixed or derived
from the schedule and are not settings.

### Automatic jitter

There is no jitter setting. The entrypoint derives the maximum jitter from the
interval: `min(interval / 10, 300)` seconds (0 below 10 seconds). A random start
offset of up to that size delays the first run, so hosts started together do not
fire together. Later runs follow the fixed grid `start + k * interval`, each plus
a random jitter, so run time does not shift the cadence. A run that outlasts its
interval skips the missed slots (a warning names how many) instead of catching
up.

### Container restart and shutdown

| Setting | Reporter behavior |
|---|---|
| `restart: always` | Restarts after any exit, including a dead helper loop (exit `1`); a container you stopped comes back when the Docker daemon restarts |
| `stop_grace_period: 180s` | Gives an in-flight report time to finish after Docker sends SIGTERM |

Use `docker compose run --rm -e RUN_ONCE=true crowdsec-abuse-reporter` for a
manual one-shot run: `run` creates the container with restart policy `no`, whereas
`RUN_ONCE=true` under `up` would be restarted after every exit `0`. Do not run a
one-shot while the service uses the same SQLite data.

The exporter uses the same pattern: `restart: always`, `tini` as PID 1, and
`docker compose run --rm -e RUN_ONCE=true crowdsec-metrics-exporter` for one export.

## Persistent data

=== "crowdsec-abuse-reporter"

    Reads `./settings.env` and writes all mutable state to `./data/`, both
    relative to `docker/`:

    | Path | Contents |
    |---|---|
    | `data/abuse_alerts.db` | The record of reports already sent |
    | `data/metrics-outbox.db` | Metrics points the backend has not accepted yet (only with a metrics backend) |
    | `data/heartbeat` | Refreshed only after an exit-0 main run |
    | `data/api_heartbeat` | Written by the background LAPI heartbeat loop |

    The path inside the container is always `/data`. To keep the data elsewhere,
    mount a different host path onto `/data`.

    !!! danger "Do not discard `data/`"
        `abuse_alerts.db` is the only record of what has already been reported.

=== "crowdsec-metrics-exporter"

    Keeps **no persistent state**. There is no `./data` bind mount and no volume.
    Its runtime files, such as the heartbeat in `/tmp/state`, live on the
    container's tmpfs.

    Deduplication happens in the backend, so nothing has to survive container
    recreation. After a restart the container is unhealthy until its first
    successful export, which the health check's `--start-period` covers.

## Networking

The tracked Compose files use a plain bridge network, deliberately free of
site-specific networks and addresses. From that network the container must
reach:

- the CrowdSec LAPI (both tools)
- the SMTP server and the Abusix DNS zone (abuse reporter)
- InfluxDB 2.x or QuestDB 10 or newer (exporter, and the reporter when metrics are enabled); an older QuestDB version makes the run exit `1`
- `api.github.com` for the notice about a newer release shown at startup (both
  tools); if it is unreachable, the notice is skipped
- `github.com` for GeoIP database updates (abuse reporter)
- public HTTPS and DNS services that echo your public IP address (abuse reporter,
  for the reporting identity and `AUTOWHITELIST`)

If CrowdSec runs in a separate Compose project, connect both projects to a
shared external Docker network or set `CROWDSEC_LAPI_URL` to an address reachable
from this container. No static container address is required.

DNS uses only the container's system resolver — under Docker usually the embedded
resolver `127.0.0.11`. There is no environment variable for it and no public
resolver fallback.

### Host identity

Both Compose files mount the host's `/etc/hostname` read-only at
`/run/host/hostname` so the `host` tag stays stable across container recreation.
For the exporter, `HOSTNAME_OVERRIDE` takes precedence over that file. For the
abuse reporter it sets the identity named in the report mail, not the `host` tag
of its metric points.

For the reporting identity of the abuse reporter, see
[Reporting identity](../abuse-reporter/configuration.md#reporting-identity).

## Next steps

- [Health Checks](../reference/health.md) — what turns a container unhealthy
- [Security](../reference/security.md) — hardening and secrets
- [Troubleshooting](../troubleshooting.md) — fixes by symptom
