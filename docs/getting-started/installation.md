# Installation

This page covers running the tools directly on a host. For the container path,
see [Docker Deployment](docker.md).

## Requirements

- Python 3.14 and pip 25.1 or newer (`pip install --group` needs it)
- `git`, a C compiler and read access to the private `Gill-Bates/python-libraries`
  repository, because the shared `gillbates-*` packages are built from it on the host

The Docker images need none of this on the host.

## crowdsec-abuse-reporter

```bash
apt install python3-pip python3.14-venv --no-install-recommends -y

mkdir -p /opt/python/crowdsec_abuse_reporter
cd /opt/python/crowdsec_abuse_reporter
python3.14 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
python -c 'import sys, tomllib; print(*tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"], sep="\n")' \
    /opt/crowdsec-toolbox/crowdsec-abuse-reporter/pyproject.toml > /tmp/abuse-reporter-requirements.txt
pip install -r /tmp/abuse-reporter-requirements.txt \
    --group /opt/crowdsec-toolbox/crowdsec-abuse-reporter/pyproject.toml:default
rm /tmp/abuse-reporter-requirements.txt
```

Configure and run it from the project directory:

```bash
cd /opt/crowdsec-toolbox/crowdsec-abuse-reporter
cp docker/settings.env.example settings.env
# edit settings.env
python run.py
```

On a direct host run the
database defaults to `data/abuse_alerts.db` inside the project directory.

!!! danger "Keep the database when migrating"
    The SQLite database is what prevents a ban from being reported twice.
    Deleting it or starting from an empty one re-reports every ban CrowdSec
    still has a decision for. See [Delivery Guarantees](../abuse-reporter/delivery.md).

### Alternative configuration files

`SETTINGS_PATH` points at an env file other than the default
`<project root>/settings.env` — for example one of the gitignored
`settings-*.env` site profiles. The file is loaded with `override=False`, so an
existing environment variable wins over the file.

## crowdsec-metrics-exporter

```bash
cd /opt/crowdsec-toolbox/crowdsec-metrics-exporter
python3.14 -m venv /opt/jobs/crowdsec_influx
source /opt/jobs/crowdsec_influx/bin/activate
pip install --upgrade pip
python -c 'import tomllib; print(*tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"], sep="\n")' > /tmp/metrics-exporter-requirements.txt
pip install -r /tmp/metrics-exporter-requirements.txt --group pyproject.toml:default
rm /tmp/metrics-exporter-requirements.txt
cp docker/settings.env.example settings.env
# edit settings.env with your CrowdSec and InfluxDB/QuestDB details
python main.py
```

!!! note "`setup.conf` is not a pure setup script"
    The root `setup.conf` holds these venv lines (production section) next to the
    `docker buildx build ... --push` commands, so running or sourcing the whole
    file builds and pushes the images. Run only the venv lines.

    The venv path deviates from its sibling: `/opt/jobs/crowdsec_influx` with
    `bin/activate`, not `.venv/bin/activate`.

!!! warning "Importing the exporter's config has side effects"
    `app.config` calls its own settings loader at import time with
    `override=True`, so for this tool `settings.env` wins over an existing
    environment variable — the opposite of the abuse reporter's precedence.

## Scheduling a host run

Neither tool daemonises itself. Both are one-shot scripts that exit when done,
so scheduling is cron's job:

```cron
# Abuse reports every six hours
0 */6 * * * cd /opt/crowdsec-toolbox/crowdsec-abuse-reporter && /opt/python/crowdsec_abuse_reporter/.venv/bin/python run.py

# Metrics export every minute
* * * * * cd /opt/crowdsec-toolbox/crowdsec-metrics-exporter && /opt/jobs/crowdsec_influx/bin/python main.py
```

The `RUN_INTERVAL`, `RUN_EVERY_HOUR` and `RUN_ONCE` variables are read by the container entrypoints,
**not** by the applications. A host run ignores them entirely.

## Exit codes

Both tools signal failure through their exit code, which is what makes cron and
the container health checks able to detect a broken run.

| Code | crowdsec-abuse-reporter | crowdsec-metrics-exporter |
|---|---|---|
| `0` | Normal run; per-report DNS or send failures still exit 0 | Success, including "nothing new to export" |
| `1` | Hard failure: config, GeoIP cold start, DB init, LAPI fetch, database error | LAPI fetch, backend write, QuestDB version (older than 10), dedup gate or TTL failed |
| `130` | Interrupted | — |

## Next steps

- [Abuse Reporter Configuration](../abuse-reporter/configuration.md)
- [Metrics Exporter Configuration](../metrics-exporter/configuration.md)
- [Troubleshooting](../troubleshooting.md) — fixes by symptom
