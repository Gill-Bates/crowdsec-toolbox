# Installation

This page covers running the tools directly on a host. For the container path,
see [Docker Deployment](docker.md).

## Requirements

- Python 3.14 and pip 25.1 or newer (`pip install --group` needs it)
- `git`, a C compiler and read access to the private `Gill-Bates/python-libraries`
  repository, because the shared `gillbates-*` packages are built from it on the host

The Docker images need none of this on the host.

The commands below expect this repository in `/opt/crowdsec-toolbox`:

```bash
git clone https://github.com/Gill-Bates/crowdsec-toolbox.git /opt/crowdsec-toolbox
```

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

Export the settings for the tool before running it. Use the configuration
reference for the [reporter](../abuse-reporter/configuration.md) or the
[exporter](../metrics-exporter/configuration.md).

```bash
cd /opt/crowdsec-toolbox/crowdsec-abuse-reporter
python run.py
```

On a direct host run the
database defaults to `data/abuse_alerts.db` inside the project directory.

!!! danger "Keep the database when migrating"
    The SQLite database is what prevents a ban from being reported twice.
    Deleting it or starting from an empty one re-reports every ban CrowdSec
    still has a decision for. See [Delivery Guarantees](../abuse-reporter/delivery.md).

## crowdsec-metrics-exporter

```bash
cd /opt/crowdsec-toolbox/crowdsec-metrics-exporter
python3.14 -m venv /opt/jobs/crowdsec_influx
source /opt/jobs/crowdsec_influx/bin/activate
pip install --upgrade pip
python -c 'import tomllib; print(*tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"], sep="\n")' > /tmp/metrics-exporter-requirements.txt
pip install -r /tmp/metrics-exporter-requirements.txt --group pyproject.toml:default
rm /tmp/metrics-exporter-requirements.txt
# Export the exporter settings here before running the tool.
python main.py
```

## Scheduling a host run

Neither tool daemonises itself. Both are one-shot scripts that exit when done,
so scheduling is cron's job:

```cron
# Abuse reports every six hours
0 */6 * * * cd /opt/crowdsec-toolbox/crowdsec-abuse-reporter && /opt/python/crowdsec_abuse_reporter/.venv/bin/python run.py

# Metrics export every minute
* * * * * cd /opt/crowdsec-toolbox/crowdsec-metrics-exporter && /opt/jobs/crowdsec_influx/bin/python main.py
```

Cron does not inherit the variables you exported in your shell. Set them in the
crontab or in a wrapper script that only the job's user can read, because they
include passwords and tokens.

A host run does not repeat itself: `RUN_ONCE`, `RUN_EVERY_HOUR` and `RUN_INTERVAL`
schedule nothing outside the containers. Set `RUN_INTERVAL` to your cron period
anyway, because both tools derive timeouts and limits from it.

## Exit codes

Both tools signal failure through their exit code, which is what makes cron and
the container health checks able to detect a broken run.

| Code | crowdsec-abuse-reporter | crowdsec-metrics-exporter |
|---|---|---|
| `0` | Normal run; per-report DNS or send failures still exit 0 | Success, including "nothing new to export" |
| `1` | Hard failure: configuration, GeoIP cold start, database initialization or persistence, LAPI fetch, or metrics failure (including an outbox/backend failure or saturation) | LAPI fetch, backend write, QuestDB version/deduplication/TTL check, incomplete alert or event data, or invalid record IDs or timestamps |
| `130` | Interrupted | Second stop signal; the first one exits `0` |

## Next steps

- [Abuse Reporter Configuration](../abuse-reporter/configuration.md)
- [Metrics Exporter Configuration](../metrics-exporter/configuration.md)
- [Troubleshooting](../troubleshooting.md) — fixes by symptom
