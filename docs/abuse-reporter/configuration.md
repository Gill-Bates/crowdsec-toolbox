# Abuse Reporter Configuration

Configuration comes from environment variables, optionally backed by a
`settings.env` file. Copy `docker/settings.env.example` and fill it in.

!!! note "Precedence: environment wins"
    The file is loaded with `override=False`, so an existing environment variable
    beats the file. This is the opposite of the metrics exporter, whose loader
    uses `override=True`.

    `SETTINGS_PATH` selects a different file than the default
    `<project root>/settings.env` — for example a gitignored `settings-*.env`
    site profile.

!!! warning "`app/config.py` is the authoritative list"
    `settings.env.example` has known drift: `CROWDSEC_LAPI_CREDENTIALS_PATH` is
    supported but appears only as a comment, and `GEOIP_DIR` and `METRICS_ONLY` are
    not in it. When the two disagree, the code is right.

## CrowdSec LAPI

| Variable | Default | Description |
|---|---|---|
| `CROWDSEC_LAPI_URL` | — | LAPI base URL, e.g. `http://crowdsec:8080` |
| `CROWDSEC_LAPI_MACHINE_ID` | — | Watcher machine ID (`login` in CrowdSec's credentials file) |
| `CROWDSEC_LAPI_PASSWORD` | — | Watcher password, plaintext |
| `CROWDSEC_LAPI_CREDENTIALS_PATH` | `/etc/crowdsec/local_api_credentials.yaml` | Fallback credentials file for host runs |
| `CROWDSEC_LAPI_VALIDATE_CERTIFICATE` | `true` | Verify the LAPI TLS certificate |

Either supply the three explicit values, or rely on the credentials file for a
direct host run.

The template uses `http://crowdsec:8080`, which is suitable only on a trusted
private network. Use HTTPS when the LAPI traffic crosses a network you do not
fully trust, and keep certificate verification enabled.

## Reporting identity

| Variable | Default | Description |
|---|---|---|
| `HOSTNAME_OVERRIDE` | — | Public reporting identity shown in the "Reported by" line of the mail text; it is not part of the X-ARF report |

!!! tip "Prefer a fixed `HOSTNAME_OVERRIDE`"
    A fixed value is the reliable choice for a stable reporting identity.
    When it is empty, the public WAN IP is detected (IPv4 first, IPv6 when
    there is no IPv4) with HTTPS and DNS echo targets queried in parallel. That
    also works inside a container while they are reachable; only if it fails
    the reporter falls back to a local address, which can be a private
    container IP.

## SMTP

| Variable | Default | Description |
|---|---|---|
| `SMTP_SERVER` | `smtp.example.com` | Mail server host; the container entrypoint refuses to start when it is empty |
| `SMTP_PORT` | `587` | Mail server port |
| `SMTP_USERNAME` | — | Set together with `SMTP_PASSWORD` to authenticate |
| `SMTP_PASSWORD` | — | Plaintext; authentication requires TLS |
| `SMTP_VALIDATE_CERTIFICATE` | `true` | TLS (STARTTLS) is always used. Verify the server certificate; `false` accepts a self-signed one, the server must still present a certificate |
| `SMTP_SENDER` | `abuse-reporter@example.com` | Envelope sender address; a plain `user@domain.tld`, otherwise startup fails (no `Name <addr>` form, use `SENDER_NAME`) |
| `SENDER_NAME` | — | Display name of the sender |
| `BCC` | — | Optional blind copy recipient |

### Send pacing

Mail pacing has no settings. The spacing between mails follows the SMTP server's observed latency
(three times the smoothed send duration, between 1 and 30 seconds). A failed send doubles a penalty
factor up to 32 times, and each success halves it again, so a server that pushes back is given room.
A delay never exceeds 300 seconds, and the whole run plans at most half of the run interval for
waiting. It exists so a run with a large backlog does not look like a spam burst to the receiving
mail servers.

### Never-report list

| Variable | Default | Description |
|---|---|---|
| `WHITELISTED_ASN` | — | ASNs that must never receive an abuse mail; the `AS` prefix is optional (e.g. `AS8881`). An invalid non-empty entry stops startup. Before each send the ASN from CrowdSec and from the local GeoIP database are both checked; if neither is known, the mail is still sent. |
| `WHITELISTED_NETWORKS` | — | Own hosts and networks that must never receive an abuse mail: IP addresses or CIDR ranges, separated by commas (e.g. `203.0.113.7,2001:db8:1:2::/64`). A bare address matches only itself; host bits in a range are ignored. An invalid non-empty entry stops startup. The offending IP is checked before any contact lookup, so no mail is sent. |
| `AUTOWHITELIST` | `true` | Detects the host's own public IPv4/IPv6 address at startup, looks up its ASN in the local GeoIP database and treats it like a `WHITELISTED_ASN` entry, so the host never reports itself. A detection or lookup failure only logs a warning; `WHITELISTED_ASN` and `WHITELISTED_NETWORKS` keep working unchanged. The log names the whitelisted ASN. A long run re-checks the own IP after a sixth of the run interval (between 5 minutes and 1 hour); every run starts with a fresh detection. When the IP or its ASN changed, the old auto entry is replaced and the change is logged. A failed re-check keeps the last known ASN. |

With `LOG_LEVEL=DEBUG` the startup log lists the configured entries with their provider names, resolved
from the local GeoLite2 ASN database:

```
Configured whitelisted ASNs:
  ASN      Provider
  -------  --------------------------------
  AS8881   1&1 Versatel GmbH
  AS51167  Contabo GmbH
  AS3209   Vodafone GmbH
```

!!! note "`unknown` means the ASN is not in the database"
    The table is printed after the GeoIP step, so the ASN database is guaranteed
    to be on disk by then. A remaining `unknown` is a genuine miss, not a
    startup-ordering artefact.

Matching is done on bare digits, so `AS8881` in `settings.env` and CrowdSec's
`8881` are the same entry. Parsing is deliberately strict: a malformed value is
rejected rather than digit-scraped, because `AS12foo34` must not silently
whitelist AS1234.

## Derived values

These variables no longer exist. A value still set in the environment is ignored, and the
reporter logs one warning per variable at startup.

| Former variable | Now derived from |
|---|---|
| `CROWDSEC_LAPI_TIMEOUT` | Ten times the measured LAPI login round trip, between 10 and 120 seconds |
| `CROWDSEC_FETCH_ALERT_DETAILS` | Details are always fetched; alerts without them would lose events in the report |
| `CROWDSEC_DETAIL_LIMIT` | The number of detail requests that fits a quarter of the run interval at four times the measured round trip, between 100 and 10000 |
| `PUBLIC_IP_DETECTION` | Detection always runs and falls back to the local address when it finds nothing |
| `SLEEP_BETWEEN_MAILS`, `MAIL_CHUNK_SIZE`, `SLEEP_BETWEEN_CHUNKS` | Send pacing, see above |
| `AUTOWHITELIST_INTERVAL` | A sixth of the run interval, between 300 and 3600 seconds |
| `PENDING_REAP_MINUTES` | Twice the worst-case duration of one send |
| `INFLUXDB_PORT`, `INFLUXDB_USE_HTTPS`, `QUESTDB_PORT`, `QUESTDB_USE_HTTPS` | The backend URL, see below |

The run interval is the one from `RUN_EVERY_HOUR` or `RUN_INTERVAL`, `21600` seconds when neither is
set. The bounds are a safety net; the measurement decides inside them.

## DNS and Abusix

DNS servers come from the system resolver only. Under Docker that is usually the
embedded resolver `127.0.0.11`. There is no variable to point at a different
resolver and no public fallback.

## Operations and limits

| Variable | Default | Description |
|---|---|---|
| `DB_RETENTION_DAYS` | unset: the `QUESTDB_TTL` in days with `METRICS_BACKEND=questdb` (at least 30), otherwise `365` | Age in days after which report details are deleted; `0` disables cleanup. The keys of handled reports are kept permanently, see [Retention](delivery.md#retention-keeps-the-guarantee) |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |

The age at which a crashed `pending` claim is reaped is not a setting: it is twice the longest time
one send can take, computed from the SMTP timeout, the retry count and the backoff (at least 10
minutes). See [Delivery Guarantees](delivery.md) for what reaping does — and deliberately does not
— retry.

## Storage paths

| Variable | Default | Description |
|---|---|---|
| `ABUSE_DB_PATH` | `data/abuse_alerts.db` (host), `/data/abuse_alerts.db` (container) | SQLite database location |
| `GEOIP_DIR` | `data/geolite2` (host), `/tmp/geoip` (container) | Where the GeoLite2 databases are kept at runtime |

## Metrics backend

Optional time-series output, using the same connection variables as the metrics exporter.
`METRICS_BACKEND` accepts `none` (default), `influxdb2` or `questdb`; any other value
stops startup, as does `influxdb2` without `INFLUXDB_TOKEN`. QuestDB
must be version **10 or newer**: the reporter checks `SELECT build()` before sending
any mail or writing anything and exits `1` otherwise, keeping the outbox intact.
Older data is not migrated.

`INFLUXDB_URL` and `QUESTDB_URL` carry scheme and port: `https://host:8086`, `http://host:9000`. A
bare host means HTTPS on 443 for InfluxDB and HTTP on 9000 for QuestDB; an `https://` URL without a
port uses 443. A path is ignored and any other scheme stops startup. A leftover `*_PORT` or
`*_USE_HTTPS` still fills a part the URL leaves open and logs a deprecation warning.

See [Metrics Backends](../reference/metrics-backends.md) for the full variable
list, the point schema, deduplication and retention.

| Variable | Default | Description |
|---|---|---|
| `METRICS_BACKEND` | `none` | Selects the backend |
| `METRICS_ONLY` | `false` | Export decisions as `status=observed` points and send no mail |

### Write durability

Report points are spooled to SQLite before the backend write is attempted, so an
unreachable backend defers them to the next run instead of losing them. Timeouts,
retries and the spool bounds are built in and adapt to the environment; see
[Metrics Backends](../reference/metrics-backends.md#durability-the-outbox).

!!! note "The bound decides when an outage becomes unhealthy"
    A deferred batch is a warning and the run still exits `0`. Once the spool
    reaches 90% of its row bound the run exits `1`, because the next prune would
    start discarding points. Independently of that, a run that drops undelivered
    points through either bound exits `1`.

!!! note "QuestDB dedup is verified before the first write"
    With `METRICS_BACKEND=questdb` the reporter first creates or checks its
    table with deduplication. If that cannot be verified, nothing is written, the
    outbox keeps every point and the run exits `1` at once. A `QUESTDB_TTL` or
    `QUESTDB_DOWNSAMPLING` rollup that cannot be set up after a write also exits
    `1`, without resending the points. See
    [Retention](../reference/metrics-backends.md#retention).

## Container scheduling

Read by `docker/entrypoint.sh`, not by the application. A direct host run ignores
them — see [Docker Deployment](../getting-started/docker.md#scheduling).

| Variable | Default | Description |
|---|---|---|
| `RUN_ONCE` | `false` | Run once and exit |
| `RUN_EVERY_HOUR` | `6` in `settings.env.example` | Interval in hours (1 to 8760); takes precedence over `RUN_INTERVAL` |
| `RUN_INTERVAL` | `21600` | Interval in seconds (1 to 31536000) |

Jitter is automatic: up to `min(interval / 10, 300)` seconds per run plus a random
start offset of the same size.

The loop timing and the health limits are not settings. The LAPI heartbeat runs every
300 seconds, metrics snapshots every 60 seconds, and the entrypoint derives the
health limits from the schedule (see [Health Checks](../reference/health.md)).
The former variables `HEALTHCHECK_MAX_AGE_SECONDS`, `API_HEARTBEAT_MAX_AGE_SECONDS`,
`METRICS_HEARTBEAT_MAX_AGE_SECONDS`, `API_HEARTBEAT_INTERVAL` and `METRICS_INTERVAL`
are ignored with one warning each in the log.

!!! note "Adding a variable means updating two files"
    A new or renamed variable has to appear in `settings.env.example` and, if it
    has a default, in the `ENV` block of the Dockerfile.

## Secrets

!!! danger
    `SMTP_PASSWORD`, `CROWDSEC_LAPI_PASSWORD`, `INFLUXDB_TOKEN` and the QuestDB
    credentials are read as plaintext. `settings.env` and `settings-*.env` are
    gitignored and dockerignored; never commit them. Docker reads the file via
    `env_file` — it is not bind-mounted into the container.
