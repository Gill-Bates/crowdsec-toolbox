# Security

Both tools are unattended jobs that hold CrowdSec credentials and, in the abuse
reporter's case, SMTP credentials. This page lists what they can reach and how to
keep their secrets safe.

## No Docker socket

Neither container mounts `/var/run/docker.sock`. Both reach CrowdSec over the
Local API with their own watcher credentials, which grant access to CrowdSec's API
only.

!!! danger "Do not mount the Docker socket"
    Access to the socket is equivalent to root on the host. The tools do not need it.

## Container hardening

The shipped Compose files run the containers with a read-only root filesystem, no
Linux capabilities beyond the few the abuse reporter needs to fix the ownership of
its data directory, `no-new-privileges`, a process limit of 128 and a `/tmp` tmpfs
mounted `noexec,nosuid,nodev`. Both images run as user `10001`; the abuse reporter
starts as root only to fix the ownership of `/data` and then drops to that user.
On startup, the abuse reporter normalizes `metrics-outbox.db` and its
`-wal`/`-shm` sidecars to mode `0600`.

!!! warning "Keep the hardening intact"
    If you write your own Compose file, keep these settings. Adding capabilities or
    dropping `no-new-privileges` widens the damage a compromised dependency can do.

## Secrets

!!! danger "All secrets are plaintext in `settings.env`"
    `SMTP_PASSWORD`, `CROWDSEC_LAPI_PASSWORD`, `INFLUXDB_TOKEN` and the QuestDB
    credentials are read as plain text.

    - Never commit `settings.env` or `settings-*.env`, and never copy their values
      elsewhere. Both are gitignored and excluded from the Docker build.
    - Rotate any credential that was ever committed.
    - Docker reads the file through `env_file`; it is not mounted into the container.

The tools never log secrets. The abuse reporter masks sensitive header values,
query parameters and URL credentials in report mails and in the X-ARF attachment.

## Network access

Neither tool listens on a port. Both only connect outward:

| Destination | Tool | Notes |
|---|---|---|
| CrowdSec LAPI | both | `CROWDSEC_LAPI_VALIDATE_CERTIFICATE` controls certificate verification |
| SMTP server | abuse reporter | TLS (STARTTLS) is always used |
| Abusix DNS zone | abuse reporter | System resolver only, no public fallback |
| InfluxDB / QuestDB | both, when enabled | TLS verification per `*_VALIDATE_CERTIFICATE` |
| `api.github.com` | both | Release check for the start banner, cached for one hour in the containers. No setting disables it; a failed check is silent |
| `github.com` and its download hosts | abuse reporter | GeoLite2 database updates from the P3TERX mirror; see [GeoIP Databases](../abuse-reporter/geoip.md) |
| Public-IP services: Cloudflare, ipify, icanhazip (HTTPS), OpenDNS and Google DNS (port 53) | abuse reporter | Used while `HOSTNAME_OVERRIDE` is empty or `AUTOWHITELIST=true` (default). These services see the host's public IP |

Plain HTTP and `INFLUXDB_VALIDATE_CERTIFICATE=false` only log a warning. A rejected
TLS handshake fails the run.

## Data sensitivity

!!! warning "Requested paths are stored verbatim"
    With `EVENTS_ENABLED=true`, the exporter stores `http_path` exactly as the
    scanner sent it. A credential or token an attacker put in a URL is stored with
    it. Restrict access to the events table; see
    [Per-Event Export](../metrics-exporter/events.md#caveats).

Abuse reports contain third-party IP addresses and the evidence for the ban. Set
`HOSTNAME_OVERRIDE` explicitly, so the reporting identity in the mail is not a
private address when public-IP detection fails.
