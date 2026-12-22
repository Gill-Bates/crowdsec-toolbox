# Delivery Guarantees

An abuse report accuses a third party, so sending one twice costs more than
missing one. The reporter therefore sends each ban **at most once** per
`(AlertId, IPAddress)` pair. When it cannot tell whether a mail went out, it does
not send again.

One CrowdSec alert can cover several IP addresses. Each address is reported on its
own, to its own abuse contact. A `Range` decision is never reduced to its network
address and reported as the offender.

Reports are also limited per subnet: one per IPv4 `/24` or IPv6 `/48`. A run
reports only one address of a subnet (highest confidence, then newest alert), and
once a report for a subnet was sent or its send state is unknown, other addresses
in it are not reported for 30 days. The reported `(AlertId, IP)` pair itself is
never reported again.

## When a send is interrupted

| Situation | What the reporter does | What you do |
|---|---|---|
| The container crashes during a send | After at least 10 minutes the report is marked `unknown_send_state` and is **never** retried | Check your mail server's sent log. Send the report by hand if the mail did not go out. |
| The SMTP connection breaks after the transfer started | The report is marked `unknown_send_state` and is **never** retried | Same as above |
| All recipients refuse the mail | The report is marked `failed` and is tried again on the next run | Nothing |
| Some recipients refuse the mail | The report counts as delivered | Nothing |
| The contact lookup fails (DNS error) | The ban is skipped and looked up again on the next run | Check DNS if it persists |
| No abuse contact is registered | The ban is skipped. The answer is remembered for the whole network (IPv4 `/24`, IPv6 `/48`) for 7 days | Nothing |

!!! danger "Why an interrupted send is not retried"
    The mail may already have been accepted before the crash or the connection loss.
    A retry would send a second accusation for the same ban.

## How long handled bans are remembered

Reports older than `DB_RETENTION_DAYS` lose their details, but a ban that was sent
or ended in `unknown_send_state` stays remembered for good, so it is never reported
again. `DB_RETENTION_DAYS=0` keeps every row. Each remembered ban takes about 50 bytes.

## Keep the database

!!! danger "Keep the database across migrations"
    `abuse_alerts.db` is the only record of what has already been reported.
    Starting from an empty database reports every ban CrowdSec still holds a
    decision for. Copy the file when you move a deployment; see
    [Docker Deployment](../getting-started/docker.md#persistent-data).

## A metrics backend does not change this

Enabling InfluxDB or QuestDB moves the report details out of the database file, but
the record of handled bans stays in it. A backend that discards a duplicate row says
nothing about whether a mail went out.

## What a run reports

| Failure | Effect |
|---|---|
| The contact lookup fails for one IP | That report is skipped; the run still exits `0` |
| The SMTP send fails for one report | The report is marked `failed`, or `unknown_send_state` after a connection loss; the run still exits `0` |
| An alert has no usable timestamp, or its evidence exceeds 5 MiB | The report is marked `failed` and not mailed; the run still exits `0` |
| The metrics backend is unreachable | The points are kept and sent on the next run; the run exits `0`. Mails are not sent twice. |
| The outbox of unsent metrics points is nearly full, or points were lost | The run exits `1` |
| The metrics backend rejects the data for good (HTTP 400, 413, 422, retention drop) | The rejected batch is discarded with an error; the run exits `1` |
| The metrics backend refuses the write (credentials, target, any other status) | The points are kept; the run exits `1` |
| QuestDB is older than version 10 or its version cannot be read | Nothing is written or mailed; the run exits `1`. Upgrade the server |
| The LAPI fetch, the database setup or the configuration fails | The run exits `1` before any mail is sent |

See [Exit codes](index.md#exit-codes) and [Troubleshooting](../troubleshooting.md).
