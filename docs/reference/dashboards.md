# Grafana Dashboards

Both tools ship ready-made QuestDB dashboards in their `grafana/` directories.
The exporter has a core dashboard and a separate optional view for per-event
data. Import the JSON, pick your data source and table, and the dashboard runs
its filters and aggregations in QuestDB.

| Dashboard | File | Panels | Highlights |
|---|---|---:|---|
| Metrics exporter | `crowdsec-metrics-exporter/grafana/dashboard_questdb.json` | 20 | Alerts, hosts, scenarios, origin countries, network providers, source IPs, raw-data retention state |
| Metrics exporter events (optional) | `crowdsec-metrics-exporter/grafana/dashboard_questdb_events.json` | 2 | Top request paths and target FQDNs when per-event export is enabled |
| Abuse reporter | `crowdsec-abuse-reporter/grafana/dashboard_questdb.json` | 7 | A four-card KPI header (sent, failed, success rate, total), daily reports, origin countries and a paginated detail table |

## Requirements

!!! warning "Grafana 13 and the QuestDB plugin"
    The dashboards use the **v2 dashboard schema**
    (`dashboard.grafana.app/v2`) and target Grafana 13. An older release rejects
    them on import. All dashboards need the
    [QuestDB data source plugin](https://grafana.com/grafana/plugins/questdb-questdb-datasource/).

In the abuse dashboard, green means sent and red means failed.

There are no InfluxDB dashboards; the `dashboard_influxdb2.todo` files are empty
placeholders.

## Variables

The metrics-exporter core dashboard and the abuse-reporter dashboard have the
same five variables:

| Variable | Purpose |
|---|---|
| `datasource` | Picks the QuestDB data source |
| `table` | Visible alert-table selector — defaults to `crowdsec` (exporter) or `crowdsec-abuse` (reporter) |
| `host` | Filters instances within that table; multi-select with an **All** option |
| `scenario` | Shared scenario filter; multi-select with an **All** option |
| `country` | Shared country filter; multi-select with an **All** option |

The visible `table` picker excludes tables ending in `_events`, downsampling
rollup views and internal retention tables. Its default matches each tool's shipped
`QUESTDB_TABLE`. If one QuestDB instance contains several alert-like tables,
select the one used by the dashboard.

Points without a host, scenario or country, such as points written before the
`host` tag existed, appear as `(unknown)` and can be selected in the filters.

## Optional event dashboard

The separate `dashboard_questdb_events.json` contains “Top Endpoints” and “Top
Target FQDNs”. It has an event-table selector (default `crowdsec_events`), plus
host and scenario filters. It has no country filter because the event table does
not carry country data.

Use this dashboard after setting `EVENTS_ENABLED=true` and the exporter has
written at least one event. QuestDB creates optional event columns when it first
receives a non-empty value for them; a panel that references a column not yet
created can return a SQL error. A custom `EVENTS_TABLE` name must be selected in
the event-table variable; names that do not end in `_events` require adjusting
that variable's query.

## Raw data and rollups

The history and detail panels of the metrics dashboard read the raw alert table, not
the rollup views, because they need dimensions such as IP, ASN and coordinates that
the rollups discard. The retention panel shows the raw window and the rollup state,
so a time range beyond the raw retention is visible. The "Scenarios by Host" panel
compares all selected hosts completely.

## Country flags

Country values appear as flag emoji, while the filters keep the original country
codes. Unknown values and the non-country codes `AP` and `ZZ` show as 🌐. This needs
a browser or system font that supports emoji. Both tools require QuestDB 10 or newer.

## Colours per host

A host keeps the same colour across panels, refreshes and filter changes.

## The map

The map uses Esri's dark `World_Dark_Gray_Base` tiles and stays dark in Grafana's
light theme. The browser must be able to reach `services.arcgisonline.com`.
