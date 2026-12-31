# Connecting monitoring systems

`agentwatch export` sends findings and metrics to other systems. It is its own process and never runs inside the
hook, so a slow or dead server cannot hold up an agent. If a destination is down it keeps its place and retries.

1. Add an `[export.NAME]` section to `~/.config/agentwatch/policy.toml` (examples below).
2. Try it: `agentwatch export --test`
3. Keep it running with [the systemd unit](../integrations/systemd/agentwatch-export.service).
   `agentwatch integrations` and the app show whether each one is working.

## What is sent

Each finding has the time, machine name, agent, session id, rule, severity and action. **Command text and file paths
are left out** unless you set `details = true`. Common secret formats are removed first, but treat details as private.

```toml
[export]
details = false            # true adds the command and project folder
host = "alices-laptop"     # default: this machine's name
interval = 10              # seconds
```

These also work inside a single destination, along with:

| Setting | Meaning |
|---|---|
| `min_severity` | `low`, `medium` (default), `high` or `critical`. Slack and PagerDuty default to `high` |
| `token_env` / `token_file` | where to read the token from, so it is not in the policy file |
| `ca_file` | certificate authority for a private server |
| `backfill = true` | also send findings from before it was set up |
| `type` | the kind of destination, when the section has another name: `[export.siem]` with `type = "syslog"` |

## Tested against

| Real server | Request format only, not tested against the real service |
|---|---|
| Prometheus, Grafana, Loki, OpenTelemetry Collector, Elasticsearch, Zabbix 7.4, Wazuh 4.14 | Splunk, Datadog, PagerDuty, Slack, InfluxDB, StatsD, syslog/CEF, Nagios, Checkmk |

Products named under OpenTelemetry and syslog are reached through those standards and were not tested one by one.

## Prometheus and Grafana

```toml
[export.prometheus]
port = 9837
# listen = "0.0.0.0"       # default is this machine only. There is no password, so firewall it if you open it up
```

Add [scrape.yml](../integrations/prometheus/scrape.yml) to Prometheus, load [alerts.yml](../integrations/prometheus/alerts.yml),
and import [dashboard.json](../integrations/grafana/dashboard.json) into Grafana.

![Grafana dashboard](images/grafana.png)

## OpenTelemetry

For Datadog, New Relic, Dynatrace, Honeycomb, Grafana Cloud, SigNoz and others that accept OTLP over HTTP. For
CloudWatch, Google Cloud and Azure Monitor, go through a collector: [example](../integrations/otel/collector.yml).

```toml
[export.otlp]
url = "http://localhost:4318"
# token_env = "OTLP_TOKEN"           # sent as "Authorization: Bearer ..."
# token_header = "api-key"           # or as another header, as New Relic wants
```

## Loki

```toml
[export.loki]
url = "http://localhost:3100"
```

## Elasticsearch and OpenSearch

```toml
[export.elastic]
url = "https://localhost:9200"
token_env = "ELASTIC_API_KEY"
index = "logs-agentwatch-default"
# token_prefix = "Basic "            # OpenSearch: put base64 of user:password in the token
```

## Splunk

```toml
[export.splunk]
url = "https://splunk.example.com:8088"
token_env = "SPLUNK_HEC_TOKEN"
# index = "security"
```

## Datadog

```toml
[export.datadog]
site = "datadoghq.eu"
token_env = "DD_API_KEY"
```

## Wazuh, Filebeat, Fluent Bit, Vector

These read a JSON file, one finding per line.

```toml
[export.wazuh]
type = "jsonl"
path = "/var/log/agentwatch/findings.json"
```

Create the folder first and make it writable by you. For Wazuh, add
[ossec-localfile.xml](../integrations/wazuh/ossec-localfile.xml) to the agent and
[agentwatch_rules.xml](../integrations/wazuh/agentwatch_rules.xml) to the manager. Rotate the file with logrotate.

## Syslog: Microsoft Sentinel, QRadar, ArcSight, Graylog, rsyslog

```toml
[export.siem]
type = "syslog"
server = "siem.example.com"
port = 6514
protocol = "tls"                     # udp (default), tcp or tls
format = "cef"                       # or "json"
```

## Zabbix

Import [template.yaml](../integrations/zabbix/template.yaml) and link it to a host with the same name as `host` above.

```toml
[export.zabbix]
server = "zabbix.example.com"
```

## Nagios, Icinga, Checkmk, Sensu

These call agentwatch themselves, so the exporter is not needed. `agentwatch check` exits 0, 1, 2 or 3 as usual.
It is critical after a serious finding in the last hour, while an agent is paused, or if the hooks have been removed.

- [Nagios, Icinga and Naemon](../integrations/nagios/agentwatch.cfg)
- [Checkmk local check](../integrations/checkmk/agentwatch)
- Anything else: `agentwatch check --format json`

## InfluxDB, StatsD

```toml
[export.influx]
url = "http://localhost:8086/api/v2/write?org=me&bucket=agents"
token_env = "INFLUX_TOKEN"

[export.statsd]
server = "127.0.0.1"
port = 8125
```

## Slack, Mattermost, PagerDuty, webhook

```toml
[export.slack]
token_env = "SLACK_WEBHOOK_URL"      # the whole webhook address, as it is a secret

[export.pagerduty]
token_env = "PAGERDUTY_ROUTING_KEY"

[export.webhook]
url = "https://example.com/hook"     # receives {"source": "agentwatch", "findings": [...]}
```
