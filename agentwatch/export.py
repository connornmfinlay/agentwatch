"""Send findings and metrics to monitoring systems.

Runs as its own process (`agentwatch export`), never inside the hook, so a slow or dead monitoring
server cannot hold up an agent. Each destination keeps its own place in the log and retries from there.
"""
import datetime
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import install, store
from .rules import RULES

SEV = ["low", "medium", "high", "critical"]
BATCH = 200

# id, products, how it connects, needs `agentwatch export` running
CATALOG = [
    ("prometheus", "Prometheus, Grafana, Alertmanager, VictoriaMetrics, Mimir", "Scrape endpoint, dashboard and alert rules", True),
    ("otlp", "OpenTelemetry: Datadog, New Relic, Dynatrace, Honeycomb, Grafana Cloud, SigNoz, CloudWatch, Google Cloud, Azure Monitor", "OTLP logs and metrics", True),
    ("loki", "Grafana Loki", "Push API", True),
    ("elastic", "Elasticsearch, OpenSearch, Kibana", "Bulk API, ECS fields", True),
    ("splunk", "Splunk", "HTTP Event Collector", True),
    ("datadog", "Datadog", "Logs and metrics API", True),
    ("syslog", "Microsoft Sentinel, QRadar, ArcSight, Graylog, rsyslog", "Syslog with CEF or JSON", True),
    ("jsonl", "Wazuh, Filebeat, Fluent Bit, Vector, Splunk forwarder", "JSON log file, plus Wazuh rules", True),
    ("zabbix", "Zabbix", "Trapper items and template", True),
    ("check", "Nagios, Icinga, Checkmk, Sensu, Naemon", "Check plugin: agentwatch check", False),
    ("influx", "InfluxDB, Telegraf", "Line protocol", True),
    ("statsd", "StatsD, Graphite, Telegraf", "Gauges over UDP", True),
    ("slack", "Slack, Mattermost", "Incoming webhook", True),
    ("pagerduty", "PagerDuty", "Events API v2", True),
    ("webhook", "Anything that accepts JSON over HTTP", "Webhook", True),
]


# ---------- data ----------

def metrics(db, now=None):
    """[(name, kind, help, [(labels, value)])]. Totals come from counters, so they never go down."""
    now = now or time.time()

    def counter(name, seeds):
        # Every series starts at 0. One that first appeared at 1 would look unchanged to Prometheus' increase(),
        # and the first incident would raise no alert.
        got = {json.dumps(s): 0 for s in seeds}
        got.update(db.execute("SELECT labels, value FROM counters WHERE name=?", (name,)).fetchall())
        return [(json.loads(k), v) for k, v in sorted(got.items())]
    agents = [{"agent": a} for a in install.FILES]
    active = {a: 0 for a in install.FILES}
    active.update(db.execute("SELECT agent, count(*) FROM sessions WHERE ended IS NULL AND last>? GROUP BY agent", (now - 900,)).fetchall())
    hooked = []
    for a in install.FILES:
        try:
            hooked.append(({"agent": a}, int(len(install.installed(a)) == len(install.EVENTS[a]))))
        except (OSError, ValueError):
            hooked.append(({"agent": a}, 0))
    return [
        ("agentwatch_tool_calls_total", "counter", "Tool calls agents tried to make", counter("calls", agents)),
        ("agentwatch_blocked_calls_total", "counter", "Tool calls agentwatch blocked", counter("blocked", agents)),
        ("agentwatch_findings_total", "counter", "Suspicious behaviour found", counter("findings", known_findings())),
        ("agentwatch_active_sessions", "gauge", "Sessions active in the last 15 minutes", [({"agent": a}, n) for a, n in active.items()]),
        ("agentwatch_paused_sessions", "gauge", "Paused sessions", [({}, db.execute("SELECT count(*) FROM paused").fetchone()[0])]),
        ("agentwatch_hooks_installed", "gauge", "1 if every hook is installed for this agent", hooked),
        ("agentwatch_last_event_timestamp_seconds", "gauge", "When an agent last did anything",
         [({}, db.execute("SELECT coalesce(max(last),0) FROM sessions").fetchone()[0])]),
    ]


def known_findings():
    try:
        pol = store.load_policy()
    except (OSError, ValueError):
        pol = {}
    rules = [(k, sev, pol.get("rules", {}).get(k, act)) for k, (act, sev, _) in RULES.items()]
    rules += [(c.get("id"), c.get("severity", "medium"), c.get("action", "alert")) for c in pol.get("custom", [])]
    would = "would-" if pol.get("mode") == "observe" else ""
    return [{"rule": r, "severity": s, "action": (would if a in ("ask", "deny") else "") + a} for r, s, a in rules if a != "off"]


def record(row, details, host):
    r = {"id": f"{host}-{row['id']}", "time": row["ts"], "host": host, "agent": row["agent"], "session": row["session"],
         "rule": row["rule"], "title": RULES.get(row["rule"], ("", "", row["rule"]))[2], "action": row["action"], "severity": row["severity"]}
    if details:       # off by default: this is command text and paths, with common secrets already removed
        r |= {"detail": row["detail"], "workspace": row["workspace"]}
    return r


def sample(host):
    return {"id": f"{host}-test-{int(time.time())}", "time": time.time(), "host": host, "agent": "test", "session": "test", "rule": "test",
            "title": "Test message from agentwatch, nothing is wrong", "action": "alert", "severity": "high"}


def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------- transport ----------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):      # a redirect could carry the token to another server
        return None


def token(cfg):
    if cfg.get("token_env"):
        v = os.environ.get(cfg["token_env"])
        if not v:
            raise ValueError(f"environment variable {cfg['token_env']} is not set")
        return v
    if cfg.get("token_file"):
        with open(os.path.expanduser(cfg["token_file"])) as f:
            return f.read().strip()
    return None


def tls(cfg):
    ctx = ssl.create_default_context(cafile=os.path.expanduser(cfg["ca_file"]) if cfg.get("ca_file") else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def post(cfg, url, body, headers=None, ctype="application/json"):
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"not a web address: {url}")
    data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
    req = urllib.request.Request(url, data, {"Content-Type": ctype, "User-Agent": "agentwatch"} | (headers or {}) | cfg.get("headers", {}))
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=tls(cfg)))
    try:
        with opener.open(req, timeout=cfg.get("timeout", 10)) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        raise OSError(f"HTTP {e.code}: {e.read(200).decode(errors='replace')}") from None


def need(cfg, key):
    if not cfg.get(key):
        raise ValueError(f"'{key}' is missing")
    return cfg[key]


# ---------- destinations: send(cfg, records, metrics, now) ----------

def attrs(d):
    return [{"key": k, "value": {"stringValue": str(v)}} for k, v in d.items()]


def otlp(cfg, recs, mets, now):
    url, tok, ns = need(cfg, "url").rstrip("/"), token(cfg), str(int(now * 1e9))
    head = {cfg.get("token_header", "Authorization"): cfg.get("token_prefix", "Bearer " if "token_header" not in cfg else "") + tok} if tok else {}
    res = {"attributes": attrs({"service.name": "agentwatch", "host.name": cfg["host"]})}
    if recs:
        num = {"low": 9, "medium": 13, "high": 17, "critical": 21}
        post(cfg, url + "/v1/logs", {"resourceLogs": [{"resource": res, "scopeLogs": [{"scope": {"name": "agentwatch"}, "logRecords": [
            {"timeUnixNano": str(int(r["time"] * 1e9)), "observedTimeUnixNano": ns, "severityNumber": num[r["severity"]],
             "severityText": r["severity"].upper(), "body": {"stringValue": r["title"]},
             "attributes": attrs({f"agentwatch.{k}": v for k, v in r.items() if k not in ("time", "title", "host")})} for r in recs]}]}]}, head)
    out = []
    for name, kind, desc, points in mets:
        pts = [{"attributes": attrs(lb), "timeUnixNano": ns, "asDouble": float(v)} for lb, v in points]
        if pts:
            shape = {"sum": {"aggregationTemporality": 2, "isMonotonic": True, "dataPoints": pts}} if kind == "counter" else {"gauge": {"dataPoints": pts}}
            out.append({"name": name.removesuffix("_total").replace("agentwatch_", "agentwatch."), "description": desc} | shape)
    post(cfg, url + "/v1/metrics", {"resourceMetrics": [{"resource": res, "scopeMetrics": [{"scope": {"name": "agentwatch"}, "metrics": out}]}]}, head)


def loki(cfg, recs, mets, now):
    if recs:
        streams = {}
        for r in recs:
            streams.setdefault((r["severity"], r["agent"]), []).append([str(int(r["time"] * 1e9)), json.dumps(r)])
        tok = token(cfg)
        post(cfg, need(cfg, "url").rstrip("/") + "/loki/api/v1/push",
             {"streams": [{"stream": {"job": "agentwatch", "host": cfg["host"], "severity": s, "agent": a}, "values": v} for (s, a), v in streams.items()]},
             {"Authorization": f"Bearer {tok}"} if tok else {})


def elastic(cfg, recs, mets, now):
    if not recs:
        return
    lines = []
    for r in recs:
        lines += [{"create": {"_index": cfg.get("index", "logs-agentwatch-default"), "_id": r["id"]}},
                  {"@timestamp": iso(r["time"]), "message": r["title"], "host": {"name": r["host"]}, "rule": {"name": r["rule"], "description": r["title"]},
                   "event": {"kind": "alert", "module": "agentwatch", "action": r["action"], "severity": SEV.index(r["severity"]) + 1, "id": r["id"]},
                   "log": {"level": r["severity"]}, "agentwatch": {k: r[k] for k in ("agent", "session", "detail", "workspace") if k in r}}]
    tok = token(cfg)
    reply = json.loads(post(cfg, need(cfg, "url").rstrip("/") + "/_bulk", "\n".join(map(json.dumps, lines)) + "\n",
                            {"Authorization": f"{cfg.get('token_prefix', 'ApiKey ')}{tok}"} if tok else {}, "application/x-ndjson"))
    bad = [i["create"] for i in reply["items"] if i["create"]["status"] not in (200, 201, 409)]     # 409: already sent
    if bad:
        raise OSError(f"{len(bad)} rejected: {str(bad[0].get('error'))[:200]}")


def splunk(cfg, recs, mets, now):
    if recs:
        post(cfg, need(cfg, "url").rstrip("/") + "/services/collector/event",
             "\n".join(json.dumps({"time": r["time"], "host": r["host"], "source": "agentwatch", "sourcetype": "agentwatch:finding", "event": r}
                                  | ({"index": cfg["index"]} if cfg.get("index") else {})) for r in recs), {"Authorization": f"Splunk {token(cfg)}"})


def datadog(cfg, recs, mets, now):
    site, head = cfg.get("site", "datadoghq.com"), {"DD-API-KEY": token(cfg) or ""}
    status = {"low": "info", "medium": "warning", "high": "error", "critical": "critical"}
    if recs:
        post(cfg, cfg.get("logs_url", f"https://http-intake.logs.{site}/api/v2/logs"),
             [{"ddsource": "agentwatch", "service": "agentwatch", "hostname": r["host"], "status": status[r["severity"]], "message": r["title"],
               "ddtags": f"rule:{r['rule']},action:{r['action']},agent:{r['agent']}", "agentwatch": r} for r in recs], head)
    series = [{"metric": n.replace("agentwatch_", "agentwatch."), "type": 3, "points": [{"timestamp": int(now), "value": v}],
               "resources": [{"type": "host", "name": cfg["host"]}], "tags": [f"{k}:{x}" for k, x in lb.items()]} for n, _, _, pts in mets for lb, v in pts]
    post(cfg, cfg.get("metrics_url", f"https://api.{site}/api/v2/series"), {"series": series}, head)


def cef(r):
    def esc(s, chars):
        return re.sub(f"([{chars}])", r"\\\1", str(s)).replace("\n", " ").replace("\r", " ")
    ext = {"rt": int(r["time"] * 1000), "dvchost": r["host"], "act": r["action"], "externalId": r["id"], "cs1Label": "agent", "cs1": r["agent"],
           "cs2Label": "session", "cs2": r["session"]}
    if "detail" in r:
        ext |= {"msg": r["detail"], "filePath": r["workspace"]}
    n = {"low": 3, "medium": 5, "high": 8, "critical": 10}[r["severity"]]
    return f"CEF:0|agentwatch|agentwatch|1.0|{esc(r['rule'], r'|\\')}|{esc(r['title'], r'|\\')}|{n}|" + " ".join(f"{k}={esc(v, r'=\\')}" for k, v in ext.items())


def syslog(cfg, recs, mets, now):
    if not recs:
        return
    proto, addr = cfg.get("protocol", "udp"), (need(cfg, "server"), int(cfg.get("port", 514)))
    level, fmt = {"low": 6, "medium": 4, "high": 3, "critical": 2}, cfg.get("format", "cef")
    msgs = [f"<{13 * 8 + level[r['severity']]}>1 {iso(r['time'])} {r['host']} agentwatch - finding - {cef(r) if fmt == 'cef' else json.dumps(r)}".encode() for r in recs]
    if proto == "udp":
        fam, kind, pr, _, sa = socket.getaddrinfo(*addr, type=socket.SOCK_DGRAM)[0]
        with socket.socket(fam, kind, pr) as s:
            for m in msgs:
                s.sendto(m[:8000], sa)
        return
    with socket.create_connection(addr, 10) as raw:
        s = tls(cfg).wrap_socket(raw, server_hostname=addr[0]) if proto == "tls" else raw
        s.sendall(b"".join(b"%d %s" % (len(m), m) for m in msgs))     # octet counting, RFC 6587
        if proto == "tls":
            s.unwrap()


def jsonl(cfg, recs, mets, now):
    path = os.path.expanduser(need(cfg, "path"))
    if recs:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a") as f:
            f.write("".join(json.dumps({"timestamp": iso(r["time"]), "agentwatch": r}) + "\n" for r in recs))


def flat(mets):
    """Totals without labels, for systems that want one number per name."""
    m = {n: sum(v for _, v in pts) for n, _, _, pts in mets}
    serious = sum(v for n, _, _, pts in mets if n == "agentwatch_findings_total" for lb, v in pts if lb["severity"] in ("high", "critical"))
    return {"calls": m["agentwatch_tool_calls_total"], "blocked": m["agentwatch_blocked_calls_total"], "findings": m["agentwatch_findings_total"],
            "serious": serious, "active": m["agentwatch_active_sessions"], "paused": m["agentwatch_paused_sessions"]}


def zabbix(cfg, recs, mets, now):
    host = cfg.get("zabbix_host", cfg["host"])
    data = [{"host": host, "key": f"agentwatch.{k}", "value": str(v), "clock": int(now)} for k, v in flat(mets).items()]
    data += [{"host": host, "key": "agentwatch.finding", "value": json.dumps(r), "clock": int(r["time"])} for r in recs]
    body = json.dumps({"request": "sender data", "data": data, "clock": int(now)}).encode()
    with socket.create_connection((need(cfg, "server"), int(cfg.get("port", 10051))), 10) as s:
        s.sendall(b"ZBXD\x01" + struct.pack("<II", len(body), 0) + body)
        f = s.makefile("rb")
        head = f.read(13)
        reply = json.loads(f.read(struct.unpack("<I", head[5:9])[0]))
    failed = re.search(r"failed: (\d+)", reply.get("info", ""))
    if reply.get("response") != "success" or (failed and int(failed[1])):
        raise OSError(f"Zabbix did not accept everything ({reply.get('info')}). Is the template linked to host '{host}'?")


def influx(cfg, recs, mets, now):
    def e(s):
        return re.sub(r"([,= ])", r"\\\1", str(s))
    lines = [f"{n},{','.join([f'host={e(cfg["host"])}'] + [f'{k}={e(v)}' for k, v in lb.items()])} value={float(v)} {int(now * 1e9)}" for n, _, _, pts in mets for lb, v in pts]
    lines += [f"agentwatch_finding,host={e(r['host'])},rule={e(r['rule'])},severity={r['severity']},action={e(r['action'])} "
              f"id={json.dumps(r['id'])},session={json.dumps(r['session'])} {int(r['time'] * 1e9)}" for r in recs]
    tok = token(cfg)
    post(cfg, need(cfg, "url"), "\n".join(lines), {"Authorization": f"Token {tok}"} if tok else {}, "text/plain")


def statsd(cfg, recs, mets, now):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto("\n".join(f"agentwatch.{k}:{v:g}|g" for k, v in flat(mets).items()).encode(), (cfg.get("server", "127.0.0.1"), int(cfg.get("port", 8125))))


def slack(cfg, recs, mets, now):
    if recs:
        esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        lines = [f"*{esc(r['title'])}* ({r['severity']}, {r['action']}) {esc(r['agent'])} on {esc(r['host'])}" + (f"\n`{esc(r['detail'])}`" if r.get("detail") else "") for r in recs[:15]]
        if len(recs) > 15:
            lines.append(f"and {len(recs) - 15} more")
        post(cfg, token(cfg) or need(cfg, "url"), {"text": "\n".join(lines)})     # the address is itself the secret


def pagerduty(cfg, recs, mets, now):
    sev = {"low": "info", "medium": "warning", "high": "error", "critical": "critical"}
    for r in recs:
        post(cfg, cfg.get("url", "https://events.pagerduty.com/v2/enqueue"),
             {"routing_key": token(cfg), "event_action": "trigger", "dedup_key": f"agentwatch-{r['session']}-{r['rule']}",
              "payload": {"summary": f"{r['agent']}: {r['title']}", "source": r["host"], "severity": sev[r["severity"]], "timestamp": iso(r["time"]),
                          "component": "agentwatch", "custom_details": r}})


def webhook(cfg, recs, mets, now):
    if recs:
        tok = token(cfg)
        post(cfg, need(cfg, "url"), {"source": "agentwatch", "findings": recs}, {"Authorization": f"Bearer {tok}"} if tok else {})


SENDERS = {f.__name__: f for f in (otlp, loki, elastic, splunk, datadog, syslog, jsonl, zabbix, influx, statsd, slack, pagerduty, webhook)}


# ---------- Prometheus endpoint ----------

def prometheus_text(mets):
    out = []
    for name, kind, desc, points in mets:
        out += [f"# HELP {name} {desc}", f"# TYPE {name} {kind}"]
        for lb, v in points:
            inner = ",".join('%s="%s"' % (k, str(x).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")) for k, x in lb.items())
            out.append(f"{name}{{{inner}}} {v}" if inner else f"{name} {v}")
    return "\n".join(out) + "\n"


class Metrics(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/metrics":
            return self.send_error(404)
        db = store.connect()
        body = prometheus_text(metrics(db)).encode()
        db.close()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve_metrics(cfg):
    srv = ThreadingHTTPServer((cfg.get("listen", "127.0.0.1"), int(cfg.get("port", 9837))), Metrics)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------- loop ----------

def destinations(policy):
    """{name: settings} from the [export] part of the policy."""
    exp = policy.get("export", {})
    base = {k: v for k, v in exp.items() if not isinstance(v, dict)}
    base.setdefault("host", socket.gethostname())
    return {n: base | {"type": n} | c for n, c in exp.items() if isinstance(c, dict)}


def mark(db, name, last, err):
    db.execute("INSERT INTO exports(name,last,ok,error) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET last=excluded.last, "
               "ok=coalesce(excluded.ok,ok), error=excluded.error", (name, last, None if err else time.time(), err))


def push(db, name, cfg, now=None):
    """Send everything new to one destination. Returns how many findings went."""
    now, send = now or time.time(), SENDERS[cfg["type"]]
    seen = db.execute("SELECT last FROM exports WHERE name=?", (name,)).fetchone()
    top = db.execute("SELECT coalesce(max(id),0) FROM findings").fetchone()[0]
    last = seen[0] if seen else 0 if cfg.get("backfill") else top       # start from now unless told otherwise
    least, sent = SEV.index(cfg.get("min_severity", "high" if cfg["type"] in ("slack", "pagerduty") else "medium")), 0
    try:
        while True:
            rows = db.execute("SELECT f.*, s.agent, s.workspace FROM findings f JOIN sessions s ON s.id=f.session WHERE f.id>? ORDER BY f.id LIMIT ?", (last, BATCH)).fetchall()
            recs = [record(r, cfg.get("details", False), cfg["host"]) for r in rows if SEV.index(r["severity"] if r["severity"] in SEV else "medium") >= least]
            send(cfg, recs, metrics(db, now), now)
            sent += len(recs)
            last = rows[-1]["id"] if rows else last
            mark(db, name, last, None)
            if len(rows) < BATCH:
                return sent
    except Exception as e:
        mark(db, name, last, f"{type(e).__name__}: {e}"[:300])
        raise


def status(db, policy):
    """What the GUI and CLI show for each integration."""
    dests, rows = destinations(policy), {r["name"]: dict(r) for r in db.execute("SELECT * FROM exports")}
    out = []
    for kind, products, how, needs in CATALOG:
        mine = [{"name": n, **{k: rows.get(n, {}).get(k) for k in ("ok", "error")}} for n, c in dests.items() if c["type"] == kind]
        out.append({"id": kind, "products": products, "how": how, "exporter": needs, "destinations": mine})
    return out


def run(once=False, only=None, test=False):
    dests = destinations(store.load_policy())
    if only:
        dests = {n: c for n, c in dests.items() if n == only}
    if not dests:
        sys.exit("No destinations set up. Add an [export.NAME] section to the policy file; see docs/integrations.md")
    for n, c in dests.items():
        if c["type"] != "prometheus" and c["type"] not in SENDERS:
            sys.exit(f"[export.{n}] has unknown type '{c['type']}'. Known: prometheus, {', '.join(SENDERS)}")
    db, bad = store.connect(), 0
    if test:
        for n, c in dests.items():
            if c["type"] == "prometheus":
                continue
            try:
                SENDERS[c["type"]](c, [sample(c["host"])], metrics(db), time.time())
                print(f"{n}: test message sent")
            except Exception as e:
                bad = 1
                print(f"{n}: FAILED: {e}")
        return bad
    if not once:
        for n, c in dests.items():
            if c["type"] == "prometheus":
                serve_metrics(c)
                mark(db, n, 0, None)
                print(f"{n}: http://{c.get('listen', '127.0.0.1')}:{c.get('port', 9837)}/metrics", flush=True)
    failing = {}
    while True:
        for n, c in dests.items():
            if c["type"] == "prometheus":
                if not once:
                    mark(db, n, 0, None)
                continue
            if time.time() < failing.get(n, (0, 0))[1]:
                continue
            try:
                k = push(db, n, c)
                if n in failing or k or once:
                    print(f"{n}: ok, sent {k} findings", flush=True)
                failing.pop(n, None)
            except Exception as e:
                bad = 1
                wait = min(300, failing.get(n, (5, 0))[0] * 2)      # back off to 5 minutes
                if n not in failing or once:
                    print(f"{n}: {e}", file=sys.stderr, flush=True)
                failing[n] = (wait, time.time() + wait)
        if once:
            return bad
        time.sleep(max(1, destinations(store.load_policy()).get(next(iter(dests)), {}).get("interval", 10)))


# ---------- check plugin ----------

def check(minutes=60):
    """(state 0-3, text, numbers) for Nagios-style systems."""
    if not os.path.exists(store.DB):
        return 3, "agentwatch has not recorded anything for this user", {}
    db, now = store.connect(), time.time()
    m = metrics(db, now)
    nums, since = flat(m), now - minutes * 60
    recent = dict(db.execute("SELECT severity, count(*) FROM findings WHERE ts>? AND action!='log' GROUP BY severity", (since,)).fetchall())
    nums |= {"recent_serious": recent.get("critical", 0) + recent.get("high", 0), "recent_medium": recent.get("medium", 0)}
    # An agent that was active but whose hooks have gone is the thing most worth knowing
    gone = [lb["agent"] for n, _, _, pts in m if n == "agentwatch_hooks_installed" for lb, v in pts
            if not v and db.execute("SELECT 1 FROM sessions WHERE agent=?", (lb["agent"],)).fetchone()]
    text = f"{nums['recent_serious']} serious and {nums['recent_medium']} medium findings in {minutes} min, {nums['paused']} paused, {nums['active']} active"
    if gone:
        return 2, f"hooks missing for {', '.join(gone)}; {text}", nums
    return (2 if nums["recent_serious"] or nums["paused"] else 1 if nums["recent_medium"] else 0), text, nums


def check_output(fmt, minutes):
    state, text, nums = check(minutes)
    perf = {k: (f"{v:g}c" if k in ("calls", "blocked", "findings", "serious") else f"{v:g}") for k, v in nums.items()}
    if fmt == "json":
        print(json.dumps({"state": state, "text": text} | nums))
        return 0
    if fmt == "checkmk":
        print(f"{state} \"Agentwatch\" {'|'.join(f'{k}={v:g}' for k, v in nums.items()) or '-'} {text}")
        return 0
    print(f"AGENTWATCH {['OK', 'WARNING', 'CRITICAL', 'UNKNOWN'][state]} - {text}" + (" | " + " ".join(f"{k}={v}" for k, v in perf.items()) if perf else ""))
    return state
