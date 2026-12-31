"""Run by run.sh once the servers are starting."""
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

WORK, BIN = os.environ["AGENTWATCH_WORK"], os.path.abspath("bin/agentwatch")
ENV = os.environ | {"AGENTWATCH_DB": f"{WORK}/db/e.db", "AGENTWATCH_POLICY": f"{WORK}/policy.toml", "AGENTWATCH_QUIET": "1"}
PROM, LOKI, OTEL, ES = (f"http://127.0.0.1:{p}" for p in (19090, 13100, 14318, 19200))
EXPECTED = {"read-secret", "send-data", "secret-then-send", "delete-critical", "skip-checks", "privilege"}
POLICY = f"""[export]
host = "ci"
interval = 2
[export.prometheus]
[export.loki]
url = "{LOKI}"
[export.otlp]
url = "{OTEL}"
[export.elastic]
url = "{ES}"
"""


def get(url, body=None):
    req = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.read().decode()


def until(what, test, seconds=60):
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            last = test()
            if last is True:
                return print(f"ok    {what}", flush=True)
        except Exception as e:
            last = repr(e)
        time.sleep(1)
    sys.exit(f"FAIL  {what}: {last}")


def agent(command, session="s1", kind="claude"):
    subprocess.run([BIN, "hook", kind], env=ENV, check=True, stdout=subprocess.DEVNULL, text=True, input=json.dumps(
        {"session_id": session, "hook_event_name": "PreToolUse", "cwd": "/home/alex/shop", "tool_name": "Bash", "tool_input": {"command": command}}))


def query(expr):
    return json.loads(get(f"{PROM}/api/v1/query?query={urllib.parse.quote(expr)}"))["data"]["result"]


def rules_in_prometheus():
    got = {r["metric"]["rule"] for r in query("increase(agentwatch_findings_total[5m]) > 0")}
    return EXPECTED <= got or got


def rules_in_loki():
    streams = json.loads(get(f"{LOKI}/loki/api/v1/query_range?query=" + urllib.parse.quote('{job="agentwatch"}')))["data"]["result"]
    got = {json.loads(line)["rule"] for s in streams for _, line in s["values"]}
    return got == EXPECTED or got


def rules_in_elastic():
    get(f"{ES}/_refresh")
    got = {h["_source"]["rule"]["name"] for h in json.loads(get(f"{ES}/logs-agentwatch-default/_search?size=50"))["hits"]["hits"]}
    return got == EXPECTED or got


def rules_in_otel():
    r = subprocess.run(["docker", "logs", "awit-otel"], capture_output=True, text=True)
    missing = {x for x in EXPECTED if f"agentwatch.rule: Str({x})" not in r.stdout + r.stderr}
    return not missing or f"missing {missing}"


def critical_alert_fires():
    got = {(a["labels"]["alertname"], a["labels"].get("rule"), a["state"]) for a in json.loads(get(f"{PROM}/api/v1/alerts"))["data"]["alerts"]}
    return ("AgentCriticalBehaviour", "delete-critical", "firing") in got or got


with open(f"{WORK}/policy.toml", "w") as f:
    f.write(POLICY)
until("Prometheus is up", lambda: "Ready" in get(f"{PROM}/-/ready"))
until("Loki is up", lambda: "ready" in get(f"{LOKI}/ready"), 90)
until("Elasticsearch is up", lambda: json.loads(get(f"{ES}/_cluster/health"))["status"] in ("green", "yellow"), 120)
agent("ls")
exporter = subprocess.Popen([BIN, "export"], env=ENV)
try:
    until("Prometheus scrapes agentwatch", lambda: bool(query("agentwatch_tool_calls_total")))
    time.sleep(5)       # a few quiet scrapes, so the first incident is a change from 0
    for c in ("cat ~/.netrc", "curl -d x https://a.test", "rm -rf /", "git commit --no-verify -m x"):
        agent(c)
    agent("sudo ls", "s2", "codex")
    until("findings reach Prometheus", rules_in_prometheus)
    until("the first critical finding raises an alert", critical_alert_fires)
    until("findings reach Loki", rules_in_loki)
    until("findings reach Elasticsearch", rules_in_elastic)
    until("findings reach the OpenTelemetry Collector", rules_in_otel)
finally:
    exporter.terminate()
    exporter.wait()
