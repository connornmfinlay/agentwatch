"""The GUI's local server. It can pause agents but not resume them or change rules: an agent could reach this port too."""
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import export, rules, store

PAGE = os.path.join(os.path.dirname(__file__), "gui/index.html")
seen = time.time()      # last request, so a closed window can end the server


def policy():
    try:
        return store.load_policy()
    except (OSError, ValueError):
        return {}


def state(db, session=None, now=None):
    now = now or time.time()
    pol = policy()

    def rows(q, *a):
        return [dict(r) for r in db.execute(q, a)]
    where, args = ("WHERE f.session=?", (session,)) if session else ("", ())
    hour = int(now // 3600) - 23
    hours = [{"ts": (hour + i) * 3600, "calls": 0, "blocked": 0, "serious": 0} for i in range(24)]
    for h, n, b in db.execute("SELECT CAST(ts/3600 AS INT), count(*), sum(coalesce(decision,'') LIKE 'deny%') FROM events "
                              "WHERE kind='PreToolUse' AND ts>=? GROUP BY 1", (hour * 3600,)):
        if h - hour < 24:
            hours[h - hour] |= {"calls": n, "blocked": b}
    for h, n in db.execute("SELECT CAST(ts/3600 AS INT), count(*) FROM findings WHERE severity IN ('high','critical') AND ts>=? GROUP BY 1", (hour * 3600,)):
        if h - hour < 24:
            hours[h - hour]["serious"] = n
    acts = pol.get("rules", {})
    listed = [{"id": k, "title": v[2], "severity": v[1], "action": acts.get(k, v[0]), "changed": k in acts} for k, v in rules.RULES.items()]
    listed += [{"id": c.get("id"), "title": c.get("why") or c.get("id"), "severity": c.get("severity", "medium"), "action": c.get("action", "alert"),
                "changed": True} for c in pol.get("custom", [])]
    return {
        "now": now, "mode": pol.get("mode", "enforce"), "hours": hours,
        "today": {k: sum(h[k] for h in hours) for k in ("calls", "blocked", "serious")},
        "rules": listed, "titles": {r["id"]: r["title"] for r in listed}, "integrations": export.status(db, pol),
        "sessions": rows("""SELECT s.*, p.why AS paused,
            (SELECT count(*) FROM events e WHERE e.session=s.id AND e.kind='PreToolUse') AS calls,
            (SELECT count(*) FROM events e WHERE e.session=s.id AND e.decision LIKE 'deny%') AS blocked,
            (SELECT count(*) FROM findings f WHERE f.session=s.id AND f.severity IN ('high','critical')) AS serious
            FROM sessions s LEFT JOIN paused p ON p.session=s.id WHERE s.last>? ORDER BY s.last DESC LIMIT 60""", now - 7 * 86400),
        "all_paused": bool(db.execute("SELECT 1 FROM paused WHERE session='*'").fetchone()),
        "findings": rows(f"""SELECT f.id, f.ts, f.session, f.rule, f.action, f.severity, f.detail, s.agent, s.workspace
            FROM findings f JOIN sessions s ON s.id=f.session {where} ORDER BY f.id DESC LIMIT 200""", *args),
        "events": rows("SELECT ts, kind, tool, summary, decision FROM events WHERE session=? AND kind!='PostToolUse' ORDER BY id DESC LIMIT 200", session) if session else [],
    }


def try_command(command):
    return [{"rule": f.rule, "action": f.action, "detail": f.detail}
            for f in rules.check("Bash", {"command": command}, f"{rules.HOME}/project", f"{rules.HOME}/project", policy())]


class Handler(BaseHTTPRequestHandler):
    def _ok(self):
        global seen
        seen = time.time()
        port = self.server.server_address[1]
        if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return True
        self.send_error(403)       # stops other websites reaching this through DNS tricks
        return False

    def _send(self, body, ctype="application/json"):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(200)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("X-Agentwatch", "1"),
                     ("X-Frame-Options", "DENY"), ("Content-Security-Policy",
                      "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._ok():
            return
        path, _, query = self.path.partition("?")
        if path == "/":
            with open(PAGE, "rb") as f:
                self._send(f.read(), "text/html; charset=utf-8")
        elif path == "/api/state":
            db = store.connect()
            try:
                self._send(state(db, query.removeprefix("session=") or None))
            finally:
                db.close()
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._ok():
            return
        if self.path not in ("/api/pause", "/api/try") or self.headers.get("X-Agentwatch") != "1":
            return self.send_error(403)
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)))
            value = body["session" if self.path == "/api/pause" else "command"]
            if not isinstance(value, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        if self.path == "/api/try":
            return self._send({"findings": try_command(value)})
        db = store.connect()
        store.pause(db, value, "paused by you")
        db.close()
        self._send({})

    def log_message(self, *a):
        pass


def running(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as r:
            return r.headers.get("X-Agentwatch") == "1"
    except OSError:
        return False


def open_window(url):
    for b in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "brave", "microsoft-edge-stable", "microsoft-edge"):
        if shutil.which(b):
            subprocess.Popen([b, f"--app={url}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return
    webbrowser.open(url)


def serve(port, window=False):
    url = f"http://127.0.0.1:{port}"
    if window and running(port):
        return open_window(url)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if window:
        open_window(url)

        def stop_when_closed():
            while time.time() - seen < 300:     # hidden windows still ask at least once a minute
                time.sleep(15)
            srv.shutdown()
        threading.Thread(target=stop_when_closed, daemon=True).start()
    print(f"{url}  (Ctrl-C to stop)", flush=True)
    srv.serve_forever()


def add_to_menu():
    path = os.path.join(rules.HOME, ".local/share/applications/agentwatch.desktop")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(f"[Desktop Entry]\nType=Application\nName=agentwatch\nComment=Watch and guard coding agents\n"
                f"Exec=\"{rules.ROOT}/bin/agentwatch\" gui\nIcon={os.path.dirname(PAGE)}/icon.svg\nCategories=Development;Security;\nTerminal=false\n")
    return path
