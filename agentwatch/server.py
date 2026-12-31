"""Local dashboard. It can pause agents but not resume them: an agent could reach this port too."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import store
from .rules import RULES


def state(db, session=None):
    now = time.time()
    rows = lambda q, *a: [dict(r) for r in db.execute(q, a)]
    where, args = ("WHERE f.session=?", (session,)) if session else ("", ())
    return {
        "now": now, "mode": store.load_policy().get("mode", "enforce"),
        "rules": {k: v[2] for k, v in RULES.items()},
        "sessions": rows("""SELECT s.*, p.why AS paused,
            (SELECT count(*) FROM events e WHERE e.session=s.id AND e.kind='PreToolUse') AS calls,
            (SELECT count(*) FROM events e WHERE e.session=s.id AND e.decision='deny') AS blocked,
            (SELECT count(*) FROM findings f WHERE f.session=s.id AND f.severity IN ('high','critical')) AS serious
            FROM sessions s LEFT JOIN paused p ON p.session=s.id WHERE s.last>? ORDER BY s.last DESC LIMIT 60""", now - 7 * 86400),
        "all_paused": bool(db.execute("SELECT 1 FROM paused WHERE session='*'").fetchone()),
        "findings": rows(f"""SELECT f.*, s.agent, s.workspace, e.summary, e.tool FROM findings f JOIN sessions s ON s.id=f.session
            LEFT JOIN events e ON e.id=f.event {where} ORDER BY f.id DESC LIMIT 100""", *args),
        "events": rows(f"""SELECT f.*, s.agent FROM events f JOIN sessions s ON s.id=f.session
            {where + ' AND' if where else 'WHERE'} f.kind NOT IN ('PostToolUse') ORDER BY f.id DESC LIMIT 200""", *args),
    }


class Handler(BaseHTTPRequestHandler):
    def _ok(self):
        port = self.server.server_address[1]
        if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return True
        self.send_error(403)       # stops other websites reaching this through DNS tricks
        return False

    def _send(self, body, ctype):
        self.send_response(200)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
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
            with open(os.path.join(os.path.dirname(__file__), "dashboard.html"), "rb") as f:
                self._send(f.read(), "text/html; charset=utf-8")
        elif path == "/api/state":
            db = store.connect()
            try:
                self._send(json.dumps(state(db, query.removeprefix("session=") or None)).encode(), "application/json")
            finally:
                db.close()
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._ok():
            return
        if self.path != "/api/pause" or self.headers.get("X-Agentwatch") != "1":
            return self.send_error(403)
        try:
            sid = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)))["session"]
            if not isinstance(sid, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        db = store.connect()
        store.pause(db, sid, "paused by you")
        db.close()
        self._send(b"{}", "application/json")

    def log_message(self, *a):
        pass


def serve(port):
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
