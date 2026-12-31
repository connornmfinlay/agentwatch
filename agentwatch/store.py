"""SQLite log of everything agents did. Secrets are redacted before they get here."""
import os
import sqlite3
import tomllib

from .rules import CONFIG, STATE

DB = os.environ.get("AGENTWATCH_DB") or os.path.join(STATE, "events.db")
POLICY = os.environ.get("AGENTWATCH_POLICY") or os.path.join(CONFIG, "policy.toml")
SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, agent TEXT, workspace TEXT, first REAL, last REAL,
  mode TEXT, model TEXT, prompt TEXT, ended REAL, secret_at REAL, streak INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, session TEXT, subagent TEXT, kind TEXT, tool TEXT,
  use_id TEXT, summary TEXT, hash TEXT, decision TEXT);
CREATE INDEX IF NOT EXISTS ev_session ON events(session, ts);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, ts REAL, session TEXT, event INTEGER, rule TEXT,
  action TEXT, severity TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS f_ts ON findings(ts);
CREATE TABLE IF NOT EXISTS paused(session TEXT PRIMARY KEY, ts REAL, why TEXT);
"""


def connect(path=None):
    path = path or DB
    if path != ":memory:":
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        if not os.path.exists(path):
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    db = sqlite3.connect(path, timeout=4, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA synchronous=NORMAL")
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.execute("PRAGMA user_version=1")
    return db


def load_policy(path=None):
    try:
        with open(path or POLICY, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        return {}


def pause(db, session, why):
    import time
    db.execute("INSERT OR REPLACE INTO paused VALUES(?,?,?)", (session, time.time(), why))


def paused(db, session):
    return db.execute("SELECT * FROM paused WHERE session IN (?, '*')", (session,)).fetchone()
