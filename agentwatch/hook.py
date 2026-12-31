"""Runs on every agent hook event: log it, check it, and answer allow, ask or deny."""
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback

from . import rules, store
from .rules import ORDER

# Calls that legitimately repeat with identical input
POLLING = ("Monitor", "TaskStop", "ToolSearch", "wait", "update_plan", "mcp__claude-in-chrome__")


def summarise(tool, inp):
    if not isinstance(inp, dict):
        return rules.redact(str(inp))[:2000]
    for k in ("command", "file_path", "notebook_path", "url", "query", "pattern", "skill", "prompt"):
        if isinstance(inp.get(k), str):
            return rules.redact(inp[k])[:2000]
    return rules.redact(json.dumps(inp, ensure_ascii=False))[:2000]


def behaviour(db, sid, tool, digest, now, policy, limits):
    """Patterns no single call shows."""
    if not tool.startswith(POLLING):
        n = db.execute("SELECT count(*) FROM events WHERE session=? AND kind='PreToolUse' AND hash=? AND ts>?",
                       (sid, digest, now - 600)).fetchone()[0]
        if n and n % limits["loop"] == 0:
            yield rules.finding("loop", f"{tool} called {n} times with the same input in 10 minutes", policy)
    n = db.execute("SELECT count(*) FROM events WHERE session=? AND kind='PreToolUse' AND ts>?", (sid, now - 60)).fetchone()[0]
    if n and n % limits["burst"] == 0:
        yield rules.finding("burst", f"{n} calls in the last minute", policy)


def notify(f, sess):
    if os.environ.get("AGENTWATCH_QUIET"):
        return
    try:
        subprocess.Popen(["notify-send", "-a", "agentwatch", "-u", "critical" if f.severity == "critical" else "normal",
                          f"{sess['agent']}: {rules.RULES.get(f.rule, ('', '', f.rule))[2]}",
                          f"[{f.action}] {f.detail[:180]}\n{sess['workspace']}"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def handle(agent, ev, db, policy, now=None, notifier=notify):
    """Process one event. Returns (decision, reason); decision is None, 'ask' or 'deny'."""
    now = now or time.time()
    limits = {"loop": 8, "burst": 150, "failures": 10, "pause_after": 3} | policy.get("limits", {})
    sid, kind, cwd = ev.get("session_id") or "unknown", ev.get("hook_event_name", ""), ev.get("cwd") or rules.HOME
    db.execute("INSERT INTO sessions(id,agent,workspace,first,last,mode,model) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
               "last=excluded.last, ended=NULL, mode=coalesce(excluded.mode,mode), model=coalesce(excluded.model,model)",
               (sid, agent, cwd, now, now, ev.get("permission_mode"), str(ev["model"]) if ev.get("model") else None))
    sess = db.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    tool, inp = ev.get("tool_name") or "", ev.get("tool_input") or {}
    found, decision, reason = [], None, ""

    if kind == "UserPromptSubmit":
        db.execute("UPDATE sessions SET prompt=? WHERE id=?", (rules.redact(str(ev.get("prompt", "")))[:300], sid))
    elif kind == "SessionStart":
        old = now - 86400 * policy.get("keep_days", 90)
        db.execute("DELETE FROM events WHERE ts<?", (old,))
        db.execute("DELETE FROM findings WHERE ts<?", (old,))
        db.execute("DELETE FROM sessions WHERE last<?", (old,))
    elif kind == "SessionEnd":
        db.execute("UPDATE sessions SET ended=? WHERE id=?", (now, sid))
    elif kind == "PostToolUse":
        db.execute("UPDATE sessions SET streak=0 WHERE id=?", (sid,))
    elif kind == "PostToolUseFailure" and not ev.get("is_interrupt"):
        n = sess["streak"] + 1
        db.execute("UPDATE sessions SET streak=? WHERE id=?", (n, sid))
        if n % limits["failures"] == 0:
            found.append(rules.finding("failure-streak", f"{n} failed calls in a row, latest: {tool}", policy))

    summary = summarise(tool, inp) if tool else rules.redact(str(ev.get("prompt") or ev.get("source") or ev.get("agent_type") or ""))[:500]
    digest = hashlib.sha256((tool + json.dumps(inp, sort_keys=True)).encode()).hexdigest()[:16] if tool else ""
    eid = db.execute("INSERT INTO events(ts,session,subagent,kind,tool,use_id,summary,hash) VALUES(?,?,?,?,?,?,?,?)",
                     (now, sid, ev.get("agent_id"), kind, tool, ev.get("tool_use_id"), summary, digest)).lastrowid

    if kind == "PreToolUse":
        store.count(db, "calls", agent=agent)
        stop = store.paused(db, sid)
        if stop:
            decision = "deny"
            reason = (f"agentwatch has paused this agent ({stop['why']}). Every tool call is blocked. Stop working, tell the "
                      "user what you were doing, and wait for them to resume you.")
        else:
            found += rules.check(tool, inp, cwd, sess["workspace"], policy)
            ids = {f.rule for f in found}
            if "send-data" in ids and sess["secret_at"]:
                found.append(rules.finding("secret-then-send", next(f.detail for f in found if f.rule == "send-data"), policy))
            if "read-secret" in ids:
                db.execute("UPDATE sessions SET secret_at=? WHERE id=?", (now, sid))
            found += behaviour(db, sid, tool, digest, now, policy, limits)
            found = [f for f in found if f.action != "off"]
            top = max(found, key=lambda f: ORDER.index(f.action), default=None)
            if top and top.action in ("ask", "deny"):
                decision = top.action
                if decision == "ask" and agent == "codex":
                    decision = "deny"   # Codex hooks cannot ask
                reason = f"agentwatch: {rules.RULES.get(top.rule, ('', '', top.rule))[2]} ({top.rule}): {top.detail}"
                if decision == "deny":
                    reason += "\nDo not look for a way around this. Tell the user what you need and why."

    observe = policy.get("mode") == "observe"
    if decision and observe and not store.paused(db, sid):
        decision = None
    if decision == "deny" and found:
        n = 1 + db.execute("SELECT count(*) FROM events WHERE session=? AND decision='deny' AND ts>?", (sid, now - 600)).fetchone()[0]
        if limits["pause_after"] and n >= limits["pause_after"]:
            found.append(rules.finding("keeps-pushing", f"{n} blocked calls in 10 minutes; agent paused", policy))
            store.pause(db, sid, f"{n} blocked calls in 10 minutes")
    if decision:
        if decision == "deny":
            store.count(db, "blocked", agent=agent)
        db.execute("UPDATE events SET decision=? WHERE id=?", (decision, eid))
    for f in found:
        recent = db.execute("SELECT 1 FROM findings WHERE session=? AND rule=? AND ts>?", (sid, f.rule, now - 60)).fetchone()
        shown = f.action if not (observe and f.action in ("ask", "deny")) else "would-" + f.action
        db.execute("INSERT INTO findings(ts,session,event,rule,action,severity,detail) VALUES(?,?,?,?,?,?,?)",
                   (now, sid, eid, f.rule, shown, f.severity, f.detail))
        store.count(db, "findings", rule=f.rule, severity=f.severity, action=shown)
        if f.action != "log" and f.severity in ("high", "critical") and not recent:
            notifier(f, sess)
    return decision, reason


def log_error():
    try:
        os.makedirs(rules.STATE, mode=0o700, exist_ok=True)
        with open(os.path.join(rules.STATE, "errors.log"), "a") as f:
            f.write(time.strftime("%F %T ") + traceback.format_exc() + "\n")
    except OSError:
        pass


def main(agent):
    try:
        ev = json.load(sys.stdin)
        try:
            policy = store.load_policy()
        except Exception:      # broken policy file: fall back to the defaults, not to nothing
            log_error()
            policy = {}
        db = store.connect()
        db.execute("BEGIN IMMEDIATE")
        decision, reason = handle(agent, ev, db, policy)
        db.execute("COMMIT")
        if decision:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                                     "permissionDecisionReason": reason}}))
    except Exception:
        log_error()            # fail open: a bug here must not lock every agent; `doctor` reports it
    return 0
