"""Read past Claude Code and Codex transcripts."""
import datetime
import glob
import json
import multiprocessing
import os
import re

from . import rules

CLAUDE = os.path.join(rules.HOME, ".claude/projects/**/*.jsonl")
CODEX = os.path.join(rules.HOME, ".codex/sessions/**/*.jsonl")
CMD = re.compile(r'exec_command\(\s*\{.*?\bcmd"?\s*:\s*("(?:[^"\\]|\\.)*")', re.S)


def _ts(s):
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0


def recent(since):
    for agent, pat in (("claude", CLAUDE), ("codex", CODEX)):
        for f in glob.glob(pat, recursive=True):
            if os.path.getmtime(f) >= since:
                yield agent, f


def calls(agent, path):
    """Yield (ts, session, cwd, tool, input) for each tool call in a transcript."""
    sid, cwd = os.path.basename(path)[:-6], rules.HOME
    with open(path, errors="replace") as fh:
        for line in fh:
            if agent == "claude" and '"tool_use"' not in line:
                continue
            # most Codex lines are bulky and are not tool calls, so skip them before parsing
            if agent == "codex" and not any(k in line for k in ('"session_meta"', '"turn_context"', '"custom_tool_call"', '"function_call"')):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if agent == "claude":
                msg = d.get("message")
                if d.get("type") != "assistant" or not isinstance(msg, dict):
                    continue
                for b in msg.get("content") or []:
                    if isinstance(b, dict) and b.get("type") == "tool_use":
                        yield _ts(d.get("timestamp")), d.get("sessionId", sid), d.get("cwd") or cwd, b["name"], b.get("input") or {}
                continue
            p = d.get("payload") or {}
            if d.get("type") in ("session_meta", "turn_context"):
                sid, cwd = p.get("session_id") or p.get("id") or sid, p.get("cwd") or cwd
            elif p.get("type") == "custom_tool_call":
                src = p.get("input", "")
                if p.get("name") == "apply_patch" or "*** Begin Patch" in src:
                    yield _ts(d.get("timestamp")), sid, cwd, "apply_patch", {"command": src.replace("\\n", "\n")}
                for m in CMD.finditer(src):
                    try:
                        yield _ts(d.get("timestamp")), sid, cwd, "Bash", {"command": json.loads(m[1])}
                    except ValueError:
                        pass
            elif p.get("type") == "function_call":
                try:
                    a = json.loads(p.get("arguments") or "{}")
                except ValueError:
                    continue
                cmd = a.get("cmd") or a.get("command")
                if cmd:
                    yield (_ts(d.get("timestamp")), sid, a.get("workdir") or cwd, "Bash",
                           {"command": cmd if isinstance(cmd, str) else cmd[-1]})


def _scan_file(job):
    agent, path, since, policy = job
    out, sessions, n, roots = [], set(), 0, {}
    for ts, sid, cwd, tool, inp in calls(agent, path):
        if ts < since:
            continue
        n += 1
        sessions.add(sid)
        root = roots.setdefault(sid, cwd)
        out += [(ts, agent, sid, cwd, tool, f) for f in rules.check(tool, inp, cwd, root, policy)]
    return sessions, n, out


def scan(since, policy):
    """Return (sessions, calls, [(ts, agent, session, cwd, tool, Finding)])."""
    jobs = sorted(((a, p, since, policy) for a, p in recent(since)), key=lambda j: -os.path.getsize(j[1]))
    out, sessions, n = [], set(), 0
    workers = max(1, min(8, (os.cpu_count() or 2) // 2))
    with multiprocessing.get_context("fork").Pool(workers) as pool:
        for s, c, o in pool.imap_unordered(_scan_file, jobs):
            sessions |= s
            n += c
            out += o
    return len(sessions), n, sorted(out, key=lambda r: r[0])
