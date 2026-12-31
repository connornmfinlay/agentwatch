"""Add or remove agentwatch in the agents' own hook settings, leaving other hooks alone."""
import glob
import json
import os
import shutil
import tempfile
import time

from .rules import CONFIG, HOME, ROOT, STATE

BIN = os.path.join(ROOT, "bin/agentwatch")
MENU = f"{HOME}/.local/share/applications/agentwatch.desktop"
FILES = {"claude": f"{HOME}/.claude/settings.json", "codex": f"{HOME}/.codex/hooks.json"}
EVENTS = {
    "claude": ["PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied", "SessionStart", "SessionEnd",
               "UserPromptSubmit", "SubagentStart", "SubagentStop", "ConfigChange"],
    "codex": ["PreToolUse", "PostToolUse", "SessionStart", "UserPromptSubmit", "SubagentStart", "SubagentStop", "Stop"],
}
SYNC = {"PreToolUse", "SessionStart", "SessionEnd"}
STARTER = '''# agentwatch policy. Changes apply to the next tool call.
mode = "enforce"        # "observe" records what would have been blocked, without blocking
keep_days = 90          # how long to keep the activity log

[limits]
loop = 8                # identical calls in 10 minutes before an alert
burst = 150             # calls in a minute before an alert
failures = 10           # failed calls in a row before an alert
pause_after = 3         # blocked calls in 10 minutes before the agent is paused (0 = never)

[rules]                 # off, log, alert, ask or deny. See `agentwatch rules`
# privilege = "deny"

[allow]                 # regexes for things a rule should ignore
# send-data = ["https://api\\\\.example\\\\.com"]

# [[custom]]
# id = "no-prod"
# match = "prod-cluster"
# action = "deny"
# severity = "high"
# why = "Agents must not touch production"

# [export.prometheus]   # send findings to monitoring systems: see docs/integrations.md
# port = 9837
'''


def _mine(group):
    return any(BIN in h.get("command", "") for h in group.get("hooks", []))


def _load(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def _save(path, data):
    path = os.path.realpath(path)
    if os.path.exists(path):
        shutil.copy2(path, f"{path}.agentwatch-{time.strftime('%Y%m%d-%H%M%S')}.bak")
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    if os.path.exists(path):
        shutil.copymode(path, tmp)
    os.replace(tmp, path)


def hooks_for(agent):
    """The hook does nothing if agentwatch has been deleted, so a leftover hook cannot get in an agent's way."""
    out = {}
    for ev in EVENTS[agent]:
        h = {"type": "command", "command": f"[ ! -x '{BIN}' ] || '{BIN}' hook {agent}", "timeout": 10}
        if ev not in SYNC:
            h["async"] = True
        out[ev] = [{"hooks": [h]}]
    return out


def installed(agent):
    hooks = _load(FILES[agent]).get("hooks", {})
    return [ev for ev in EVENTS[agent] if any(_mine(g) for g in hooks.get(ev, []))]


def remove(agent, save=True):
    data = _load(FILES[agent])
    hooks = data.get("hooks", {})
    for ev in list(hooks):
        kept = [g for g in hooks[ev] if not _mine(g)]
        if len(kept) != len(hooks[ev]):
            hooks[ev] = kept
            if not kept:
                del hooks[ev]
    if save:
        _save(FILES[agent], data)
    return data


def add(agent):
    data = remove(agent, save=False)
    for ev, groups in hooks_for(agent).items():
        data.setdefault("hooks", {}).setdefault(ev, []).extend(groups)
    _save(FILES[agent], data)


def starter_policy():
    path = os.path.join(CONFIG, "policy.toml")
    if not os.path.exists(path):
        os.makedirs(CONFIG, exist_ok=True)
        with open(path, "w") as f:
            f.write(STARTER)
    return path


def leftovers():
    """Everything agentwatch has put on this machine apart from its hooks and its own folder."""
    backups = [b for f in FILES.values() for b in glob.glob(glob.escape(os.path.realpath(f)) + ".agentwatch-*.bak")]
    return [p for p in [STATE, CONFIG, MENU, *backups] if os.path.lexists(p)]


def purge():
    gone = leftovers()
    for p in gone:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    return gone
