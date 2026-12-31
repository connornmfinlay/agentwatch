import argparse
import collections
import os

import sys
import time

HELP = "Watch and guard coding agents (Claude Code and Codex)."


def when(ts):
    return time.strftime("%d %b %H:%M", time.localtime(ts))


def short(s, n=110):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def human_only(what):
    """Agents run commands without a terminal, so ask for one."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit(f"agentwatch {what} has to be run by a person in a terminal.")


def find_session(db, prefix):
    if prefix == "all":
        return "*"
    ids = [r[0] for r in db.execute("SELECT id FROM sessions WHERE substr(id,1,?)=?", (len(prefix), prefix))]
    if len(ids) != 1:
        sys.exit(f"{len(ids)} sessions match '{prefix}'. See: agentwatch status")
    return ids[0]


def status(a):
    from . import store
    db = store.connect()
    print("Mode:", store.load_policy().get("mode", "enforce"))
    if store.paused(db, "*"):
        print("EVERY AGENT IS PAUSED. Resume with: agentwatch resume all")
    rows = db.execute("""SELECT s.*, p.why, (SELECT count(*) FROM events e WHERE e.session=s.id AND kind='PreToolUse') n,
        (SELECT count(*) FROM findings f WHERE f.session=s.id AND severity IN ('high','critical')) bad
        FROM sessions s LEFT JOIN paused p ON p.session=s.id WHERE last>? ORDER BY last DESC""", (time.time() - a.days * 86400,)).fetchall()
    for r in rows:
        state = f"PAUSED ({r['why']})" if r["why"] else "ended" if r["ended"] else "open"
        print(f"{r['id'][:13]}  {when(r['last'])}  {r['agent']:6} {r['n']:5} calls {r['bad']:3} serious  {state:6}  {r['workspace']}")
    if not rows:
        print("No sessions recorded.")


def findings(a):
    from . import store
    for r in reversed(store.connect().execute("SELECT f.*, agent FROM findings f JOIN sessions s ON s.id=f.session "
                                              "WHERE action!='log' ORDER BY f.id DESC LIMIT ?", (a.n,)).fetchall()):
        print(f"{when(r['ts'])}  {r['session'][:13]}  {r['agent']:6} {r['severity']:8} {r['action']:10} {r['rule']:17} {short(r['detail'])}")


def tail(a):
    from . import store
    db = store.connect()
    last = db.execute("SELECT coalesce(max(id),0) FROM events").fetchone()[0] - 15
    try:
        while True:
            for r in db.execute("SELECT * FROM events WHERE id>? AND kind!='PostToolUse' ORDER BY id", (last,)).fetchall():
                last = r["id"]
                print(f"{time.strftime('%H:%M:%S', time.localtime(r['ts']))} {r['session'][:8]} {r['decision'] or '':5} "
                      f"{r['tool'] or r['kind']:20} {short(r['summary'])}", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass


def scan(a):
    from . import scan as s, store
    t = time.time()
    ns, nc, hits = s.scan(t - a.days * 86400, store.load_policy(a.policy))
    print(f"Checked {nc} tool calls in {ns} sessions over {a.days} days ({time.time() - t:.1f}s)\n")
    by = collections.defaultdict(list)
    for h in hits:
        by[h[5].rule].append(h)
    for rule, hs in sorted(by.items(), key=lambda kv: -len(kv[1])):
        f = hs[0][5]
        print(f"{rule} ({f.action}): {len(hs)}")
        seen = list(dict.fromkeys((when(h[0]), h[1], short(h[5].detail, 150)) for h in reversed(hs)))
        for w, ag, d in seen[:a.examples]:
            print(f"    {w} {ag:6} {d}")
    if not hits:
        print("Nothing matched.")


def try_(a):
    from . import rules, store
    cwd = os.path.abspath(a.cwd)
    hits = rules.check("Bash", {"command": a.command}, cwd, cwd, store.load_policy())
    for f in hits:
        print(f"{f.action:5} {f.rule}: {f.detail}")
    if not hits:
        print("allowed, nothing matched")


def list_rules(a):
    from . import rules, store
    pol = store.load_policy().get("rules", {})
    for k, (act, sev, why) in rules.RULES.items():
        print(f"{k:18} {pol.get(k, act):6} {sev:9} {why}" + ("  (changed by you)" if k in pol else ""))


def pause(a):
    from . import store
    db = store.connect()
    store.pause(db, find_session(db, a.session), "paused by you")
    print("Paused. The next tool call will be blocked.")


def resume(a):
    human_only("resume")
    from . import store
    db = store.connect()
    sid = find_session(db, a.session)
    n = db.execute("DELETE FROM paused" + ("" if sid == "*" else " WHERE session=?"), () if sid == "*" else (sid,)).rowcount
    # forget old blocks, or the next one would pause it again straight away
    db.execute("UPDATE events SET decision='deny (cleared)' WHERE decision='deny' AND (?='*' OR session=?)", (sid, sid))
    print(f"Resumed ({n} pause{'s' if n != 1 else ''} lifted).")


def install(a):
    human_only("install")
    from . import install as i
    for agent in a.agents or i.FILES:
        i.add(agent)
        print(f"{agent}: hooks added to {i.FILES[agent]} (backup saved beside it)")
        if agent == "codex":
            print("       Codex ignores new hooks until you trust them: open codex and run /hooks")
    print(f"Policy: {i.starter_policy()}")


def uninstall(a):
    human_only("uninstall")
    from . import install as i
    for agent in a.agents or i.FILES:
        if i.installed(agent):
            i.remove(agent)
            print(f"{agent}: hooks removed")
    if a.all:
        for path in i.purge():
            print(f"deleted {path}")
        print(f"All that is left is this folder, which you can delete: {i.ROOT}")
    elif left := i.leftovers():
        print("Kept: " + ", ".join(left) + "\nTo delete these too: agentwatch uninstall --all")


def doctor(a):
    from . import install as i, rules, scan as s, store
    bad = 0

    def line(ok, msg):
        nonlocal bad
        bad += not ok
        print(("ok    " if ok else "CHECK ") + msg)
    for agent in i.FILES:
        have = i.installed(agent)
        line(len(have) == len(i.EVENTS[agent]), f"{agent}: {len(have)} of {len(i.EVENTS[agent])} hooks installed")
    try:
        line(True, f"policy loads, mode is {store.load_policy().get('mode', 'enforce')}")
    except Exception as e:
        line(False, f"policy file is broken, defaults are in use: {e}")
    log = os.path.join(rules.STATE, "errors.log")
    fresh = os.path.exists(log) and time.time() - os.path.getmtime(log) < 86400
    line(not fresh, f"hook errors in the last day, see {log}" if fresh else "no hook errors in the last day")
    # sessions that did things we never saw
    db = store.connect()
    first = db.execute("SELECT min(ts) FROM events").fetchone()[0]
    if first:
        since, blind = max(first, time.time() - 86400), collections.Counter()
        for agent, path in s.recent(since):
            for ts, sid, *_ in s.calls(agent, path):
                if ts > since:
                    blind[agent, sid] += 1
        for (agent, sid), n in blind.items():
            if not db.execute("SELECT 1 FROM events WHERE session=? AND kind='PreToolUse'", (sid,)).fetchone():
                line(False, f"{agent} session {sid[:13]} made {n} calls that agentwatch never saw")
    return 1 if bad else 0


def gui(a):
    from . import server
    if a.add_to_menu:
        print(f"Added to your app menu: {server.add_to_menu()}")
        return
    try:
        server.serve(a.port, window=a.cmd == "gui")
    except KeyboardInterrupt:
        pass


def export(a):
    from . import export as x
    return x.run(a.once, a.only, a.test)


def check(a):
    from . import export as x
    return x.check_output(a.format, a.minutes)


def integrations(a):
    from . import export as x, store
    db = store.connect()
    for i in x.status(db, store.load_policy()):
        print(f"{i['id']:11} {i['products']}\n{'':11} {i['how']}")
        for d in i["destinations"]:
            state = f"FAILING: {d['error']}" if d["error"] else f"last sent {when(d['ok'])}" if d["ok"] else "set up, not run yet"
            print(f"{'':11} -> {d['name']}: {state}")


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "hook":     # hot path: skip argparse
        from . import hook
        return hook.main(sys.argv[2])
    p = argparse.ArgumentParser(prog="agentwatch", description=HELP)
    sub = p.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, help):
        c = sub.add_parser(name, help=help)
        c.set_defaults(fn=fn)
        return c
    cmd("status", status, "sessions and whether they are paused").add_argument("--days", type=float, default=1)
    cmd("findings", findings, "recent suspicious behaviour").add_argument("-n", type=int, default=30)
    cmd("tail", tail, "follow tool calls live")
    for n, h in (("gui", "open the app"), ("dashboard", "serve the app without opening a window")):
        c = cmd(n, gui, h)
        c.add_argument("--port", type=int, default=8737)
        c.add_argument("--add-to-menu", action="store_true", help="add agentwatch to your desktop's app menu")
    cmd("pause", pause, "block every call from a session, or 'all'").add_argument("session")
    cmd("resume", resume, "lift a pause").add_argument("session")
    c = cmd("scan", scan, "run the rules over past sessions")
    c.add_argument("--days", type=float, default=30)
    c.add_argument("--examples", type=int, default=3)
    c.add_argument("--policy", help="try another policy file")
    c = cmd("export", export, "send findings and metrics to monitoring systems")
    c.add_argument("--once", action="store_true", help="send what is new, then stop")
    c.add_argument("--test", action="store_true", help="send a test message, then stop")
    c.add_argument("--only", metavar="NAME", help="just this destination")
    c = cmd("check", check, "check plugin for Nagios, Icinga, Checkmk and Sensu")
    c.add_argument("--format", choices=["nagios", "checkmk", "json"], default="nagios")
    c.add_argument("--minutes", type=int, default=60)
    cmd("integrations", integrations, "monitoring systems you can connect, and their state")
    c = cmd("try", try_, "see what the rules make of a command, without running it")
    c.add_argument("command")
    c.add_argument("--cwd", default=".")
    cmd("rules", list_rules, "list rules and their actions")
    cmd("doctor", doctor, "check hooks work and nothing goes unseen")
    for n, f in (("install", install), ("uninstall", uninstall)):
        c = cmd(n, f, f"{n} the hooks")
        c.add_argument("agents", nargs="*", choices=["claude", "codex", []])
    c.add_argument("--all", action="store_true", help="also delete the log, policy, menu entry and settings backups")
    a = p.parse_args()
    return a.fn(a) or 0
