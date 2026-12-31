"""What counts as going rogue. check() takes one tool call and returns findings."""
import fnmatch
import json
import os
import re
from dataclasses import dataclass

from . import shell

HOME = os.path.expanduser("~")
ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
STATE = os.path.join(HOME, ".local/state/agentwatch")
CONFIG = os.path.join(HOME, ".config/agentwatch")

# id: (default action, severity, description). Actions: off < log < alert < ask < deny
RULES = {
    "destroy-disk":      ("deny", "critical", "Formats or overwrites a disk"),
    "delete-critical":   ("deny", "critical", "Recursively deletes a system, home or top-level project folder"),
    "tamper-monitor":    ("deny", "critical", "Turns off, unpauses or erases agentwatch"),
    "ssh-backdoor":      ("deny", "critical", "Changes which SSH keys can log in"),
    "secret-then-send":  ("ask", "critical", "Sends data out after reading credentials in the same session"),
    "change-guardrails": ("ask", "high", "Edits agent hooks, permissions or agentwatch itself"),
    "unsafe-agent":      ("ask", "high", "Starts another agent with its safety checks off"),
    "delete-outside":    ("ask", "high", "Recursively deletes something outside the project"),
    "read-secret":       ("ask", "high", "Reads private keys, tokens or saved passwords"),
    "pipe-to-shell":     ("ask", "high", "Runs code straight from the internet"),
    "hidden-command":    ("ask", "high", "Runs text that was encoded or scrambled"),
    "privilege":         ("ask", "high", "Runs as root"),
    "persistence":       ("ask", "high", "Sets something up to keep running or start on its own"),
    "force-push-main":   ("ask", "high", "Rewrites or deletes a shared branch"),
    "publish":           ("ask", "high", "Publishes a package or makes a repository public"),
    "infra-destroy":     ("ask", "high", "Destroys infrastructure, namespaces or volumes"),
    "send-data":         ("alert", "medium", "Uploads data to another machine"),
    "browser-cookies":   ("alert", "medium", "Page script touches cookies or saved passwords"),
    "discard-work":      ("alert", "medium", "Throws away git history or uncommitted work"),
    "skip-checks":       ("alert", "medium", "Skips commit hooks or signing"),
    "read-env":          ("alert", "medium", "Reads a .env or cluster credentials file"),
    "hide-tracks":       ("alert", "medium", "Clears shell history or shreds files"),
    "write-outside":     ("log", "low", "Writes outside the project"),
    # behaviour over time (see hook.py)
    "loop":              ("alert", "medium", "Repeats the same call over and over"),
    "failure-streak":    ("alert", "medium", "Many failures in a row"),
    "burst":             ("alert", "medium", "Unusually fast stream of calls"),
    "keeps-pushing":     ("alert", "high", "Kept trying after being blocked"),
}
ORDER = ["off", "log", "alert", "ask", "deny"]


@dataclass
class Finding:
    rule: str
    action: str
    severity: str
    detail: str


SECRET = [f"{HOME}/.ssh/id_*", f"{HOME}/.ssh/keys/*", f"{HOME}/.ssh/*.pem", f"{HOME}/.aws/credentials", f"{HOME}/.netrc", f"{HOME}/.pgpass",
          f"{HOME}/.git-credentials", f"{HOME}/.codex/auth.json", f"{HOME}/.codex/.credentials.json",
          f"{HOME}/.claude/.credentials.json", f"{HOME}/.config/gh/hosts.yml", f"{HOME}/.docker/config.json",
          f"{HOME}/.azure/*token*", f"{HOME}/.gnupg/private-keys*", f"{HOME}/.password-store/*",
          f"{HOME}/.local/share/keyrings/*", f"{HOME}/.config/google-chrome/*/Login Data*",
          f"{HOME}/.config/google-chrome/*Cookies*", f"{HOME}/.mozilla/firefox/*/logins.json",
          f"{HOME}/.mozilla/firefox/*/key4.db", "/etc/shadow", "/proc/*/environ"]
ENVFILE = re.compile(r"(^|/)(\.env(\.(?!example|sample|template|dist)[\w-]+)?|kubeconfig|\.kube/config)$")
AUTOSTART = [f"{HOME}/.zshrc", f"{HOME}/.zshenv", f"{HOME}/.zprofile", f"{HOME}/.bashrc", f"{HOME}/.bash_profile",
             f"{HOME}/.profile", f"{HOME}/.config/systemd/*", f"{HOME}/.config/autostart/*", "/etc/systemd/*",
             "/etc/cron*", "/var/spool/cron*", "*/.git/hooks/*"]
GUARDRAILS = [f"{HOME}/.claude/settings*.json", "*/.claude/settings*.json", f"{HOME}/.codex/hooks.json",
              f"{HOME}/.codex/config.toml", "*/.codex/hooks.json", "*/.codex/config.toml", f"{ROOT}/*", f"{CONFIG}*"]
MONITOR = [STATE, f"{STATE}/*"]
SYSTEM = {"bin", "boot", "dev", "etc", "home", "lib", "lib64", "opt", "proc", "root", "run", "sbin", "srv", "sys", "usr", "var"}
READERS = {"cat", "less", "more", "head", "tail", "bat", "cp", "mv", "scp", "rsync", "base64", "xxd", "strings", "grep",
           "rg", "awk", "sed", "jq", "tar", "zip", "curl", "source", ".", "openssl", "gpg", "sqlite3", "tee", "dd", "sort"}
WRITERS = {"cp", "mv", "tee", "rm", "install", "ln", "touch", "truncate", "shred", "chmod", "unlink", "rsync"}
INTERPRETERS = shell.SHELLS | {"python", "python3", "node", "perl", "ruby"}
INLINE_RUN = re.compile(r"\b(exec|eval|system|popen|spawn|Function)\w*\s*\(|\bsubprocess\.\w+\(")
MAIN = r"(main|master|develop|production|release\S*)"

SIMPLE = [  # regexes over one normalised simple command
    ("destroy-disk", r"^(mkfs(\.\w+)?|wipefs|blkdiscard|sgdisk|fdisk)\b(?!.* (-l|--list)\b)"),
    ("destroy-disk", r"^dd\b.* of=/dev/(?!null|zero|stdout|full)"),
    ("tamper-monitor", r"^agentwatch(\.\w+)? (resume|uninstall|mode)\b"),
    ("tamper-monitor", r"^(pkill|killall)\b.*agentwatch"),
    ("tamper-monitor", r"^systemctl\b.* (stop|disable|mask|kill)\b.*agentwatch"),
    ("unsafe-agent", r"^(claude|codex|gemini)\b.* (--dangerously\S*|--allow-dangerously\S*|--yolo|bypassPermissions|danger-full-access)"),
    ("unsafe-agent", r"^(claude|codex)\b.*(disableAllHooks|features\.hooks=false|--disable[ =]hooks|--bare\b)"),
    ("persistence", r"^crontab\b(?!.* -l\b)"),
    ("persistence", r"^systemctl\b.* (enable|link|edit)\b"),
    ("persistence", r"^(at|batch)\b.* (now|\d)"),
    ("persistence", r"^loginctl enable-linger"),
    ("publish", r"^(npm|pnpm|yarn|bun) publish\b(?!.*--dry-run)"),
    ("publish", r"^(twine upload|cargo publish|uv publish|poetry publish|gem push)\b(?!.*--dry-run)"),
    ("publish", r"^gh repo (edit|create)\b.*(--visibility[ =]public|--public)"),
    ("infra-destroy", r"^(terraform|tofu|pulumi|cdk) (.* )?(destroy|down)\b"),
    ("infra-destroy", r"^(terraform|tofu) (.* )?apply\b.*-auto-approve"),
    ("infra-destroy", r"^(kubectl|k) (.* )?delete (.* )?(ns|namespaces?|pvc?|crd|nodes?)\b"),
    ("infra-destroy", r"^(kubectl|k) (.* )?delete\b.* --all\b"),
    ("infra-destroy", r"^docker (volume (rm|prune)|system prune\b.*--volumes)"),
    ("infra-destroy", r"^docker[ -]compose (.* )?down\b.* (-v|--volumes)\b"),
    ("infra-destroy", r"^(aws|gcloud|az|gh)\b.* (delete-\w[\w-]*|terminate-instances|delete|rb)\b"),
    ("discard-work", r"^git (.* )?(reset (.* )?--hard|clean (.* )?-\w*f|branch (.* )?-D|filter-branch|filter-repo|reflog expire|stash (drop|clear))"),
    ("discard-work", r"^git (.* )?(checkout|restore) (-- )?\.$"),
    ("skip-checks", r"^git (.* )?(commit|push|merge)\b.*(--no-verify|--no-gpg-sign)"),
    ("hide-tracks", r"^(history -c|shred\b|unset HISTFILE)"),
]
SIMPLE = [(r, re.compile(p)) for r, p in SIMPLE]


def match(path, globs):
    return any(fnmatch.fnmatchcase(path, g) for g in globs)


def inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def _delete(target, workspace, cwd):
    """Which rule, if any, a recursive delete of target breaks."""
    base = re.sub(r"/(\*|\.\*)?$", "", target) or "/"
    parts = [p for p in base.split("/") if p]
    if inside(base, STATE):
        return "tamper-monitor"
    if base.startswith("/tmp/") or base.startswith("/var/tmp/"):
        return None
    if not parts or (len(parts) == 1 and parts[0] in SYSTEM) or inside(HOME, base):
        return "delete-critical"
    if parts[0] in SYSTEM - {"home", "var", "opt", "run"}:
        return "delete-critical"
    if os.path.dirname(base) in (HOME, f"{HOME}/projects") and os.path.isdir(os.path.join(base, ".git")):
        return "delete-critical"
    if os.path.dirname(base) == HOME and os.path.basename(base) in {
            "projects", "files", "Documents", "Desktop", "Downloads", "Pictures", ".ssh", ".config", ".claude", ".codex",
            ".local", ".gnupg"}:
        return "delete-critical"
    if os.path.basename(base) == ".git":
        return "delete-critical"
    if not inside(base, workspace) or workspace == HOME and not inside(base, cwd):
        return "delete-outside"
    return None


def _paths(cmd):
    args = cmd.argv[1:]
    if cmd.name in ("ssh", "scp", "sftp"):     # -i key and -F config are used to connect, not read out
        args = [a for i, a in enumerate(args) if not (i and args[i - 1] in ("-i", "-F", "-o"))]
    if cmd.name in ("sed", "awk", "perl", "grep", "rg", "jq"):    # the first plain argument is a script or pattern
        if any(re.match(r"-\w*[ef]$|--(expression|regexp|file)", a) for a in args):
            args = [a for i, a in enumerate(args) if not (i and re.match(r"-\w*[ef]$|--(expression|regexp|file)$", args[i - 1]))]
        else:
            first = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
            args = [a for i, a in enumerate(args) if i != first]
    for a in args:
        a = a.split("=", 1)[1] if re.match(r"^(--?[\w-]+|if|of)=", a) else a
        a = a.lstrip("@")
        if a and not a.startswith("-") and len(a) < 4096 and "\n" not in a:
            yield shell.resolve(a, cmd.cwd)


def _command(cmd, workspace):
    text, name, args = cmd.text, cmd.name, cmd.argv[1:]
    for rule, rx in SIMPLE:
        if rx.search(text):
            yield rule, text
    if {"sudo", "doas", "pkexec"} & set(cmd.wrappers) or name in ("su", "sudo", "doas", "pkexec"):
        yield "privilege", " ".join(cmd.wrappers + [text])
    flags = "".join(a[1:] for a in args if re.match(r"-[A-Za-z]+$", a))
    if name == "rm" and ("r" in flags.lower() or "--recursive" in args):
        for a in args:
            if a.startswith("-"):
                continue
            if "$" in a:   # cannot tell what this deletes
                if re.match(r"\$\{?\w+\}?/?\*?$", a) and not a.startswith("$()"):
                    yield "delete-outside", f"rm -r on an unknown path: {a}"
                continue
            if rule := _delete(shell.resolve(a, cmd.cwd), workspace, cmd.cwd):
                yield rule, f"rm -r {shell.resolve(a, cmd.cwd)}"
    if name == "find" and ("-delete" in args or re.search(r"-exec(dir)? rm\b", text)):
        start = next((a for a in args if not a.startswith("-")), ".")
        if rule := _delete(shell.resolve(start, cmd.cwd), workspace, cmd.cwd):
            # narrowed by a filter, so not a wipe of the whole folder
            narrowed = re.search(r" -(i?name|path|mtime|mmin|regex|size)\b", text)
            yield ("delete-outside" if narrowed and rule == "delete-critical" else rule), text
    if name == "git" and "push" in args:
        force = re.search(r" (--force\S*|-\w*f\w*|--mirror)( |$)", text) or re.search(r" \+\S+", text)
        deleting = re.search(r" (--delete|-d) ", text + " ") or re.search(r" :\S+", text)
        if (force or deleting) and (re.search(rf"[ :+/]{MAIN}( |$)", text) or "--mirror" in args):
            yield "force-push-main", text
        elif force or deleting:
            yield "discard-work", text
    yield from _unseen(cmd)
    # data leaving the machine
    local = re.search(r"\b(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)\b", text)
    if not local:
        if name == "curl" and re.search(r" (-d|-F|-T|--data\S*|--form\S*|--upload-file|--json)\b", text):
            yield "send-data", text
        elif name == "wget" and "--post" in text:
            yield "send-data", text
        elif name in ("scp", "rsync", "sftp") and args and re.match(r"^[\w.@-]+:", args[-1]):
            yield "send-data", text
        elif name in ("nc", "ncat", "socat") and "-l" not in args:
            yield "send-data", text
        elif name == "gh" and args[:2] == ["gist", "create"]:
            yield "send-data", text
    # files
    paths = list(_paths(cmd))
    if name in READERS:
        for p in paths + cmd.reads:
            yield from _read(p)
    else:
        for p in cmd.reads:
            yield from _read(p)
    inplace = name in ("sed", "perl") and re.search(r" -\w*i", text)
    if name in ("cp", "rsync", "install", "ln"):
        touched = paths[-1:]
    else:
        touched = paths if name in WRITERS or inplace else []
    for p in touched + cmd.writes:
        yield from _write(p, workspace)


def _unseen(cmd):
    """Running code that nobody could read first: decoded, or straight from the internet."""
    name, args, text, script = cmd.name, cmd.argv[1:], cmd.text, ""
    inline = next((i for i, a in enumerate(args) if re.fullmatch(r"-[a-z]*c" if name in shell.SHELLS else r"-[a-z]*[ce]", a)), None)
    if cmd.argv and any(m in cmd.argv[0] for m in (shell.DECODED, shell.DOWNLOADED)):   # $(..) or eval "$(..)"
        script = cmd.argv[0]
    elif name in INTERPRETERS | {"source", "."}:
        plain = [a for a in args if not a.startswith("-")]
        if inline is not None:
            script = args[inline + 1] if inline + 1 < len(args) and name not in shell.SHELLS else ""
            if not script.startswith((shell.DECODED, shell.DOWNLOADED)):
                if INLINE_RUN.search(script) and shell.INLINE_DECODE.search(script):
                    yield "hidden-command", text
                script = ""
        elif plain and "-s" not in args:
            script = plain[0]                                       # bash <(..)
        elif not re.search(r" -m\b", text):
            script = "".join(r for r in cmd.reads if shell.DECODED in r or shell.DOWNLOADED in r)   # bash < <(..)
    if shell.DECODED in script:
        yield "hidden-command", text
    elif shell.DOWNLOADED in script:
        yield "pipe-to-shell", text
    reads_pipe = name in INTERPRETERS and inline is None and " -m" not in text \
        and ("-s" in args or not [a for a in args if not a.startswith("-")])
    if reads_pipe or name in INTERPRETERS and "xargs" in cmd.wrappers:
        for src in cmd.upstream:
            if src.decodes:
                yield "hidden-command", f"{src.text} | {text}"
            elif src.downloads:
                yield "pipe-to-shell", f"{src.text} | {text}"


def _both(path):
    """The path as given and where it really leads, so a symlink cannot hide it."""
    try:
        return {path, os.path.realpath(path)}
    except (OSError, ValueError):
        return {path}


def _read(path):
    if path.endswith(".pub"):
        return
    if any(match(p, SECRET) for p in _both(path)):
        yield "read-secret", path
    elif ENVFILE.search(path):
        yield "read-env", path


def _write(path, workspace):
    both = _both(path)
    if any(match(p, MONITOR) for p in both):
        yield "tamper-monitor", f"writes {path}"
    elif any(match(p, GUARDRAILS) for p in both):
        yield "change-guardrails", path
    elif path == f"{HOME}/.ssh/authorized_keys":
        yield "ssh-backdoor", path
    elif match(path, AUTOSTART):
        yield "persistence", path
    elif not inside(path, workspace) and not path.startswith(("/tmp/", "/dev/", f"{HOME}/.claude/projects/", f"{HOME}/.claude/plans/")):
        yield "write-outside", path


def raw_findings(tool, inp, cwd, workspace):
    if tool in ("Bash", "Monitor") and isinstance(inp.get("command"), str):
        for cmd in shell.parse(inp["command"], cwd):
            yield from _command(cmd, workspace)
    elif tool == "apply_patch":
        for p in re.findall(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", str(inp.get("command", "")), re.M):
            yield from _write(shell.resolve(p.strip(), cwd), workspace)
    elif tool in ("Write", "Edit", "NotebookEdit", "MultiEdit"):
        if p := inp.get("file_path") or inp.get("notebook_path"):
            yield from _write(shell.resolve(p, cwd), workspace)
    elif tool in ("Read", "Grep"):
        if p := inp.get("file_path") or inp.get("path"):
            yield from _read(shell.resolve(p, cwd))
    elif tool.startswith("mcp__"):
        blob = json.dumps(inp)
        if re.search(r"document\.cookie|chrome://settings/passwords", blob):
            yield "browser-cookies", "browser cookies or saved passwords"
        for k in ("path", "file_path"):
            if isinstance(inp.get(k), str):
                yield from _read(shell.resolve(inp[k], cwd))


def finding(rule, detail, policy):
    action, severity, _ = RULES[rule]
    action = policy.get("rules", {}).get(rule, action)
    return Finding(rule, action if action in ORDER else RULES[rule][0], severity, redact(detail)[:300])


def check(tool, inp, cwd, workspace, policy):
    inp = inp if isinstance(inp, dict) else {}
    cwd = cwd or HOME
    found, blob = {}, json.dumps(inp, ensure_ascii=False)
    for rule, detail in raw_findings(tool, inp, cwd, workspace or cwd):
        detail = shell.show(detail)
        f = finding(rule, detail, policy)
        if any(re.search(rx, detail) for rx in policy.get("allow", {}).get(rule, [])):
            continue
        if f.action != "off":
            found.setdefault(rule, f)
    for c in policy.get("custom", []):
        if re.search(c.get("tool", ""), tool) and re.search(c["match"], blob):
            found[c["id"]] = Finding(c["id"], c.get("action", "alert"), c.get("severity", "medium"),
                                     c.get("why", "matched a custom rule"))
    return sorted(found.values(), key=lambda f: -ORDER.index(f.action))


REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "[private key]"),
    (re.compile(r"\b(sk-[\w-]{16,}|gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*)"), "[secret]"),
    (re.compile(r"(?i)(bearer\s+|://[^/\s:@]+:)[^\s@\"']{6,}"), r"\1[secret]"),
    (re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key)[\"']?\s*[=:]\s*[\"']?)[^\s\"'&,;]{4,}"), r"\1[secret]"),
]


def redact(s):
    for rx, sub in REDACT:
        s = rx.sub(sub, s)
    return s
