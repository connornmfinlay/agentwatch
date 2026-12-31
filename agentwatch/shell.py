"""Split a shell command into simple commands, so rules look at what would run
rather than at text that happens to sit inside quotes or heredocs."""
import os
import re
from dataclasses import dataclass, field

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "done", "fi", "time"}
ASSIGN = re.compile(r"^[A-Za-z_]\w*\+?=")
# wrapper -> options that consume a following value
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"}, "doas": {"-u", "-C"}, "pkexec": {"--user"},
    "env": {"-u", "-C", "-S"}, "nohup": set(), "setsid": set(), "command": set(), "exec": {"-a"},
    "builtin": set(), "nice": {"-n"}, "ionice": {"-c", "-n"}, "timeout": {"-k", "-s"}, "stdbuf": {"-i", "-o", "-e"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-a", "-s", "-E"}, "systemd-inhibit": set(), "watch": {"-n"},
}
# Stand-ins for the output of $(..) and <(..). They survive being parsed again, so a rule can tell when decoded or
# downloaded text ends up being run.
DECODED, DOWNLOADED, _SUB = "\ue000", "\ue001", "\ue002"
INLINE_DECODE = re.compile(r"(?i)b(64|32|85)_?decode|decode_?(base)?64|fromhex|unhexlify|\batob\(|Buffer\.from\(.*(base64|hex)|\bpack\(")
ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


def show(text):
    """Text for people, without the stand-in characters."""
    return text.replace(DECODED, "$(decoded text)").replace(DOWNLOADED, "$(download)")


def _ansi_c(s):
    """The text of $'..', where \\x72 and \\162 both mean r."""
    def one(m):
        if m[1] or m[2]:
            code = int(m[1] or m[2], 16) if m[1] else int(m[2], 8)
            return chr(code) if code < 0x110000 else ""
        return ANSI_C.get(m[3], m[3])
    return re.sub(r"(?s)\\(?:(?:x|u|U)([0-9a-fA-F]{1,8})|([0-7]{1,3})|(.))", one, s)


@dataclass
class Cmd:
    argv: list
    wrappers: list = field(default_factory=list)
    writes: list = field(default_factory=list)   # output redirect targets
    reads: list = field(default_factory=list)    # input redirect targets
    piped_from: "Cmd | None" = None
    cwd: str = ""

    @property
    def name(self):
        return os.path.basename(self.argv[0]) if self.argv else ""

    @property
    def text(self):
        return " ".join([self.name] + self.argv[1:])

    @property
    def decodes(self):
        """Whether the output is text that was encoded, compressed or scrambled, so nobody could read it beforehand."""
        name, args, text = self.name, self.argv[1:], self.text
        if DECODED in text or name in ("rev", "tr", "uudecode", "gunzip", "zcat", "bzcat", "xzcat", "zstdcat"):
            return True
        if name in ("base64", "base32", "basenc", "gbase64", "gzip", "bzip2", "xz", "zstd", "openssl"):
            return any(a == "--decode" or a == "--decompress" or re.match(r"-[A-Za-z]*[dD]", a) for a in args)
        if name == "xxd":
            return any(re.match(r"-\w*r", a) for a in args)
        if name in ("echo", "printf"):
            return bool(re.search(r"\\(x[0-9a-fA-F]|0?[0-7]{3}|u[0-9a-fA-F])", text))
        return bool(re.match(r"(python[\d.]*|perl|ruby|node)$", name) and INLINE_DECODE.search(text))

    @property
    def downloads(self):
        return self.name in ("curl", "wget") or DOWNLOADED in self.text

    @property
    def upstream(self):
        """Commands piped into this one, nearest first."""
        src = self.piped_from
        while src:
            yield src
            src = src.piped_from


def _paren(s, i):
    """Index just past the ')' matching an already-open '('."""
    depth, q = 1, ""
    while i < len(s):
        c = s[i]
        if c == "\\" and q != "'":
            i += 2
            continue
        if q:
            if c == q:
                q = ""
        elif c in "'\"":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(s)


def _lex(s):
    """Yield ('word', text), ('op', op), ('sub', code) and ('heredoc', body)."""
    out, buf, has, pending, i, n = [], [], False, [], 0, len(s)

    def flush():
        nonlocal has
        if has:
            out.append(("word", "".join(buf)))
        buf.clear()
        has = False

    def subst(i):
        """Handle $(..) or `..` at i; return the new index, or None."""
        if s.startswith("$((", i):
            return None
        if s.startswith("$(", i):
            j = _paren(s, i + 2)
            out.append(("sub", s[i + 2:j - 1]))
        elif s[i] == "`":
            j = s.find("`", i + 1)
            j = n if j < 0 else j + 1
            out.append(("sub", s[i + 1:j - 1]))
        else:
            return None
        buf.append(_SUB)
        return j

    while i < n:
        c = s[i]
        if c == "\\":
            if s[i + 1:i + 2] != "\n":
                buf.append(s[i + 1:i + 2])
                has = True
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            j = n if j < 0 else j
            buf.append(s[i + 1:j])
            has, i = True, j + 1
        elif c == '"':
            has, i = True, i + 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n:
                    buf.append(s[i + 1] if s[i + 1] in '"\\$`\n' else s[i:i + 2])
                    i += 2
                    continue
                j = subst(i)
                if j is None:
                    buf.append(s[i])
                    i += 1
                else:
                    i = j
            i += 1
        elif s.startswith("$'", i):
            m = re.compile(r"(?s)(?:[^'\\]|\\.)*").match(s, i + 2)
            buf.append(_ansi_c(m[0]))
            has, i = True, m.end() + 1
        elif c in "$`" and (j := subst(i)) is not None:
            has, i = True, j
        elif c == "\n":
            flush()
            out.append(("op", "\n"))
            i += 1
            for delim, strip in pending:
                body = []
                while i < n:
                    j = s.find("\n", i)
                    j = n if j < 0 else j
                    line, i = s[i:j], j + 1
                    if (line.lstrip("\t") if strip else line) == delim:
                        break
                    body.append(line)
                out.append(("heredoc", "\n".join(body)))
            pending = []
        elif c in " \t\r":
            flush()
            i += 1
        elif c == "#" and not has:
            j = s.find("\n", i)
            i = n if j < 0 else j
        elif c in "<>" or (c == "&" and s[i + 1:i + 2] == ">"):
            if has and "".join(buf).isdigit():
                buf.clear()
                has = False
            flush()
            m = re.match(r"<<<|<<-?|<\(|>\(|&>>?|>>|>&|<&|>\||<>|[<>]", s[i:])
            op = m[0]
            i += len(op)
            if op in ("<<", "<<-"):
                m = re.match(r"[ \t]*(['\"\\]?)([^\s'\";|&<>()]+)['\"]?", s[i:])
                if m:
                    pending.append((m[2], op == "<<-"))
                    i += len(m[0])
            elif op in ("<(", ">("):
                j = _paren(s, i)
                out.append(("sub", s[i:j - 1]))
                buf.append(_SUB)
                has, i = True, j
            else:
                out.append(("op", op))
        elif c in ";&|()":
            flush()
            m = re.match(r"&&|\|\||\|&|;;|[;&|()]", s[i:])
            out.append(("op", m[0]))
            i += len(m[0])
        else:
            buf.append(c)
            has = True
            i += 1
    flush()
    return out


def expand(word, env, cwd):
    """Resolve ~ and known variables. Unknown variables stay as $NAME."""
    word = re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: env.get(m[1], m[0]), word)
    if word == "~" or word.startswith("~/"):
        word = env["HOME"] + word[1:]
    return word


def resolve(word, cwd):
    return os.path.normpath(os.path.join(cwd or "/", word))


def parse(s, cwd="/", env=None, depth=0):
    """Return every simple command in s, including nested ones."""
    env = dict(env or {"HOME": os.path.expanduser("~"), "USER": os.path.basename(os.path.expanduser("~"))})
    env["PWD"] = cwd
    cmds, words, writes, reads, redirect, prev, subs = [], [], [], [], None, None, []
    if depth > 5:
        return cmds

    def finish(op):
        nonlocal words, writes, reads, prev, cwd
        argv, wrappers = list(words), []
        while argv:
            if argv[0] in KEYWORDS:
                argv.pop(0)
            elif ASSIGN.match(argv[0]):
                k, v = argv.pop(0).split("=", 1)
                env[k.rstrip("+")] = v
            elif os.path.basename(argv[0]) in WRAPPERS and len(argv) > 1:
                w = os.path.basename(argv.pop(0))
                wrappers.append(w)
                while argv and argv[0].startswith("-"):
                    if argv.pop(0) in WRAPPERS[w] and argv:
                        argv.pop(0)
                if w == "timeout" and argv:
                    argv.pop(0)
            else:
                break
        cmd = None
        if argv or writes or reads or wrappers:
            cmd = Cmd(argv, wrappers, writes, reads, prev, cwd)
            cmds.append(cmd)
            if cmd.name in SHELLS:
                for k, a in enumerate(argv[1:], 1):
                    if re.fullmatch(r"-[a-z]*c", a) and k + 1 < len(argv):
                        cmds.extend(parse(argv[k + 1], cwd, env, depth + 1))
                        break
                else:
                    # a script that is written out in full: echo "rm -rf ~" | sh
                    if prev and prev.name in ("echo", "printf") and not prev.decodes:
                        cmds.extend(parse(" ".join(a for a in prev.argv[1:] if not re.match(r"-[neE]+$", a)), cwd, env, depth + 1))
            elif cmd.name == "eval":
                cmds.extend(parse(" ".join(argv[1:]), cwd, env, depth + 1))
            elif cmd.name == "cd" and len(argv) > 1:
                cwd = env["PWD"] = resolve(argv[-1], cwd)
        prev = cmd if op in ("|", "|&") else None
        words, writes, reads = [], [], []

    for kind, val in _lex(s):
        if kind == "sub":
            inner = parse(val, cwd, env, depth + 1)
            cmds.extend(inner)
            subs.append(DECODED if any(c.decodes for c in inner) else DOWNLOADED if any(c.downloads for c in inner) else "$()")
        elif kind == "heredoc":
            if cmds and cmds[-1].name in SHELLS:
                cmds.extend(parse(val, cwd, env, depth + 1))
        elif kind == "op":
            if val[0] in "<>" or val.startswith("&>"):
                redirect = val
            else:
                finish(val)
        else:
            while _SUB in val:
                val = val.replace(_SUB, subs.pop(0) if subs else "$()", 1)
            val = expand(val, env, cwd)
            if redirect:
                if redirect == "<<<" and words and any(os.path.basename(w) in SHELLS for w in words):
                    cmds.extend(parse(val, cwd, env, depth + 1))
                if redirect not in ("<<<", "<&") and not (redirect == ">&" and (val.isdigit() or val == "-")):
                    (reads if redirect == "<" else writes).append(resolve(val, cwd))
                redirect = None
            else:
                words.append(val)
    finish(";")
    return cmds
