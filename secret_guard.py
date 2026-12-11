#!/usr/bin/env python3
"""secret-guard: PreToolUse hook that keeps .env / parameters.yml / key material away from the agent.

Allows: checking/setting variables through `envctl` (never prints values).
Denies: reading, grepping, editing or dumping protected files and environment dumps;
literal credentials on the command line; running unreviewed scripts that read secrets;
MCP / other tools that are pointed at protected files.
Exception: protected files committed to git and unchanged vs HEAD (committed files never
hold real secrets by policy) - see common.tracked_clean.

Output protocol: deny -> JSON hookSpecificOutput.permissionDecision="deny".
Allow -> no output, exit 0 (normal permission rules still apply; we never auto-approve).

Threat model: accidental exposure by a cooperative agent (cat .env while debugging,
debug:container --parameters, docker inspect ...). A determined adversary can evade
string matching; use OS-level sandboxing / not having secrets on disk for that.
"""
import collections
import fnmatch
import glob as globmod
import json
import os
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
from common import (CANONICAL_NAMES, _git, KNOWN_TOKENS, ScanTruncated, committed_has_secret, scan_cap,  # noqa: E402
                    dirty_tracked_protected, find_protected, git_config_bool, is_config_file, is_protected, is_secret,
                    is_secret_path, is_strict, load_config, mention_forms, mentioned_protected, resolves_to_secret,
                    rev_in_stash, stash_protected, tracked_clean, trusted_code, ignored_bin_script)

HELP = ("Use `envctl` instead: envctl ls | keys FILE | has FILE KEY | "
        "set FILE KEY VALUE|--generate|--stdin|--from-env VAR | copy SRC KEY DST | unset FILE KEY. "
        "Values are never shown, by design - do not try to work around this.")

GUARD_DIR = HERE
USER_SETTINGS = os.path.expanduser("~/.claude/settings")
PROJECT_SETTINGS = "*/.claude/settings*.json"  # project settings can disable hooks or allow-list tools
DAH = "disable" "AllHooks"


class Deny(Exception):
    pass


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"[secret-guard] {reason}",
    }}))
    sys.exit(0)


def allow():
    sys.exit(0)


def is_guard_file(path):
    # Judge the spelled path (abspath) as well as the resolved one: a symlinked .claude dir
    # resolves away from */.claude/settings*.json although Claude Code reads it through the link.
    p = os.path.expanduser(path)
    return any(full.startswith(GUARD_DIR + os.sep) or full.startswith(USER_SETTINGS)
               or fnmatch.fnmatch(full, PROJECT_SETTINGS) or is_config_file(full)
               for full in (os.path.abspath(p), os.path.realpath(p)))


def _json_mentions(node, needle):
    """Needle among the keys or string values of a decoded JSON document, at any depth."""
    if isinstance(node, dict):
        return any(needle in k or _json_mentions(v, needle) for k, v in node.items())
    if isinstance(node, list):
        return any(_json_mentions(v, needle) for v in node)
    return isinstance(node, str) and (needle in node or _json_mentions_text(node, needle))


def _json_mentions_text(text, needle):
    try:
        return _json_mentions(json.loads(text), needle)
    except ValueError:
        return False


def writes_kill_switch(ti):
    """The kill-switch key in the raw payload or, JSON-decoded, in written content (\\u0041-style escapes)."""
    return DAH in json.dumps(ti) or _json_mentions(ti, DAH)


GUARD_MSG = "secret-guard files, its config and user settings are off-limits to the agent. Ask the user to change them."


# ------------------------------------------------------------------ file tools

def check_file_tool(tool, ti, cwd):
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    if path and not os.path.isabs(path):
        path = os.path.join(cwd, path)
    if is_secret_path(path) and not (tool == "Write" and not os.path.lexists(path)):
        # Creating a protected file that doesn't exist yet reveals nothing: allowed.
        # Overwriting an existing one (or Read/Edit) stays denied.
        verb = "read" if tool == "Read" else "modify"
        deny(f"{os.path.basename(path)} is a protected secrets file; you may not {verb} it directly. {HELP}")
    if tool != "Read":
        if is_guard_file(path):
            deny(GUARD_MSG)
        if writes_kill_switch(ti):
            deny("writing the hook kill-switch is not allowed. Ask the user.")
    allow()


# ------------------------------------------------------------------ Grep tool

def _expand_braces(g):
    m = re.search(r"\{([^{}]*)\}", g)
    if not m:
        return [g]
    out = []
    for alt in m.group(1).split(","):
        out += _expand_braces(g[:m.start()] + alt + g[m.end():])
    return out


# rg --type -> extensions a protected file of that type can have
GREP_TYPES = {"yaml": (".yml", ".yaml"), "yml": (".yml", ".yaml"), "json": (".json",),
              "php": ("Container.php", ".decrypt.private.php"), "xml": ("Container.xml",)}


def check_grep(ti, cwd):
    path = ti.get("path") or cwd
    if not os.path.isabs(path):
        path = os.path.join(cwd, path)
    if is_secret_path(path):
        deny(f"{os.path.basename(path)} is a protected secrets file; searching it would reveal values. {HELP}")
    if not os.path.isdir(path):
        allow()
    gtype = (ti.get("type") or "").lower()
    if gtype and gtype not in GREP_TYPES:
        allow()  # protected files never belong to other rg types
    try:
        candidates = list(find_protected(path, grep=True))
    except ScanTruncated:
        # files past the cap were not looked at: "nothing found" would be a guess
        deny("this directory is too large to check for protected secrets files before searching it. "
             "Search a narrower `path`, or use `glob` / `type`.")
    if gtype:
        candidates = [c for c in candidates if c.endswith(GREP_TYPES[gtype])]
    glob = ti.get("glob")
    if glob:
        globs = [g for raw in glob.split(",") for g in _expand_braces(raw.strip())]

        def match(p):
            rel = os.path.relpath(p, path)
            return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(p), g.split("/")[-1])
                       for g in globs if not g.startswith("!"))
        candidates = [c for c in candidates if match(c)]
    candidates = [c for c in candidates if not tracked_clean(c)]
    if not candidates:
        allow()
    flags = re.IGNORECASE if ti.get("-i") else 0
    if ti.get("multiline"):
        flags |= re.DOTALL
    try:
        rx = re.compile(ti.get("pattern", ""), flags)
    except re.error:
        rx = None
    hits = []
    for c in candidates:
        try:
            with open(c, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if rx is None or rx.search(text):
            hits.append(os.path.relpath(c, path))
    if hits:
        deny("this search would include protected secrets files (" + ", ".join(hits[:5]) +
             "). Narrow it with `glob` (e.g. \"*.php\"), `type`, or a more specific `path`. "
             "To check whether a variable exists use `envctl has FILE KEY`.")
    allow()


# ------------------------------------------------------------------ literal secrets on the command line

SECRETISH = r"\w*(?:PASS|PWD|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|DSN|DATABASE_URL|AUTH)\w*"
# Variable names whose value is a credential (narrower than SECRETISH: no AUTHOR, no bare PWD).
SECRET_VAR = re.compile(r"(?i)^(?!(?:OLD)?PWD$)\w*(?:PASSWORD|PASSWD|PASS|_PWD|SECRET|TOKEN|API_?KEY|"
                        r"PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CREDENTIALS?|DSN|DATABASE_URL)\w*$")
SECRET_FLAG = re.compile(r"(?i)^--?(?:password|passwd|pass|pwd|http-password|proxy-password|token|"
                         r"access-token|auth-token|private-token|api-?key|secret|client-secret|secret-key)$")
MYSQL_LIKE = {"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mysqlimport", "mysqlcheck"}
HTTP_CLIENTS = {"curl", "wget", "http", "https", "httpie", "xh"}
AUTH_HEADER = re.compile(r"(?i)^\s*(?:authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|"
                         r"private-token|x-access-token|x-token)\s*:\s*(?:(?:bearer|basic|token|bot|key)\s+)?(\S+)")
URL_CREDS = re.compile(r"\b[a-z][\w+.-]*://[^/\s:@]*:([^@\s/]+)@")
# Values that are obviously not real secrets (local dev defaults, placeholders).
DUMMY = {"", "root", "password", "secret", "changeme", "change_me", "changethis", "test", "testing", "dev",
         "admin", "example", "pass", "null", "none", "nil", "foo", "bar", "app", "user", "symfony", "postgres",
         "mysql", "guest", "redacted", "dummy", "placeholder", "x", "xxx"}
PLACEHOLDER = re.compile(r"^(?:true|false|yes|no|on|off|enabled?|disabled?|\d{1,2}|<[^<>]*>|\{\{.*\}\}|\*+|x+|\.\.\.|(?:YOUR|MY)_[A-Z_]+|[A-Z_]*PLACEHOLDER[A-Z_]*)$", re.I)

CLI_HELP = ("Literal credentials on the command line end up in the transcript, shell history and `ps`. "
            "Keep them in a protected file and let the tool read it (envctl set FILE KEY --generate | --stdin | "
            "--from-env VAR; mysql --defaults-extra-file; curl --netrc-file / -H @file), or ask the user to run "
            "the command themselves with `! <command>`.")


def literal(v):
    """A value written out in the command (not $VAR / $(cmd) / a placeholder / a dev default)."""
    v = (v or "").strip()
    if v.startswith(("$", "`")) or "$(" in v:
        return False
    return v.lower() not in DUMMY and not PLACEHOLDER.match(v)


def url_has_literal_password(v):
    m = URL_CREDS.search(v or "")
    return bool(m and literal(m.group(1)))


def cli_secret(segs, raw):
    """Reason string if the command carries a literal credential, else None. Never echoes the value."""
    if KNOWN_TOKENS.search(raw):
        return "the command contains what looks like a real token / private key"
    if url_has_literal_password(raw):
        return "the command contains a URL with an embedded password (scheme://user:PASSWORD@host)"
    for seg in segs:
        prog, idx = program_of(seg)
        for k, t in enumerate(seg):
            m = re.match(r"^(?:export\s+)?([A-Za-z_]\w*)=(.*)$", t, re.S)
            if m and (k < idx or (k > 0 and seg[k - 1] in ("export", "env")) or prog in ("export", "env")) \
                    and SECRET_VAR.match(m.group(1)):
                val = m.group(2)
                if ("://" in val and url_has_literal_password(val)) or ("://" not in val and literal(val)):
                    return f"the command sets {m.group(1)} to a literal value"
        args = seg[idx + 1:]
        for k, a in enumerate(args):
            flag, eq, val = a.partition("=")
            if SECRET_FLAG.match(flag):
                if not eq:
                    val = args[k + 1] if k + 1 < len(args) and not args[k + 1].startswith("-") else ""
                if literal(val):
                    return f"`{flag}` is given a literal value"
            if prog in MYSQL_LIKE and re.match(r"^-p.+", a) and literal(a[2:]):
                return "mysql -p<password> passes the password on the command line"
            if prog == "sshpass" and a == "-p" and k + 1 < len(args) and literal(args[k + 1]):
                return "sshpass -p passes the password on the command line"
            if prog in HTTP_CLIENTS:
                nxt = args[k + 1] if k + 1 < len(args) else ""
                if a in ("-u", "--user", "--proxy-user", "-U") and ":" in nxt and literal(nxt.split(":", 1)[1]):
                    return f"{prog} {a} user:password passes the password on the command line"
                hv = nxt if a in ("-H", "--header") else (a if prog not in ("curl", "wget") else "")
                m = AUTH_HEADER.match(hv or "")
                if m and literal(m.group(1)):
                    return "an Authorization / API-key header has a literal value"
        if prog == "envctl" and len(args) >= 4 and args[0] == "set" and not args[3].startswith("--") \
                and SECRET_VAR.match(args[2].split(".")[-1].upper()) and literal(args[3]):
            return f"envctl set {args[2]} with a literal value (use --generate, --stdin or --from-env)"
    return None


# ------------------------------------------------------------------ Bash

# CLIs that print secrets directly (regex over the command text). kubectl / vault / ps / jq are token rules (cli_prints):
# a regex can't tell the command from a word inside a commit message, a namespace or a `--arg env`.
CLI_PRINTS = [
    (r"\b(?:terraform|tofu|terragrunt)\b[^;&|]*\b(?:state\s+pull|show\b[^;&|]*\s-json|output\b[^;&|]*\s-(?:json|raw))\b",
     "this prints terraform state / sensitive outputs in clear"),
    (r"\bgh\s+auth\s+(?:token\b|status\b[^;&|]*(?:--show-token|\s-t\b))", "this prints the GitHub token"),
    (r"\baws\b[^;&|]*\b(?:configure\s+export-credentials|sts\s+(?:get-session-token|get-federation-token|assume-role\S*)"
     r"|secretsmanager\s+(?:batch-)?get-secret-value|ecr(?:-public)?\s+get-login-password)\b", "this prints AWS credentials / secrets"),
    (r"\baws\b[^;&|]*\bssm\s+get-parameters?(?:-by-path)?\b[^;&|]*--with-decryption\b", "this prints decrypted SSM parameters"),
    (r"\baws\b[^;&|]*\bconfigure\s+get\s+(?:-\S+\s+\S+\s+)*\S*(?i:secret|token|session)", "this prints an AWS secret / token"),
    (r"\bgcloud\b[^;&|]*\b(?:auth\s+(?:application-default\s+)?print-\w+-token|secrets\s+versions\s+access)\b",
     "this prints a Google Cloud token / secret"),
    (r"\baz\b[^;&|]*\b(?:account\s+get-access-token|keyvault\s+secret\s+(?:show|download))\b", "this prints an Azure token / secret"),
    (r"\bsops\b[^;&|]*(?:\s-d\b|--decrypt\b|\sdecrypt\b|\sexec-(?:env|file)\b)", "sops decrypt prints the secrets"),
    (r"(?<![\w./-])op\s+read\b", "op read prints the secret"),
    (r"\bartisan\s+config:show\b|\bdiffsettings\b|\bcredentials:show\b", "this prints framework configuration / credentials"),
    (r"\bsystemctl\b[^;&|]*\bshow-environment\b", "this prints the service manager's environment"),
    (r"\bgit\b[^;&|]*\bcredential\s+fill\b", "git credential fill prints stored credentials"),
]
CLI_RULES = [(re.compile(p), r) for p, r in CLI_PRINTS]
BASH_RULES = [
    (r"/proc/[^\s/]+/environ", "process environment is protected"),
    (r"(?i)(?:\becho|\bprintf)\b[^|;&]*\$\{?(?!(?:OLD)?PWD\b)" + SECRETISH, "printing secret-looking variables is not allowed"),
    (r"(?:\bphp\s+(?:-\S+\s+)*-i\b|\bphpinfo\b)", "phpinfo prints environment variables"),
    # docker / compose
    (r"\bdocker(?:\s+(?:container|image))?\s+inspect\b", "docker inspect shows container env (secrets from env_file)"),
    (r"\bdocker[-\s]compose\b[^;&|]*\bconfig\b", "compose config prints resolved env values"),
    (r"\bmake\s+(?:\S+=\S+\s+)*config\b", "`make config` prints the resolved compose config incl. env values"),
    (r"\bmake\s+dc\b[^;&|]*\bconfig\b", "compose config prints resolved env values"),
    # symfony console
    (r"\b(?:debug:container|container:debug)\b[^;&|]*--(?:parameters?|env-vars?|show-arguments)\b",
     "this prints container parameters / env values"),
    (r"\b(?:debug:config|config:debug)\b", "debug:config prints resolved configuration incl. credentials"),
    (r"\bdebug:dotenv\b", "debug:dotenv prints .env values"),
    (r"\bsecrets:(?:reveal|decrypt-to-local)\b|\bsecrets:list\b[^;&|]*--reveal", "revealing vault secrets is not allowed"),
    # guard tampering
    (re.escape(DAH), "disabling hooks is not allowed"),
]
# Reading the environment from code (inline -c/-r/-e code and scanned script files).
ENV_READ = (r"\bgetenv\s*\(|\$_ENV\b|\$_SERVER\b|\bos\.environ\b|\bos\.getenv\b|\bprocess\.env\b|\bSystem\.getenv\b"
            r"|\bENV\[|(?<![\w$])ENV\.(?:to_h|to_a|each|keys|inspect|fetch)\b|%ENV\b|\$ENV\{|\bDeno\.env\b|\bBun\.env\b|\bimport\.meta\.env\b|\bdotenv_values\s*\(|\bENVIRON\b")
BASH_RULES.append((ENV_READ, "reading environment variables in inline code is not allowed"))
BASH_RULES = [(re.compile(p), r) for p, r in BASH_RULES]
ENV_READ_RE = re.compile(ENV_READ)

NAME_ONLY = {"ls", "find", "stat", "du", "tree", "test", "[", "[[", "file", "realpath", "basename", "dirname",
             "rm", "rmdir", "touch", "mkdir", "chmod", "chown"}  # never print contents
PREFIXES = {"sudo", "command", "nice", "time", "nohup", "builtin", "exec"}
OPS = {"|", "||", "&&", ";", "&", "\n", "|&", ";;", "(", ")"}
SHELLS = {"sh", "bash", "zsh", "dash", "ash"}
EXECERS = {"docker", "docker-compose", "podman", "kubectl", "ssh"}
WRITE_HINTS = re.compile(
    r"(?:>|\bsed\s+-i|(?:^|[\s;&|(])(?:cp|mv|rm|rsync|ln|tee|chmod|chown|truncate|install|perl|jq|python\d?(?:\.\d+)?)(?=\s|$))")
GUARD_PATHS = re.compile(r"hooks/secret-guard|\.claude/settings|\.config/secret-guard|\.secret-guard\.json"
                         r"|(?:^|[\s/\"'=])\.claude/?(?=[\s\"';&|)]|$)")  # bare .claude dir: moving/linking it moves its settings
# When present, relative paths in the command may not refer to the host's cwd.
NONLOCAL = re.compile(r"(?:^|[\s;&|(])(?:cd|pushd|docker|docker-compose|podman|kubectl|ssh|scp|rsync|sh|bash|zsh|xargs)(?=\s|$)|\bgit\s+-C\b")

# Options whose argument is a credential file that the program USES without printing it.
CRED_FLAGS = {"--cert", "--key", "-E", "--cacert", "--key-file", "--keyfile", "--kubeconfig", "--identity-file",
              "--private-key", "--private-key-file", "--client-cert", "--client-key", "--tlscert", "--tlskey",
              "--tlscacert", "--ssl-cert", "--ssl-key", "--ssl-ca", "-key", "-cert", "-CAfile",
              "--netrc-file", "--defaults-extra-file", "--defaults-file", "--credential-file", "--credentials-file"}
SSH_LIKE = {"ssh", "scp", "sftp", "ssh-copy-id", "autossh", "ssh-keygen"}

# Interpreters whose script argument is scanned before it runs (unless it's committed & unchanged).
INTERPRETER = re.compile(r"^(?:python[\d.]*|php[\d.]*|node(?:js)?|ruby|perl|bash|sh|zsh|dash|deno|bun|ts-node|tsx)$")
INLINE_FLAGS = {"-c", "-m", "-r", "-e", "-p", "--eval", "--print", "-", "-i"}  # code given inline / stdin / REPL
VALUE_FLAGS = {"-W", "-X", "-d", "-I", "--require", "-r", "--import", "--loader", "--env-file"}
MAX_SCRIPT = 1 << 20


def normalize(cmd):
    """Remove quoting tricks: .e'n'v, .en\\v, ".env" -> .env"""
    return re.sub(r"""['"\\]""", "", cmd)


class HereDoc(str):
    """A heredoc body, handed to the command that reads it as one extra word."""


_HEREDOC = re.compile(r"""<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?(\w+))""")
_HD_WORD = re.compile(r"__SG_HEREDOC_(\d+)__")
DATA_READERS = {"cat", "tee", "git", "patch"}  # a heredoc is text to these, not commands


def _heredoc_body(raw, start, delim, dash):
    """(body, offset after the terminator line) for the heredoc whose body starts at `start`; None if unterminated."""
    pos = start
    while True:
        nl = raw.find("\n", pos)
        line = raw[pos:] if nl < 0 else raw[pos:nl]
        if (line.lstrip("\t") if dash else line) == delim:
            return raw[start:pos], len(raw) if nl < 0 else nl + 1
        if nl < 0:
            return None
        pos = nl + 1


def _heredocs(raw):
    """Cut heredoc bodies (outside quotes) out of the command: their lines are text, not commands. The body comes
    back as a placeholder word right after the delimiter. Returns (command, [bodies])."""
    bodies, i, quote = [], 0, ""
    while i < len(raw):
        c = raw[i]
        if quote:
            quote = "" if c == quote else quote
            i += 2 if c == "\\" and quote == '"' else 1
        elif c in "'\"" or c == "\\":
            quote = c if c != "\\" else ""
            i += 2 if c == "\\" else 1
        elif raw.startswith("<<", i) and not raw.startswith("<<<", i):
            m = _HEREDOC.match(raw, i)
            eol = raw.find("\n", m.end()) if m else -1
            found = eol >= 0 and _heredoc_body(raw, eol + 1, m.group(2) or m.group(3) or m.group(4), bool(m.group(1)))
            if not found:
                i += 2
                continue
            word = f" __SG_HEREDOC_{len(bodies)}__"
            bodies.append(found[0])
            raw = raw[:m.end()] + word + raw[m.end():eol + 1] + raw[found[1]:]
            i = m.end() + len(word)
        else:
            i += 1
    return raw, bodies


def tokenize(cmd):
    """shlex words and operators; an unquoted newline is a "\n" operator (bash ends the command there)."""
    cmd, bodies = _heredocs(re.sub(r"(?<!\\)((?:\\\\)*)\\\n", r"\1", cmd))  # `\<newline>` joins lines
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    tokens = []
    for t in lex:
        if "\n" in t and set(t) <= set(";&|()<>\n"):
            tokens += re.findall(r"\n|[^\n]+", t)  # `&&\n` arrives as one punctuation token
            continue
        m = _HD_WORD.fullmatch(t)
        tokens.append(HereDoc(bodies[int(m.group(1))]) if m else t)
    return tokens


def segments(tokens):
    segs, seg = [], []
    for t in tokens:
        if t in OPS or (t and set(t) <= set(";&|()")):
            if seg:
                segs.append(seg)
            seg = []
        else:
            seg.append(t)
    if seg:
        segs.append(seg)
    # a body stays with anything that can run it (shell, interpreter, docker exec, ... or `cat <<EOF | sh`)
    if any(isinstance(t, HereDoc) for t in tokens) and not any(_runs_code(w) for s in segs for w in s):
        segs = [[t for t in s if not (isinstance(t, HereDoc) and program_of(s)[0] in DATA_READERS)] for s in segs]
    return iter(segs)


# wrappers that start another program (`env bash`, `timeout 5 sh`, `busybox sh`, `su -c sh`, ...)
_CODE_WRAPPERS = {"env", "timeout", "watch", "doas", "setsid", "stdbuf", "nsenter", "su", "runuser", "script",
                  "unbuffer", "parallel", "flock", "busybox", "eval", "source", ".", "xargs"}


def _runs_code(word):
    """True if this word of a command can run the heredoc body: a shell/interpreter, docker exec, or a wrapper of one."""
    prog = os.path.basename(word)
    return bool(INTERPRETER.match(prog)) or prog in EXECERS or prog in _CODE_WRAPPERS


def program_of(seg):
    i = 0
    while i < len(seg) and (seg[i] in PREFIXES or re.match(r"^\w+=", seg[i])):
        i += 1
    return os.path.basename(seg[i]) if i < len(seg) else "", i


def _env_without_command(args):
    return not [a for a in args if not a.startswith("-") and not re.match(r"^\w+=", a)]


def env_dump(seg, depth=0):
    """True if this command segment prints the environment (incl. nested sh -c / docker exec)."""
    if depth > 3:
        return False
    prog, i = program_of(seg)
    args = seg[i + 1:]
    if prog == "printenv":
        return True
    if prog == "env" and _env_without_command(args):
        return True
    if prog == "set" and not args:
        return True
    if prog == "export" and (not args or args == ["-p"]):
        return True
    if prog in ("declare", "typeset") and args and all(a.startswith("-") for a in args) \
            and any(re.match(r"^-[a-zA-Z]*[px]", a) for a in args):
        return True
    if prog == "compgen" and any(a in ("-e", "-v") for a in args):
        return True
    if prog in EXECERS:
        if "printenv" in args:
            return True
        if "env" in args:
            k = len(args) - 1 - args[::-1].index("env")
            if _env_without_command(args[k + 1:]):
                return True
    # nested command strings: sh -c '...', docker exec c sh -c '...'
    for a in args:
        if " " in a or prog in SHELLS:
            try:
                inner = list(segments(tokenize(a)))
            except ValueError:
                continue
            if any(env_dump(s, depth + 1) for s in inner if s != seg):
                return True
    return False


# --- kubectl / vault / ps / jq: judged from the words of a command, not from regexes over its text.
CLI_WRAPPERS = SHELLS | PREFIXES | EXECERS | {"xargs", "env", "eval", "timeout", "watch", "doas", "setsid", "stdbuf",
                                              "nsenter", "su", "runuser", "script", "unbuffer", "parallel", "flock"}
K8S_VALUE_FLAGS = {"-n", "--namespace", "-l", "--selector", "-o", "--output", "-f", "--filename", "-k", "--kustomize",
                   "-c", "--container", "-s", "--server", "--context", "--cluster", "--user", "--kubeconfig", "--as",
                   "--as-group", "--field-selector", "--sort-by", "--chunk-size", "--request-timeout", "--token",
                   "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key"}
K8S_SECRET_OUT = re.compile(r"(?:ya?ml|json|go-template|template|custom-columns)")  # -o name / wide / describe are fine
VAULT_VALUE_FLAGS = {"address", "agent-address", "ca-cert", "ca-path", "client-cert", "client-key", "namespace", "ns",
                     "format", "header", "mfa", "tls-server-name", "wrap-ttl", "log-level", "log-format", "field"}
PS_VALUE_FLAGS = "CpoOuUgGtsq"
PS_LONG_VALUE_FLAGS = {"--sort", "--pid", "--ppid", "--user", "--group", "--tty", "--sid", "--format", "--cols",
                       "--columns", "--width", "--lines", "--rows"}
JQ_VALUE_ARGS = {"--arg": 2, "--argjson": 2, "--slurpfile": 2, "--rawfile": 2, "-L": 1, "--indent": 1, "--seq": 0}
JQ_ENV = re.compile(r"\$ENV\b|(?<![\w.$@{])env\b(?!\s*:)")  # `.env`, `$env`, `{env: 1}` and "env" are not the builtin


def _kubectl_prints(args):
    pos, out, files, i = [], "", "", 0
    while i < len(args):
        a, i = args[i], i + 1
        flag, eq, val = a.partition("=")
        if not a.startswith("-") or a == "-":
            pos.append(a)
            continue
        if flag in K8S_VALUE_FLAGS and not eq and i < len(args):
            val, i = args[i], i + 1  # `-o yaml`
        elif not eq and re.match(r"-[onfk]\S", a):
            flag, val = a[:2], a[2:]  # `-oyaml`
        if flag in ("-o", "--output"):
            out = val
        elif flag in ("-f", "--filename", "-k", "--kustomize"):
            files += val
    if pos[:1] == ["get"] and K8S_SECRET_OUT.match(out):
        types = [r.split("/")[0] for r in pos[1].split(",")] if len(pos) > 1 else []
        if any(re.fullmatch(r"secrets?(?:\..*)?", t) for t in types) or "secret" in files:
            return "kubectl prints secret values (base64) in this output format"
    if pos[:2] == ["config", "view"] and any(re.match(r"--(?:raw|flatten)\b", a) for a in args):
        return "kubectl config view --raw/--flatten prints client keys and tokens"
    return None


def _vault_prints(args):
    pos, skip = [], False
    for a in args:  # `vault -namespace ns read x`: the value of a global flag is not the subcommand
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = "=" not in a and a.lstrip("-") in VAULT_VALUE_FLAGS
        else:
            pos.append(a)
    start = 1 if pos and re.search(r"[/:.]", pos[0]) else 0  # `vault -address http://v:8200 read ...`
    cmd = pos[start:start + 2]
    if cmd[:1] == ["read"] or cmd in (["kv", "get"], ["print", "token"]):
        return "this prints Vault secrets / tokens"
    return None


def _ps_prints(args):
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = a in PS_LONG_VALUE_FLAGS or (not a.startswith("--") and a[-1] in PS_VALUE_FLAGS)
        elif re.fullmatch(r"[a-zA-Z]*e[a-zA-Z]*", a):  # BSD-style option letters: `ps e`, `ps aux e`, `ps ewwp 1`
            return "`ps e` shows every process's environment"
    return None


def _jq_filter_pos(args):
    """Index in args of jq's filter (its first non-option argument), or None when the program comes from -f / a file."""
    i = 0
    while i < len(args):
        a, i = args[i], i + 1
        if a in ("-f", "--from-file") or re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", a):
            return None
        if a in JQ_VALUE_ARGS:
            i += JQ_VALUE_ARGS[a]
        elif not a.startswith("-") or a == "-":
            return i - 1
    return None


def _jq_code(prog):
    """A jq program with string literals blanked out, except the code inside `\\( ... )` interpolations."""
    out, i, n = [], 0, len(prog)
    stack = []  # one entry per open string (None) / interpolation (paren depth)
    while i < n:
        c = prog[i]
        if stack and stack[-1] is None:  # inside a string literal
            if c == "\\" and prog[i + 1:i + 2] == "(":
                stack.append(0)
                out.append(" ")
                i += 2
                continue
            if c == "\\":
                i += 1
            elif c == '"':
                stack.pop()
            i += 1
            continue
        if c == '"':
            stack.append(None)
            out.append('""')
        elif stack and c == "(":
            stack[-1] += 1
            out.append(c)
        elif stack and c == ")":
            if stack[-1] == 0:
                stack.pop()
                out.append(" ")
            else:
                stack[-1] -= 1
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _jq_prints(args):
    i = 0
    while i < len(args):
        a, i = args[i], i + 1
        if a in ("-f", "--from-file"):
            return None  # the program is in a file
        if a in JQ_VALUE_ARGS:
            i += JQ_VALUE_ARGS[a]
        elif not a.startswith("-") or a == "-":
            return "jq can print the environment" if JQ_ENV.search(_jq_code(a)) else None
    return None


TOKEN_CLIS = {"kubectl": _kubectl_prints, "vault": _vault_prints, "ps": _ps_prints, "jq": _jq_prints}


def _substitutions(text):
    """Commands inside $(...) and `...` in a word."""
    out, i = [], text.find("$(")
    while i >= 0:
        depth, j = 1, i + 2
        while j < len(text) and depth:
            depth += (text[j] == "(") - (text[j] == ")")
            j += 1
        out.append(text[i + 2:j - 1 if depth == 0 else j])
        i = text.find("$(", j)
    return out + re.findall(r"`([^`]*)`", text)


def _lenient_segments(cmd):
    """Commands of text shlex can't parse (an apostrophe in a comment): split on operators and spaces, quotes dropped."""
    return [w for w in (p.split() for p in re.split(r"[;&|()\n]+", normalize(cmd))) if w]


def _nested_cli(text, depth, nest=False):
    try:
        segs = list(segments(tokenize(text)))
    except ValueError:
        segs = _lenient_segments(text)
    return next(filter(None, (cli_prints(s, depth + 1, nest) for s in segs)), None)


def _compose_subcommand(before):
    """The words before a `ps` are `docker [compose] [opts]` / `docker-compose [opts]`: ps lists containers, no exec / run."""
    for j in range(len(before) - 1, -1, -1):
        if os.path.basename(before[j]) in ("docker", "docker-compose", "podman", "podman-compose"):
            return not any(w in ("exec", "run", "--") or os.path.basename(w) in CLI_WRAPPERS for w in before[j + 1:])
    return False


def cli_prints(seg, depth=0, nest=False):
    """Reason if this segment runs kubectl / vault / ps / jq in a form that prints secrets. The tool counts when it is
    the program or follows a wrapper (sudo, docker exec, ssh, xargs, sh -c ...); words inside other strings are only
    looked at in $(...) / `...`, so `git commit -m 'fix ps e'` is not `ps e`. nest: a shell reads stdin, so any string
    may be a script (`echo 'vault read x' | sh`); inline interpreter code (python -c "os.system('vault read x')") too."""
    if depth > 3:
        return None
    idx = program_of(seg)[1]
    wrap, code = nest, nest
    r = next(filter(None, (_nested_cli(x, depth) for x in _substitutions(" ".join(seg)))), None)
    if r:
        return r
    for k, t in enumerate(seg):
        name = os.path.basename(t)
        if name in TOKEN_CLIS and (k == idx or wrap) and not (name == "ps" and _compose_subcommand(seg[:k])):
            r = TOKEN_CLIS[name](seg[k + 1:])
            if r:
                return r
        if wrap and re.search(r"\s", t):  # a command line in a string: sh -c '...', ssh host '...'
            r = _nested_cli(t, depth, code)
            if r:
                return r
        code = code or bool(INTERPRETER.match(name)) and name not in SHELLS
        wrap = wrap or name in CLI_WRAPPERS or code
    return None


def cli_violation(cmd, segs):
    """Reason if the command runs a CLI that prints secrets (regex rules over the text + token rules per segment)."""
    for rx, reason in CLI_RULES:
        if rx.search(cmd):
            return reason
    # a shell reads stdin as its script, also behind a wrapper (`timeout 5 sh`, `su -c sh`, `stdbuf -o0 sh`)
    fed = any(os.path.basename(w) in SHELLS and all(a.startswith("-") for a in s[k + 1:])
              for s in segs for k, w in enumerate(s))
    return next(filter(None, (cli_prints(s, nest=fed) for s in segs)), None)


PWD_VAR = re.compile(r"\$(?:PWD\b|\{PWD\})")
HOME_VAR = re.compile(r"\$(?:HOME\b|\{HOME\})")


def expand_path(word, cwd):
    """Absolute path a (normalized) word names from cwd: ~ , $PWD and $HOME are what the shell would substitute."""
    word = HOME_VAR.sub(os.path.expanduser("~"), PWD_VAR.sub(cwd, word))
    return os.path.join(cwd, os.path.expanduser(word))


def glob_hits_protected(token, cwd, local):
    if not re.search(r"[*?\[]", token):
        return False
    base = token.rstrip("/").split("/")[-1]
    if any(fnmatch.fnmatch(n, base) for n in CANONICAL_NAMES):
        return True
    # credential files / custom patterns: look at what the glob really expands to
    if local and not re.search(r"[$`]", HOME_VAR.sub("", PWD_VAR.sub("", token))):  # $PWD / $HOME expand in expand_path
        try:
            hits = globmod.glob(expand_path(normalize(token), cwd))[:2000]
        except (OSError, re.error):
            return False
        return any(is_secret_path(h) for h in hits if os.path.isfile(h))  # `note*` -> notes.txt -> .env
    return False


def is_envctl_call(tokens, raw):
    """The whole command is a single plain envctl invocation."""
    if not tokens:
        return False
    prog, idx = program_of(tokens)
    if prog != "envctl" or idx != 0:
        return False
    if any(t in OPS or t in ("<", ">", ">>", "<<", "<<<") or set(t) <= set(";&|()<>") for t in tokens):
        return False
    return "$(" not in raw and "`" not in raw


def is_stdin_pipe_to_envctl(segs, raw):
    """`<producer> | envctl set FILE KEY --stdin` where the producer doesn't touch protected files."""
    if len(segs) != 2 or "$(" in raw or "`" in raw:
        return False
    prod, last = segs
    prog, idx = program_of(last)
    return (prog == "envctl" and idx == 0 and last[1:2] == ["set"] and "--stdin" in last
            and not mentioned_protected(" ".join(prod)) and raw.count("|") == 1
            and not re.search(r"[;&<>]", raw))


def _strip_opt(w):
    return w.split("=", 1)[1] if w.startswith("-") and "=" in w else w


def _rev_stashed(rev, repos):
    """REV names stash content in any candidate repository (by object id; by name when the repo is unknown)."""
    return any(bool(STASH_REV.fullmatch(rev)) if r is None else rev_in_stash(r, rev) for r in repos)


def word_is_secret(word, prog, cwd, local, repos=None):
    """A token mentioning a protected name: is it a secret file (vs a clean committed one / not a file)?
    repos: the repositories a git command may run in (see _git_calls); default is cwd."""
    w = normalize(word).lstrip("<>")
    if prog == "git" and re.match(r"^[^:\s]+:[^\s]", w):
        # git show REV:path -> committed content (policy: no real secrets) - unless it visibly holds one.
        # A stash holds uncommitted work, so REV=stash@{N} is as good as reading the file.
        rev, path = w.split(":", 1)
        repos = repos or [cwd]
        if is_protected(path) and _rev_stashed(rev, repos):
            return True
        return local and committed_has_secret(w, repos[-1] or cwd)
    names = mentioned_protected(w, cwd)
    if any(is_strict(n) for n in names):
        if not local or " " in w:
            return True
        return not tracked_clean(expand_path(_strip_opt(w), cwd))
    # credential files / custom patterns: only if such a file really exists here
    if not local:
        return True
    forms = [f for f in mention_forms(w) if f in names or is_protected(f) or os.path.basename(f) in names]
    for f in forms + [_strip_opt(w)]:
        full = expand_path(f, cwd)
        if os.path.lexists(full) and is_protected(full) and not tracked_clean(full):
            return True
    return False


def word_links_secret(word, cwd):
    """A word naming an innocuous-looking path that resolves (symlink) to a secret file."""
    w = _strip_opt(normalize(word).lstrip("<>"))
    return bool(w) and not w.startswith("-") and resolves_to_secret(expand_path(w, cwd))


CODE_PATH = re.compile(r"[\w@%+./~-]+")


def code_links_secret(code, dirs):
    """A path-like string in code (inline -c/-e, heredoc or script source) naming a symlink that resolves to a
    secret: `open('notes.txt')` with notes.txt -> .env. The link's own name never mentions a protected name."""
    for lit in list(dict.fromkeys(CODE_PATH.findall(PWD_VAR.sub(dirs[0], code))))[:2000]:
        for d in dirs:
            full = expand_path(lit, d)
            if os.path.lexists(full) and resolves_to_secret(full):
                return lit
    return None


CREATE_PROGS = {"cp", "install"}  # last argument is the destination


def creates_new_file(word, seg, k, prog, cwd, local):
    """seg[k] is a write target (`> F`, `>> F`, `cp SRC F`) and F doesn't exist yet.
    Creating a protected file reveals nothing; reading it later in the same command is still
    denied because that occurrence is not a write target."""
    if not local:
        return False
    is_redirect = k > 0 and seg[k - 1].startswith(">") and seg[k - 1] != ">&"
    is_dest = prog in CREATE_PROGS and k == len(seg) - 1 and k > 1
    if not (is_redirect or is_dest):
        return False
    w = normalize(word)
    if " " in w or re.search(r"[*?\[$`]", w):
        return False
    return not os.path.lexists(os.path.join(cwd, os.path.expanduser(w)))


def credential_use(seg, k, prog):
    """seg[k] is a credential file handed to a program that uses it without printing it
    (ssh -i KEY, curl --cert C --key K, kubectl --kubeconfig F, ssh-add KEY, openssl x509 -in CERT)."""
    t, prev = seg[k], seg[k - 1] if k > 0 else ""
    if is_strict(_strip_opt(normalize(t))):
        return False
    if prev in CRED_FLAGS or (t.startswith("-") and t.split("=", 1)[0] in CRED_FLAGS and "=" in t):
        return True
    if prog in SSH_LIKE and prev in ("-i", "-f") and not (prog == "ssh-keygen" and "-e" in seg):
        return True
    if prog == "ssh-add" and not t.startswith("-"):
        return True
    # x509 / verify / crl only parse certificates; they never print a private key
    if prog == "openssl" and len(seg) > 1 and seg[1] in ("x509", "verify", "crl") and prev == "-in":
        return True
    return False


GREP_VALUE_FLAGS = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--max-count", "--regexp", "--file"}
GREP_GLOB_FLAGS = ("--exclude", "--include", "--exclude-dir")


def _grep_operands(args):
    """(paths, {--exclude|--include|--exclude-dir: [globs]}, pattern given by -e/-f) of a grep command line."""
    pos, globs, has_pat, i = [], {f: [] for f in GREP_GLOB_FLAGS}, False, 0
    while i < len(args):
        a, i = args[i], i + 1
        flag, eq, val = a.partition("=")
        if flag in GREP_GLOB_FLAGS:
            if not eq and i < len(args):
                val, i = args[i], i + 1
            globs[flag].append(val)
        elif flag in GREP_VALUE_FLAGS or re.match(r"-[a-zA-Z]*[efmABCdD]$", a):
            has_pat = has_pat or flag in ("-e", "-f", "--regexp", "--file") or a[-1] in "ef"
            i += 0 if eq else 1
        elif not a.startswith("-"):
            pos.append(a)
    return (pos if has_pat else pos[1:]), globs, has_pat


def recursive_grep_violation(args, cwd, local):
    """Reason a recursive grep would print a secret. Without a local tree to look at: any --exclude is trusted
    (as before). Locally the tree is walked the way grep would (-R follows symlinks, -r does not) and judged:
    a secret not covered by --exclude / --include (or a link to one: `notes.txt -> .env.local`) denies;
    a tree without secrets is fine. An unfinished walk (cap) denies."""
    paths, globs, _ = _grep_operands(args)
    msg = ("recursive grep would include .env / parameters.yml. Use the Grep tool, or add "
           "--exclude='.env*' --exclude='parameters*.yml'.")
    if not local:
        return None if globs["--exclude"] else msg
    deref = any(re.match(r"^-[a-zA-Z]*R", t) or t == "--dereference-recursive" for t in args)
    roots = [expand_path(normalize(p), cwd) for p in paths] if paths else [cwd]
    cap, seen, visited = scan_cap(), 0, set()
    for root in filter(os.path.isdir, roots):
        for dp, dns, fns in os.walk(root, followlinks=deref):
            real = os.path.realpath(dp)
            visited.add(real)
            dns[:] = [d for d in dns if d != ".git" and not any(fnmatch.fnmatch(d, g) for g in globs["--exclude-dir"])
                      and os.path.realpath(os.path.join(dp, d)) not in visited]
            for f in fns:
                seen += 1
                p = os.path.join(dp, f)
                if seen > cap:
                    return "this tree is too large to check for protected secrets files before a recursive grep. Use the Grep tool."
                if os.path.islink(p) and not deref:
                    continue  # grep -r does not follow links met while recursing
                if any(fnmatch.fnmatch(f, g) for g in globs["--exclude"]):
                    continue
                if globs["--include"] and not any(fnmatch.fnmatch(f, g) for g in globs["--include"]):
                    continue
                if is_secret_path(p):
                    return (f"recursive grep would include {os.path.relpath(p, cwd)}, a protected secrets file "
                            f"(or a link to one). Use the Grep tool, or --exclude it.")
    return None


def rg_follow_violation(args, cwd):
    """Reason `rg -L` / `--follow` would print a secret through a symlink: ripgrep skips hidden files (.env) but
    follows a visible link (`notes.txt -> .env.local`) into them. Walks the operand directories (cwd if none)."""
    roots = [r for r in (expand_path(normalize(a), cwd) for a in args if not a.startswith("-")) if os.path.isdir(r)]
    cap, seen, visited = scan_cap(), 0, set()
    for root in roots or [cwd]:
        for dp, dns, fns in os.walk(root, followlinks=True):
            visited.add(os.path.realpath(dp))
            dns[:] = [d for d in dns if not d.startswith(".") and os.path.realpath(os.path.join(dp, d)) not in visited]
            for f in fns:
                seen += 1
                if seen > cap:
                    return "this tree is too large to check for protected secrets files before rg --follow. Use the Grep tool."
                p = os.path.join(dp, f)
                if not f.startswith(".") and os.path.islink(p) and resolves_to_secret(p):
                    return f"rg --follow would print {os.path.relpath(p, cwd)}, a symlink to a protected secrets file. Use the Grep tool."
    return None


def shell_command_string(seg):
    """The script given to a shell as `sh -c STRING` / `bash -lc STRING` in this segment, or None."""
    for k, w in enumerate(seg[:-1]):
        if os.path.basename(w) in SHELLS:
            for j in range(k + 1, len(seg) - 1):
                if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", seg[j]):
                    return seg[j + 1]
                if not seg[j].startswith("-"):
                    break
    return None


def script_of(seg, idx):
    """Script file run by this segment (python x.py, php -f x.php, ./x.sh), or None."""
    prog = os.path.basename(seg[idx])
    args = seg[idx + 1:]
    if not INTERPRETER.match(prog):
        return seg[idx] if "/" in seg[idx] else None
    skip = False
    for k, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a[:1] in "<>" or re.match(r"^\d>", a):
            skip = a in ("<", ">", ">>", "2>", "&>")  # redirect target follows
            continue
        if a == "-r" and not prog.startswith("php"):
            skip = True  # node/ruby -r MODULE
            continue
        if a in INLINE_FLAGS:
            return None
        if a == "-f" and prog.startswith("php") and k + 1 < len(args):
            return args[k + 1]
        if a in VALUE_FLAGS:
            skip = True
            continue
        if a.startswith("-") or (a == "run" and prog in ("deno", "bun")):
            continue
        return a
    return None


NAMED_ENV_READ = re.compile(
    r"""(?:\bgetenv\s*\(|\$_(?:ENV|SERVER)\[|\bos\.environ(?:\.get\s*\(|\s*\[)|\bos\.getenv\s*\("""
    r"""|\bprocess\.env\s*\[|\bENV\[)\s*(['"])(\w+)\1\s*[\])]?|\bprocess\.env\.([A-Z][A-Z0-9_]*)\b(?!\s*(?:\?\.)?[(`])""")  # UPPER_SNAKE name, not a call (.valueOf())


def bin_env_read(src):
    """The source reads the environment beyond plain named reads of non-secret variables."""
    def keep(m):
        return " " if not SECRET_VAR.match(m.group(2) or m.group(3)) else m.group(0)
    return bool(ENV_READ_RE.search(NAMED_ENV_READ.sub(keep, src)))


def script_violation(path, cwd, depth):
    """Reason if an (untracked or locally modified) script would read secrets, else None."""
    try:
        if os.path.getsize(path) > MAX_SCRIPT:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            src = fh.read()
    except OSError:
        return None
    name = os.path.basename(path)
    if src.startswith("#!") and re.match(r"#!\S*(?:/env\s+)?(?:\S*/)?(?:ba|z|da)?sh\b", src) or name.endswith(".sh"):
        r = bash_violation(src, os.path.dirname(path), depth + 1)
        return f"script {name}: {r}" if r else None
    if ignored_bin_script(path):
        # gitignored bin/ script: only plain reads of non-secret-looking variables (APP_ENV, argv) pass
        if bin_env_read(src):
            return f"script {name} reads environment variables (which hold secrets from .env / env_file)"
    elif ENV_READ_RE.search(src):
        return f"script {name} reads environment variables (which hold secrets from .env / env_file)"
    lit = code_links_secret(src, [cwd, os.path.dirname(path)])
    if lit:
        return f"script {name} reads {lit}, a symlink to a protected secrets file"
    names = mentioned_protected(src, cwd)
    for n in names:
        if is_strict(n):
            return f"script {name} references the protected file {n}"
    if names:  # credential files / custom patterns: only if the referenced file really exists
        for f in mention_forms(src):
            if f in names or os.path.basename(f) in names:
                for d in (cwd, os.path.dirname(path)):
                    full = os.path.join(d, os.path.expanduser(f))
                    if os.path.lexists(full) and is_secret(full):
                        return f"script {name} references the protected file {f}"
    return None


def bash_violation(raw, cwd, depth=0):
    """Reason the shell command must be denied, or None."""
    if depth > 2:
        return None
    raw = raw or ""
    cmd = normalize(raw)

    for rx, reason in BASH_RULES:
        if rx.search(cmd):
            return f"{reason}. {HELP}"

    try:
        tokens = tokenize(raw)
    except ValueError:
        tokens = None

    if tokens is None:
        # Unparseable: be conservative
        r = cli_violation(cmd, _lenient_segments(cmd))
        if r:
            return f"{r}. {HELP}"
        if any(is_strict(n) for n in mentioned_protected(cmd, cwd)):
            return f"command touches a protected secrets file. {HELP}"
        if KNOWN_TOKENS.search(raw):
            return f"the command contains what looks like a real token / private key. {CLI_HELP}"
        return git_violation(raw, cwd)

    segs = list(segments(tokens))
    r = cli_secret(segs, raw)
    if r:
        return f"{r}. {CLI_HELP}"
    # `<producer> | envctl set F K --stdin` prints nothing, whatever the producer is - and nothing else may ride along
    safe_pipe = is_stdin_pipe_to_envctl(segs, raw)
    r = None if safe_pipe else cli_violation(cmd, segs)
    if r:
        return f"{r}. {HELP}"
    if is_envctl_call(tokens, raw) or safe_pipe:
        return None
    # guard tampering via shell
    if GUARD_PATHS.search(cmd) and WRITE_HINTS.search(cmd):
        return GUARD_MSG

    local = not NONLOCAL.search(cmd)
    # `sh -c STRING` runs in this very directory: judge the string as a command of its own unless something else
    # (cd, ssh, docker, xargs ...) may change where it runs
    shell_local = not NONLOCAL.search(re.sub(r"(?:^|(?<=[\s;&|(]))(?:sh|bash|zsh)(?=\s|$)", " ", cmd))
    states = _seg_states(segs, cwd)
    for n, seg in enumerate(segs):
        if env_dump(seg):
            return f"this prints environment variables (which hold secrets from .env / env_file). {HELP}"
        prog, idx = program_of(seg)
        has_redirect_in = any(t.startswith("<") for t in seg)
        name_only = prog in NAME_ONLY and not has_redirect_in and not (
            prog == "find" and any(t in ("-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for t in seg))
        # drop git exclude pathspecs (:!.env  :(exclude)**/.env*) and --exclude=... flags: they name files to SKIP
        words = [t for t in seg if not re.match(r"^(?::(?:!|\^|\(exclude)|--exclude(?:-dir)?=)", t)]
        redirect_targets = [seg[k + 1] for k, t in enumerate(seg[:-1]) if t.startswith(">") and t != ">&"]
        if name_only and not any(is_secret(os.path.join(cwd, t)) for t in redirect_targets):
            continue
        skip = {k for k, t in enumerate(seg) if mentioned_protected(normalize(t), cwd)
                and (creates_new_file(t, seg, k, prog, cwd, local) or credential_use(seg, k, prog))}
        if prog == "jq" and (fk := _jq_filter_pos(seg[idx + 1:])) is not None:
            skip.add(idx + 1 + fk)  # jq's filter is code (`.env` is a field), not a file name; -f's file stays checked
        words = [t for k, t in enumerate(seg) if k not in skip and t in words]
        repos = [c.repo for c in _git_calls(seg, *states[n])] if prog == "git" else None
        secret_words = [w for w in words if mentioned_protected(normalize(w), cwd)
                        and word_is_secret(w, prog, cwd, local, repos)]
        if secret_words:
            names = sorted({n for w in secret_words for n in mentioned_protected(normalize(w), cwd)})
            return f"command touches protected secrets file(s): {', '.join(names)}. {HELP}"
        linked = [w for w in words if local and word_links_secret(w, cwd)]
        if linked:
            return f"{linked[0]} is a symlink to a protected secrets file. {HELP}"
        if local and INTERPRETER.match(prog):
            lit = next(filter(None, (code_links_secret(w, [cwd]) for w in words if re.search(r"[\s(]", w))), None)
            if lit:
                return f"inline code reads {lit}, a symlink to a protected secrets file. {HELP}"
        globbed = [t for t in words if glob_hits_protected(t, cwd, local)]
        if globbed:
            return (f"the glob {globbed[0]!r} could expand to a protected secrets file (e.g. .env, parameters.yml, "
                    f"a private key). Use a narrower pattern or exclude them. {HELP}")
        if prog in ("grep", "egrep", "fgrep") and any(re.match(r"^-[a-zA-Z]*[rR]", t) or t in ("--recursive", "--dereference-recursive") for t in seg):
            r = recursive_grep_violation(seg[idx + 1:], cwd, local)
            if r:
                return r
        if prog == "rg" and local and any(re.match(r"^-[a-zA-Z]*L", t) or t == "--follow" for t in seg[idx + 1:]):
            r = rg_follow_violation(seg[idx + 1:], cwd)
            if r:
                return r
        if shell_local and (inner := shell_command_string(seg)) is not None:
            r = bash_violation(inner, cwd, depth + 1)
            if r:
                return r
        if prog in ("rg", "ag", "ack") and any(t in ("--hidden", "-uu", "-uuu", "--no-ignore", "-u", "-.") for t in seg):
            return "this search includes hidden/ignored files such as .env. Use the Grep tool."
        # scripts written by the agent: scan them before they run
        if idx < len(seg):
            script = script_of(seg, idx)
            if not script and has_redirect_in and INTERPRETER.match(prog):
                k = next(k for k, t in enumerate(seg) if t.startswith("<"))
                script = seg[k + 1] if seg[k] == "<" and k + 1 < len(seg) else None
            if script:  # scanned even for "non-local" commands (bash x.sh): scanning only adds denials
                path = os.path.join(cwd, os.path.expanduser(script))
                direct = not INTERPRETER.match(prog)  # ./x.sh - must really be an executable file
                if os.path.isfile(path) and (not direct or os.access(path, os.X_OK)) and not trusted_code(path):
                    r = script_violation(path, cwd, depth)
                    if r:
                        return (f"{r}. Unreviewed scripts may not read secrets; use envctl, or ask the user to "
                                f"review and run it (`! {prog} {script}`).")

    return git_violation(raw, cwd)


# ------------------------------------------------------------------ git policy
# `git diff` / `git grep` read the WORKING TREE (a problem when a committed protected file has local
# changes); a stash holds uncommitted changes (and `stash -u` untracked files), so commands that print
# its content leak protected files even when the working tree is clean. Both are decided per git
# invocation from its shlex tokens: which repository it targets, which subcommand, what it prints.

GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source"}
GIT_PATHSPEC_OPTS = {"--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs"}
STASH_REV = re.compile(r"(?:refs/)?stash(?:@\{[^}\s]*\})?(?:[\^~]\d*)*")  # by name: only for an unknown repo
GIT_STRING_RUNNERS = SHELLS | {"ksh", "eval"}  # shells that take git inside a string; SHELLS itself stays intact
UNKNOWN = object()  # a config value that cannot be known statically (--config-env=K=VAR with VAR unset)
ARG_FEEDERS = {"xargs", "parallel", "find"}  # run git with arguments (revisions) supplied at run time
GitCall = collections.namedtuple("GitCall", "repo sub args cfg cfg_unknown namespace fed", defaults=(False,))

PATCH_OPT = re.compile(r"-[pu]|-c|--cc|-U\d*|--unified(?:=.*)?|--patch(?:-with-(?:stat|raw))?|-L.*"
                       r"|--word-diff(?:=.*)?|--color-words(?:=.*)?|--binary")
NAME_OPTS = ("--name-only", "--name-status")  # replace the patch, even next to -p
STAT_OPTS = ("--stat", "--shortstat", "--numstat", "--summary", "--raw", "--dirstat", "--compact-summary",
             "--quiet", "--no-patch")  # replace the default patch, but an explicit -p still prints it
GREP_NAMES = re.compile(r"--name-only|--files-with-matches|--files-without-match|--count|--quiet|-[A-Za-z]*[lLcq][A-Za-z]*")
PATCH_DEFAULT = {"show", "diff", "difftool"}  # print a patch unless told otherwise
PATCH_ON_REQUEST = {"log", "whatchanged", "reflog", "diff-tree", "diff-index", "diff-files", "range-diff"}
CONTENT = {"archive", "format-patch", "fast-export", "blame", "annotate", "grep"}  # always print file content
STASH_READERS = PATCH_DEFAULT | PATCH_ON_REQUEST | CONTENT
WORKTREE_READERS = {"diff", "diff-index", "diff-files", "grep", "difftool"}
IMPLICIT_ALL = {"--all", "-g", "--walk-reflogs", "--reflog", "--indexed-objects"}  # walk every ref, stash included
KNOWN_SUBS = STASH_READERS | {"stash", "status", "add", "commit", "push", "pull", "fetch", "clone", "init", "checkout",
                              "switch", "branch", "merge", "rebase", "reset", "tag", "remote", "config", "rm", "mv",
                              "restore", "ls-files", "ls-tree", "rev-parse", "rev-list", "describe", "clean",
                              "cherry-pick", "revert", "worktree", "submodule", "apply", "am", "cat-file"}


def _dir_join(base, p):
    """Directory p resolved against base; None when it cannot be known statically ($VAR, glob, `-`, `+N`)."""
    if not p or p == "-" or p.startswith("+") or re.search(r"[$`*?\[]", p):
        return None
    p = os.path.expanduser(p)
    if base is None and not os.path.isabs(p):
        return None
    return os.path.normpath(os.path.join(base or "/", p))


def _cd_target(seg, base):
    """(is_cd, directory after the segment). cd/pushd/popd without a static argument => unknown (None)."""
    prog, idx = program_of(seg)
    if prog not in ("cd", "pushd", "popd"):
        return False, base
    args = [a for a in seg[idx + 1:] if a not in ("--", "-P", "-L", "-e", "-@")]
    return True, (None if prog == "popd" or not args else _dir_join(base, args[0]))


def _exported(seg):
    """Variables a segment sets for the later ones: `export A=b`, `A=b` on its own."""
    words = seg[1:] if seg and seg[0] == "export" else seg
    pairs = [re.match(r"^([A-Za-z_]\w*)=(.*)$", w, re.S) for w in words]
    return {m.group(1): m.group(2) for m in pairs if m} if all(pairs) else {}


def _seg_states(segs, cwd):
    """Per segment: (directories it may run in, exported variables). A cd/pushd moves later segments there;
    earlier directories stay candidates because `(cd x; ...)` and pipelines run cd in a subshell."""
    out, bases, cur, env = [], [cwd], cwd, {}
    for seg in segs:
        out.append((list(bases), dict(env)))
        moved, cur = _cd_target(seg, cur)
        if moved and cur not in bases:
            bases.append(cur)
        env.update(_exported(seg))
    return out


def _git_start(seg):
    """(index of the `git` word, inline env assignments before it, git's arguments come from a pipe/xargs),
    or None when seg is not a git command."""
    env, i = {}, 0
    while i < len(seg):
        m = re.match(r"^([A-Za-z_]\w*)=(.*)$", seg[i], re.S)
        if m:
            env[m.group(1)] = m.group(2)
        elif not (seg[i] in PREFIXES or seg[i] == "env" or (i and seg[i - 1] == "env" and seg[i].startswith("-"))):
            break
        i += 1
    fed = i < len(seg) and os.path.basename(seg[i]) in ARG_FEEDERS  # xargs [opts] git ..., find -exec git ...
    if fed:
        i = next((j for j in range(i + 1, len(seg)) if os.path.basename(seg[j]) == "git"), len(seg))
    return (i, env, fed) if i < len(seg) and os.path.basename(seg[i]) == "git" else None


def _env_config(env):
    """Config entries given through GIT_CONFIG_COUNT/KEY_n/VALUE_n and GIT_CONFIG_PARAMETERS, in order."""
    out = []
    for j in range(min(int(env["GIT_CONFIG_COUNT"]) if env.get("GIT_CONFIG_COUNT", "").isdigit() else 0, 64)):
        if env.get(f"GIT_CONFIG_KEY_{j}"):
            out.append((env[f"GIT_CONFIG_KEY_{j}"].lower(), env.get(f"GIT_CONFIG_VALUE_{j}", "")))
    try:
        entries = shlex.split(env.get("GIT_CONFIG_PARAMETERS", ""))
    except ValueError:
        entries = []
    for e in entries:
        k, eq, v = e.partition("=")
        out.append((k.lower(), v if eq else None))
    return out


def parse_git(seg, base, exported=None):
    """GitCall for a segment that runs git from directory `base`, else None. Walks the global options
    (-C, -c, --git-dir, --work-tree, --config-env, --no-pager ...) and the GIT_* environment to find the
    repository, the subcommand, its arguments and the inline config. repo is None when it is not statically
    known; otherwise (directory, git options) as understood by common._git."""
    start = _git_start(seg)
    if not start:
        return None
    i, inline, fed = start
    env = {k: v for k, v in os.environ.items() if k.startswith("GIT_")}
    env.update(exported or {}); env.update(inline)
    cfg = _env_config(env)
    # config files redirected / HOME changed in this command: the repository's own config is not what git reads
    cfg_unknown = any(k in {**(exported or {}), **inline} for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG", "HOME", "XDG_CONFIG_HOME"))
    git_dir, work_tree, flags, i = env.get("GIT_DIR"), env.get("GIT_WORK_TREE"), [], i + 1
    namespace = bool(env.get("GIT_NAMESPACE"))
    while i < len(seg) and seg[i].startswith("-"):
        name, eq, val = seg[i].partition("=")
        if seg[i] in ("-C", "-c") or (name in GIT_VALUE_OPTS and not eq):
            name, val, i = seg[i], seg[i + 1] if i + 1 < len(seg) else "", i + 1
        if name == "-C":
            base = _dir_join(base, val)
        elif name == "-c":
            k, eq, v = val.partition("=")
            cfg.append((k.lower(), v if eq else None))
        elif name == "--config-env":
            k, _, var = val.partition("=")
            cfg.append((k.lower(), env.get(var, os.environ.get(var, UNKNOWN))))
        elif name == "--git-dir":
            git_dir = val
        elif name == "--work-tree":
            work_tree = val
        elif name == "--namespace":
            namespace = True
        elif name in GIT_PATHSPEC_OPTS:
            flags.append(name)
        i += 1
    opts = tuple(([f"--git-dir={git_dir}"] if git_dir else []) + ([f"--work-tree={work_tree}"] if work_tree else []) + flags)
    static = base is not None and not any(re.search(r"[$`*?\[]", o) for o in opts)
    return GitCall((base, opts) if static else None, seg[i] if i < len(seg) else None, seg[i + 1:], cfg, cfg_unknown, namespace, fed)


def _git_calls(seg, bases, exported):
    """parse_git for every directory the segment may run in."""
    return [c for b in bases if (c := parse_git(seg, b, exported))]


def _git_bool(v):
    """git's boolean parse of a config value: no value => true, empty => false, numbers by value."""
    if v is None or v is UNKNOWN:
        return True
    v = v.strip().lower()
    return v in ("true", "yes", "on") or bool(re.fullmatch(r"[+-]?\d+[kmg]?", v) and int(v.rstrip("kmg")) != 0)


def _show_patch(call):
    """`git stash show` prints a patch by default if stash.showPatch is set (inline -c / env win over config files)."""
    for name, val in reversed(call.cfg):
        if name == "stash.showpatch":
            return _git_bool(val)
    return call.cfg_unknown or call.repo is None or git_config_bool(call.repo, "stash.showPatch")


def _alias(call):
    """Expand `git <alias>` (inline -c alias.X=... or the repository's config) to the real subcommand."""
    for _ in range(3):
        if call.sub is None or call.sub in KNOWN_SUBS:
            break
        value = next((v for k, v in reversed(call.cfg) if k == f"alias.{call.sub}"), None)
        if value is None and call.repo is not None:
            try:
                value = subprocess.run(["git", "-C", call.repo[0], *call.repo[1], "config", "--get", f"alias.{call.sub}"],
                                       capture_output=True, text=True, timeout=3).stdout.strip() or None
            except Exception:
                value = None
        if value and value.startswith("!"):
            return call._replace(sub="!" + call.sub)  # a shell alias runs anything: judged as an unknown subcommand
        if not value:
            break
        try:
            words = shlex.split(value)
        except ValueError:
            break
        if not words:
            break
        call = call._replace(sub=words[0], args=words[1:] + call.args)
    return call


def _split_args(args):
    """(options and revisions, pathspecs). Pathspecs follow `--`; magic ones (':!x', ':(exclude)x') count without it.
    `**/` in front of a name is read as 'any directory, or none' (the README's example form)."""
    if "--" in args:
        k = args.index("--")
        opts, specs = args[:k], args[k + 1:]
    else:
        specs = [a for a in args if re.match(r"^:(?:[!^]|\()", a)]
        opts = [a for a in args if a not in specs]
    return opts, specs + [m.group(1) + m.group(2) for a in specs for m in [re.match(r"^(:(?:[!^]|\(exclude[^)]*\)))\*\*/(.*)$", a)] if m]


def prints_patch(opts, default):
    """Does the command print file content as a patch? Name lists win over -p; stats replace the patch only
    when no explicit -p/-U/--cc asks for it."""
    if any(o in NAME_OPTS for o in opts):
        return False
    if any(PATCH_OPT.fullmatch(o) for o in opts):
        return True
    return default and not any(o.startswith(STAT_OPTS) or o == "-s" for o in opts)


def _rev_parts(tok, sub):
    """Revisions named by one argument: `A..B`, `^A`, `A^!`; `REV:path` is left to the path rule
    (word_is_secret) for show/cat-file/blame/grep, where it names one blob or tree listing."""
    m = re.match(r"((?:[^:{]|\{[^}]*\})*)(?::(.*))?$", tok, re.S)
    rev, path = (m.group(1), m.group(2)) if m else (tok, None)  # unbalanced `{`: whole token is the rev
    if path is not None and sub in ("show", "cat-file", "blame", "annotate", "grep"):
        return []
    parts = [re.sub(r"\^[!@]$", "", p.lstrip("^")) for p in re.split(r"\.{2,3}", rev)]
    return [p for p in parts if p and not p.startswith("-")]


UNRESOLVED_REV = re.compile(r"(?:^|\.\.|\^):/")  # $VAR / $(cmd) / `cmd`, or `:/message` (searches every ref)


def _touches_stash(call, opts):
    """The command reads stash content: names a stash commit/tree (resolved by id), or walks every ref.
    A revision that cannot be resolved statically ($VAR, $(cmd), `:/text`) or arguments fed in at run time
    (xargs) may be the stash, so they count."""
    if call.fed or any(o in IMPLICIT_ALL or o.startswith("--glob") for o in opts):
        return True
    for t in (t for t in opts if not t.startswith("-")):
        # for show/cat-file/... `REV:path` is the path rule's, so only REV can be an unresolved revision
        rev = t.split(":", 1)[0] if call.sub in ("show", "cat-file", "blame", "annotate", "grep") else t
        if re.search(r"[$`]", rev) or UNRESOLVED_REV.search(t):
            return True
    revs = [p for t in opts if not t.startswith("-") for p in _rev_parts(t, call.sub)][:20]
    return any(_rev_stashed(r, [call.repo]) for r in revs)


def _reads_blob_by_id(call, opts):
    """cat-file prints an object named without `REV:path` (a bare blob id/ref, not a stash commit or tree).
    A stash blob has no id we track, so any such blob (or unreadable object) may be stash content."""
    for o in [t for t in opts if not t.startswith("-")][:20]:
        if ":" in o or o in ("blob", "tree", "commit", "tag"):
            continue  # REV:path is the path rule's; a leading <type> word is not an object
        try:
            r = _git(["cat-file", "-t", o], call.repo) if call.repo is not None else None
        except Exception:
            r = None
        if r is None or r.returncode != 0 or r.stdout.strip() == "blob":
            return True
    return False


def git_call_violation(call):
    """Reason string if this git invocation prints a stash / working-tree change of a protected file."""
    call = _alias(call)
    sub = call.sub
    opts, specs = _split_args(call.args)
    # `git $X ...`, `git $(cmd) ...`, a shell alias (`!cmd`): the subcommand is only known at run time
    unknown_sub = bool(sub) and (sub.startswith("!") or bool(re.search(r"[$`]", sub)))
    if call.namespace and (sub in STASH_READERS or sub == "cat-file" or unknown_sub):
        # refs/stash lives under refs/namespaces/<ns>/ here, so no ref name can be judged: deny outright
        return ("git --namespace / GIT_NAMESPACE hides stash refs from name-based checks; this output could "
                "reveal secrets files. Drop the namespace.")
    if sub == "stash":
        words = [o for o in opts if not o.startswith("-")]
        action = words[0] if words else "push"
        if action not in ("show", "list"):
            return None
        patch, touches = prints_patch(opts, _show_patch(call) if action == "show" else False), True
    elif sub in STASH_READERS:
        if sub in CONTENT:
            patch = not (sub == "grep" and any(GREP_NAMES.fullmatch(o) for o in opts))
        else:
            patch = prints_patch(opts, sub in PATCH_DEFAULT)
        touches = None  # decided below, only if the command prints a patch
    elif unknown_sub:
        patch, touches = True, True  # it may be any content printer, reading anything
    elif sub == "cat-file":
        batch = [o for o in opts if re.fullmatch(r"--batch(?:-command)?(?:=.*)?", o)]
        if not batch and any(o in ("-t", "-s", "-e") or o.startswith("--batch-check") for o in opts):
            return None  # type / size / existence: no content
        patch = True
        # --batch reads object names from stdin: unknowable, so it counts as touching the stash
        touches = bool(batch) or _touches_stash(call, opts) or _reads_blob_by_id(call, opts)
    else:
        return None
    if not patch:
        return None
    if sub in WORKTREE_READERS or unknown_sub:
        dirty = ["(unknown repository)"] if call.repo is None else dirty_tracked_protected(call.repo, specs)
        if dirty:
            return (f"committed secrets file(s) with local changes: {', '.join(dirty[:5])}; this output could "
                    "reveal them. Append exclusions, e.g.: -- . ':!.env*' ':!**/.env*' ':!parameters*.yml' "
                    "':!**/parameters*.yml' (or use --stat / --name-only).")
    if call.repo is None:
        touches = True  # repository unknown: no object id can be judged against its stash, so fail closed
    elif touches is None:
        touches = _touches_stash(call, opts)
    if touches:
        files = ["(unknown repository)"] if call.repo is None else stash_protected(call.repo, specs)
        if files:
            return (f"stash entries touch secrets file(s): {', '.join(files[:5])}; this output could reveal them. "
                    "Use --stat / --name-only, or append exclusions, e.g.: -- . ':!.env*' ':!**/.env*'.")
    return None


def _subst_end(text, i):
    """Index just past the command substitution whose body starts at i (after `$(`), or None if unbalanced."""
    depth, quote = 1, None
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _hoist_substitutions(text):
    """`$(cmd)` and `cmd` outside single quotes become one word `$_SG` where they stand, and the bodies run as
    commands of their own after it. Without this the shell-style split would cut the enclosing command at the
    substitution and drop its remaining arguments (`git log $(git rev-parse stash) -p`)."""
    out, inner, i, quote = [], [], 0, None
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            out.append(text[i:i + 2]); i += 2; continue
        if quote == "'":
            quote = None if c == "'" else quote
        elif c in "'\"":
            quote = None if quote == c else (quote or c)
        elif c == "$" and text[i + 1:i + 2] == "(":
            end = _subst_end(text, i + 2)
            if end is not None:
                inner.append(text[i + 2:end - 1]); out.append("$_SG"); i = end; continue
        elif c == "`":
            end = i + 1
            while end < len(text) and text[end] != "`":
                end += 2 if text[end] == "\\" else 1
            if end < len(text):
                inner.append(text[i + 1:end]); out.append("$_SG"); i = end + 1; continue
        out.append(c)
        i += 1
    return " ; ".join(["".join(out)] + [_hoist_substitutions(x) for x in inner])


def _git_walk(segs, bases, depth):
    for seg, (cands, env) in zip(segs, _seg_states(segs, bases[0])):
        cands = bases + [b for b in cands if b not in bases]
        for call in _git_calls(seg, cands, env):
            r = git_call_violation(call)
            if r:
                return r
        # git inside a quoted string: bash -c 'cd repo && git show stash@{0}', eval "..."
        for w in seg if program_of(seg)[0] in GIT_STRING_RUNNERS else ():
            if depth < 2 and re.search(r"\s", w) and "git" in w:
                try:
                    inner = list(segments(tokenize(_hoist_substitutions(w))))
                except ValueError:
                    continue
                r = _git_walk(inner, cands, depth + 1)
                if r:
                    return r
    return None


def git_violation(raw, cwd, depth=0):
    """Reason string if a git command in `raw` would print a stash or a dirty working-tree change of a protected file."""
    hoisted = _hoist_substitutions(raw)
    try:
        segs = list(segments(tokenize(hoisted)))
    except ValueError:
        segs = _lenient_segments(hoisted)  # unbalanced quote (an apostrophe in a comment): judge the words anyway
    return _git_walk(segs, [cwd], depth)


def check_bash(ti, cwd):
    r = bash_violation(ti.get("command", ""), cwd)
    if r:
        deny(r)
    allow()


# ------------------------------------------------------------------ MCP and other tools

# Fields that hold code / a shell command in MCP tools (shell, code runners, docker, ssh ...).
CODE_KEYS = {"command", "cmd", "commands", "script", "code", "shell", "bash", "source", "snippet"}
READ_ONLY_TOOL = re.compile(r"(?i)(?:^|_)(?:read|get|list|search|find|query|describe|view|show|stat)(?:_|$)")


def _strings(v, key=""):
    if isinstance(v, str):
        yield key, v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from _strings(x, str(k).lower())
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x, key)


def check_generic(tool, ti, cwd):
    """MCP servers and any other tool: path arguments may not point at secrets, code arguments
    go through the same rules as Bash, and the guard itself may not be written."""
    writes = not READ_ONLY_TOOL.search(tool.split("__")[-1])
    for key, s in _strings(ti):
        if key in CODE_KEYS and s.strip():
            r = bash_violation(s, cwd)
            if r:
                deny(f"{tool}: {r}")
            continue
        if len(s) > 4096 or not s.strip() or re.search(r"\s", s.strip()):
            continue  # free text (prompts, descriptions): not a path
        p = s.strip()
        if p.startswith("file://"):
            p = p[7:]
        full = os.path.join(cwd, os.path.expanduser(p))
        if (is_protected(full) and (os.path.lexists(full) or is_strict(full)) and not tracked_clean(full)
                or resolves_to_secret(full)):
            deny(f"{tool} would access the protected secrets file {os.path.basename(full)}. {HELP}")
        if writes and is_guard_file(full):
            deny(f"{tool}: {GUARD_MSG}")
    if writes and writes_kill_switch(ti):
        deny("writing the hook kill-switch is not allowed. Ask the user.")
    allow()


# ------------------------------------------------------------------ main

def main():
    raw_in = sys.stdin.read()
    try:
        data = json.loads(raw_in)
        tool = data.get("tool_name", "")
        ti = data.get("tool_input", {}) or {}
        cwd = data.get("cwd") or os.getcwd()
        load_config(cwd)
        if tool == "Bash":
            check_bash(ti, cwd)
        elif tool in ("Read", "Edit", "MultiEdit", "Write", "NotebookEdit"):
            check_file_tool(tool, ti, cwd)
        elif tool == "Grep":
            check_grep(ti, cwd)
        elif tool in ("Glob", "TodoWrite", "Agent", "Task"):
            allow()  # names only / free text
        else:
            check_generic(tool, ti, cwd)
        allow()
    except SystemExit:
        raise
    except Exception as e:
        # Fail closed only when the call looks secret-related; otherwise don't brick the session.
        if re.search(r"\.env|parameters|environ|secret|\.pem|\.key\b|credentials|id_rsa|id_ed25519", raw_in, re.I):
            deny(f"internal error ({type(e).__name__}); refusing a secret-related call to be safe.")
        allow()


if __name__ == "__main__":
    main()
