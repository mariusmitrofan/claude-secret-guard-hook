"""Shared definitions for secret-guard (hook) and envctl (helper).

Edit PROTECTED / ALLOWED to change which files are guarded, or (preferred, survives updates)
add patterns in a config file - see load_config():

  ~/.config/secret-guard/config.json   (or $SECRET_GUARD_CONFIG)
      {"protected": ["*.secret"], "protected_paths": ["*/keys/*"], "allowed": ["public.pem"]}
  <project>/.secret-guard.json         found by walking up from the cwd; ADDITIVE ONLY
      {"protected": [...], "protected_paths": [...]}   ("allowed" is ignored here: the agent
                                                         can write project files)

Name patterns are matched against the file's basename, path patterns against the absolute
path (fnmatch).

Policy: files committed to git never contain real secrets. A protected file that is
tracked AND identical to HEAD is therefore readable; any local change (staged or not)
makes it protected again.
"""
import fnmatch
import functools
import json
import os
import re
import subprocess

# --- STRICT: env / parameter files. In shell commands these are denied even when the file
# does not exist on the host (it may exist inside a container, after a cd, ...).
STRICT = [
    ".env",
    ".envrc",            # direnv: exports secrets into the shell
    ".env.*",            # .env.local, .env.prod, .env.local.php (Symfony dump-env) ...
    "*.env",             # docker env_file style: prod.env, db.env
    "parameters.yml",
    "parameters.yaml",
    "parameters_*.yml",
    "parameters_*.yaml",
    "*.decrypt.private.php",  # Symfony secrets vault decryption key
    # Symfony compiled container: holds every parameter value in plain text
    "*ProjectContainer.php",  # SF 2.x/3.x  app/cache/<env>/appDevDebugProjectContainer.php
    "*ProjectContainer.xml",  # SF 2.x/3.x  debug container dump
    "*Kernel*Container.php",  # SF 4+       var/cache/<env>/App_KernelDevDebugContainer.php
    "*Kernel*Container.xml",
]

# --- Credential files. In shell commands these only count when the file actually exists
# (locally) - so `openssl genrsa -out new.key` or `obj.key` in inline code are not blocked.
CREDENTIAL_FILES = [
    # private keys / keystores ("[!.]" so that jq paths like .data.key never match)
    "[!.]*.pem", "[!.]*.key", "[!.]*.p12", "[!.]*.pfx", "[!.]*.jks", "[!.]*.keystore",
    "[!.]*.keytab", "[!.]*.ppk", "[!.]*.p8",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
    # JSON credentials
    "credentials.json", "*[-_.]credentials.json", "*[-_.]credentials[-_.]*.json",
    "client_secret*.json", "service-account*.json", "service_account*.json",
    "*-firebase-adminsdk-*.json", "secrets.json", "*.secrets.json", "*[-_]key.json", "*[-_]keys.json",
    "auth.json",         # Composer: github-oauth / http-basic tokens
    # tool credential dotfiles
    ".npmrc", ".yarnrc.yml", ".pypirc", ".netrc", "_netrc", ".pgpass", ".my.cnf", ".mylogin.cnf",
    ".git-credentials", ".htpasswd", ".dockercfg", ".vault-token", ".boto", ".s3cfg",
    "secrets.yml", "secrets.yaml",
    "secrets.*.yaml", "secrets.*.yml", "secrets-*.yaml", "secrets-*.yml",
    # Terraform / OpenTofu: state holds every resource attribute in plain text
    "[!.]*.tfstate", "[!.]*.tfstate.backup", "[!.]*.tfstate.*.backup", "[!.]*.tfvars", "[!.]*.tfvars.json", "credentials.tfrc.json",
    ".terraformrc",
    ".mcp.json",         # MCP server definitions carry tokens in env / headers
    "kubeconfig", "[!.]*.kubeconfig",
]
PROTECTED = STRICT + CREDENTIAL_FILES

# Templates / public halves without real values: always readable/editable.
ALLOWED = [
    "*.dist",
    "*.example",
    "*.sample",
    "*.template",
    "*.tpl",
    "*.pub",
]

# Absolute path patterns (fnmatch on the full path).
PROTECTED_PATHS = [
    "/proc/*/environ",
    "*/.ssh/id_*",
    "*/.aws/credentials",
    "*/.kube/config",
    "*/.docker/config.json",
    "*/.config/gcloud/*credentials*",
    "*/.config/gcloud/legacy_credentials/*",
    "*/.config/gh/hosts.yml",
    "*/.claude/.credentials.json",
    "*/.claude.json",
    "*/.aws/sso/cache/*",
    "*/.aws/cli/cache/*",
    "*/.azure/*",
    "*/.terraform.d/credentials.tfrc.json",
]

# Config files that change what is protected: the agent may not write them.
USER_CONFIG = os.path.expanduser(os.environ.get("SECRET_GUARD_CONFIG") or "~/.config/secret-guard/config.json")
PROJECT_CONFIG_NAME = ".secret-guard.json"

# Names used to test whether a shell glob could expand to a protected file.
CANONICAL_NAMES = [
    ".env", ".envrc", ".env.local", ".env.prod", ".env.dev", ".env.test",
    ".env.staging", ".env.production", ".env.local.php", "prod.env",
    "parameters.yml", "parameters.yaml", "parameters_prod.yml",
    "appDevDebugProjectContainer.php", "appProdProjectContainer.php",
    "appDevDebugProjectContainer.xml", "App_KernelDevDebugContainer.php",
]

# Directories skipped when scanning a tree.
SKIP_DIRS = {".git", "node_modules", "vendor", "var", "cache", ".idea",
             ".cache", "__pycache__", ".venv", "venv", "dist", "build"}


# ------------------------------------------------------------------ config

def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _strings(v):
    return [s for s in v if isinstance(s, str) and s] if isinstance(v, list) else []


def find_project_config(start):
    d = os.path.abspath(os.path.expanduser(start or "."))
    if os.path.isfile(d):
        d = os.path.dirname(d)
    while True:
        p = os.path.join(d, PROJECT_CONFIG_NAME)
        if os.path.isfile(p):
            return p
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def load_config(cwd=None):
    """Merge user config (may add + allow) and project config (may only add) into the lists."""
    user = _read_json(USER_CONFIG)
    PROTECTED.extend(_strings(user.get("protected")))
    PROTECTED_PATHS.extend(_strings(user.get("protected_paths")))
    ALLOWED.extend(_strings(user.get("allowed")))
    proj = find_project_config(cwd) if cwd else None
    if proj:
        cfg = _read_json(proj)
        PROTECTED.extend(_strings(cfg.get("protected")))
        PROTECTED_PATHS.extend(_strings(cfg.get("protected_paths")))
    is_protected.cache_clear()


def is_config_file(path):
    full = os.path.realpath(os.path.expanduser(path))
    return full == os.path.realpath(USER_CONFIG) or os.path.basename(full) == PROJECT_CONFIG_NAME


# ------------------------------------------------------------------ matching

def _allowed(base):
    return any(fnmatch.fnmatch(base, p) for p in ALLOWED)


@functools.lru_cache(maxsize=1024)
def is_protected(path: str) -> bool:
    """Matches a protected pattern (regardless of git state)."""
    if not path:
        return False
    path = os.path.expanduser(path)
    full = os.path.abspath(path)
    base = os.path.basename(path.rstrip("/"))
    if _allowed(base):
        return False
    if any(fnmatch.fnmatch(full, pat) for pat in PROTECTED_PATHS):
        return True
    return any(fnmatch.fnmatch(base, p) for p in PROTECTED)


def is_strict(path: str) -> bool:
    """Env/parameter-style file: denied in shell commands even if it doesn't exist locally."""
    base = os.path.basename(os.path.expanduser(path).rstrip("/"))
    return not _allowed(base) and (any(fnmatch.fnmatch(base, p) for p in STRICT)
                                   or path.startswith("/proc/"))


def _repo(repo):
    """A repo is a directory, or (directory, git global options) as resolved by secret_guard.parse_git
    (`git -C DIR --git-dir=... --work-tree=...`)."""
    return (repo, ()) if isinstance(repo, str) else (repo[0], tuple(repo[1]))


def _git(args, cwd):
    d, opts = _repo(cwd)
    return subprocess.run(["git", "-C", d, *opts, *args], capture_output=True, text=True, timeout=3)


# Recognizable credentials (subset of gitleaks rules). Used to refuse committed files that break
# the "nothing secret in git" policy, and literal tokens on the command line.
KNOWN_TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"                      # AWS access key id
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}"                      # GitHub
    r"|\bgithub_pat_[A-Za-z0-9_]{40,}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}"                        # GitLab
    r"|\bxox[abposr]-[A-Za-z0-9-]{10,}"                   # Slack
    r"|\bsk-ant-[A-Za-z0-9_-]{20,}"                       # Anthropic
    r"|\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"                 # OpenAI-style
    r"|\b[sr]k_live_[0-9a-zA-Z]{20,}"                     # Stripe
    r"|\bAIza[0-9A-Za-z_-]{35}"                           # Google API key
    r"|\bnpm_[A-Za-z0-9]{36}"                             # npm
    r"|\bSG\.[\w-]{22}\.[\w-]{43}"                        # SendGrid
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"  # JWT
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")


def file_has_secret(full: str, limit: int = 1 << 20) -> bool:
    try:
        with open(full, encoding="utf-8", errors="replace") as fh:
            return bool(KNOWN_TOKENS.search(fh.read(limit)))
    except OSError:
        return True  # unreadable: assume the worst


@functools.lru_cache(maxsize=256)
def tracked_clean(path: str) -> bool:
    """True if path is committed to git and its bytes are identical to the HEAD blob, and it holds no
    recognizable credential (a private key or token committed by mistake stays protected).
    `git diff HEAD` is not enough: skip-worktree/assume-unchanged hide edits, and clean/smudge
    filters (git-crypt) make the decrypted worktree differ from the blob while diff stays quiet."""
    full = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(full):
        return False
    d, name = os.path.split(full)
    try:
        if _git(["ls-files", "--error-unmatch", "--", name], d).returncode != 0:
            return False
        work = _git(["hash-object", "--no-filters", "--", name], d)
        blob = _git(["rev-parse", f"HEAD:./{name}"], d)
        if work.returncode != 0 or blob.returncode != 0 or not work.stdout.strip():
            return False
        if work.stdout.strip() != blob.stdout.strip():
            return False
    except Exception:
        return False
    return not file_has_secret(full)


# Package-manager trees only. A bare bin/ or .bin/ is NOT here: the agent can write a script there and
# gitignore it (Go/.NET projects ignore bin/ anyway). vendor/bin and node_modules/.bin stay covered by their parent.
DEPENDENCY_DIRS = {"vendor", "node_modules", ".venv", "venv", "site-packages"}
BIN_DIRS = {"bin", ".bin"}


def trusted_code(path: str) -> bool:
    """Code the agent didn't write: committed and unchanged, or generated by a package manager
    (gitignored and under vendor/, node_modules/ ... - e.g. vendor/bin/phpunit)."""
    full = os.path.abspath(os.path.expanduser(path))
    if tracked_clean(full):
        return True
    if not DEPENDENCY_DIRS.intersection(full.split(os.sep)[:-1]):
        return False
    try:
        return _git(["check-ignore", "-q", "--", full], os.path.dirname(full)).returncode == 0
    except Exception:
        return False


def ignored_bin_script(path: str) -> bool:
    """Gitignored file directly under a bin/ or .bin/ dir (e.g. Symfony's bin/console when not committed).
    Not trusted like package-manager output: the caller scans it, with a narrower environment-read rule."""
    full = os.path.abspath(os.path.expanduser(path))
    if os.path.basename(os.path.dirname(full)) not in BIN_DIRS:
        return False
    try:
        return _git(["check-ignore", "-q", "--", full], os.path.dirname(full)).returncode == 0
    except Exception:
        return False


def committed_has_secret(rev_path: str, cwd: str) -> bool:
    """`git show REV:path` content holds a recognizable credential."""
    try:
        out = _git(["show", rev_path], cwd).stdout
    except Exception:
        return True
    return bool(KNOWN_TOKENS.search(out[: 1 << 20]))


def is_secret(path: str) -> bool:
    """Protected pattern AND not a clean committed file."""
    return is_protected(path) and not tracked_clean(path)


def resolves_to_secret(path: str) -> bool:
    """path is a symlink (or sits below one) whose existing target is a secret: `notes.txt -> .env`.
    The clean-in-git decision is made on the target, not on the innocent-looking link name."""
    full = os.path.abspath(os.path.expanduser(path))
    real = os.path.realpath(full)
    return real != full and os.path.exists(real) and is_secret(real)


def is_secret_path(path: str) -> bool:
    """The given path or whatever it resolves to is a secret."""
    return is_secret(path) or resolves_to_secret(path)


def dirty_tracked_protected(repo, pathspecs=()):
    """Committed protected files that currently have local changes (shown by git diff/grep), limited to
    what the given pathspecs (`-- . ':!.env'`) leave in the output."""
    try:
        out = _git(["status", "--porcelain", "-z", "--untracked-files=no", *(["--", *pathspecs] if pathspecs else [])],
                   repo).stdout
    except Exception:
        return []
    return [e[3:] for e in out.split("\0") if len(e) > 3 and is_protected(e[3:])]


@functools.lru_cache(maxsize=None)
def _stash_commits(d, opts):
    repo = (d, opts)
    try:
        r = _git(["stash", "list", "--format=%H %T %P"], repo)
        if r.returncode != 0:
            return frozenset() if _git(["rev-parse", "--git-dir"], repo).returncode != 0 else None
        entries = [line.split() for line in r.stdout.splitlines()]  # commit tree base [index [untracked]]
        ids = {i for e in entries for i in e[:2] + e[3:]}
        asks = [f"{p}^{{tree}}" for e in entries for p in e[2:]]
        if asks:
            r = _git(["rev-parse", *asks], repo)
            if r.returncode != 0:
                return None
            trees, k = r.stdout.split(), 0
            for e in entries:
                mine, k = trees[k:k + len(e) - 2], k + len(e) - 2
                # the index commit of a stash without staged changes has the base's tree: not stash content
                ids |= {t for t in mine[1:] if t != mine[0]}
        return frozenset(ids)
    except Exception:
        return None


def stash_commits(repo):
    """Object ids that carry stash content: every stash commit, its tree, the index (^2) and untracked-files
    (^3) commits and their trees. Empty when there is no stash; None when git fails (unknown)."""
    return _stash_commits(*_repo(repo))


def rev_in_stash(repo, rev: str) -> bool:
    """REV (`stash@{0}`, `refs/stash`, a sha, `stash@{0}^3`, `stash^{tree}`) names stash content.
    Resolved by object id, not by spelling. Unknown (git failure) counts as yes: callers ask only when a
    protected path is at stake."""
    ids = stash_commits(repo)
    if ids is None:
        return True
    if not ids:
        return False
    try:
        r = _git(["rev-parse", "--verify", "-q", rev], repo)
    except Exception:
        return True
    return r.returncode == 0 and r.stdout.strip() in ids


def git_config_bool(repo, name: str) -> bool:
    """Effective boolean value of a git config key (False when unset); True when it cannot be read."""
    try:
        r = _git(["config", "--type=bool", "--get", name], repo)
    except Exception:
        return True
    return r.returncode not in (0, 1) or r.stdout.strip() == "true"


def stash_protected(repo, pathspecs=()):
    """Protected paths touched by any stash entry (tracked changes and `stash -u` untracked files) that the
    pathspecs leave in the output; `git stash show -p` / `git show stash@{N}` print them.
    Unreadable stash => treated as protected."""
    try:
        refs = _git(["stash", "list", "--format=%gd"], repo)
        if refs.returncode != 0:
            return [] if _git(["rev-parse", "--git-dir"], repo).returncode != 0 else ["(unreadable stash)"]
        found = []
        tail = ["--", *pathspecs] if pathspecs else []
        for ref in refs.stdout.split():
            # ref^1 is the base commit, ref^3 (only with -u) holds the untracked files
            cmds = [["diff", "--name-only", "-z", f"{ref}^1", ref, *tail]]
            if _git(["rev-parse", "--verify", "-q", f"{ref}^3"], repo).returncode == 0:
                cmds.append(["diff-tree", "--root", "--no-commit-id", "-r", "--name-only", "-z", f"{ref}^3", *tail])
            for args in cmds:
                out = _git(args, repo)
                if out.returncode != 0:
                    return ["(unreadable stash)"]
                found += [p for p in out.stdout.split("\0") if p and is_protected(p) and p not in found]
        return found
    except Exception:
        return ["(unreadable stash)"]


def is_yaml(path: str) -> bool:
    return path.endswith((".yml", ".yaml"))


def _skippable(dirpath, name, grep):
    """Prune a SKIP_DIRS entry. The Grep pre-scan prunes only what git ignores (a non-ignored build/
    or vendor/ is searched by rg, so it must be scanned too); outside git, or on any git failure, prune."""
    if name not in SKIP_DIRS:
        return False
    if not grep or name == ".git":
        return True
    try:
        return _git(["check-ignore", "-q", "--", name], dirpath).returncode != 1
    except Exception:
        return True


class ScanTruncated(Exception):
    """The Grep pre-scan hit its entry cap: files beyond it were not checked, so the caller must not say "clean"."""


def scan_cap(max_entries=None) -> int:
    """Entry cap of a pre-scan (SECRET_GUARD_MAX_ENTRIES lowers or raises the 50000 default)."""
    if max_entries:
        return max_entries
    try:
        return int(os.environ.get("SECRET_GUARD_MAX_ENTRIES") or 50000)
    except ValueError:
        return 50000


def _git_listing(root, cap):
    """What git sees under root: tracked + untracked files that are not ignored, plus ignored files outside
    ignored dirs (a gitignored .env is exactly where secrets live; an ignored node_modules/ is not searched
    by rg, so it is not listed). Relative names, or None when root is not usable git territory."""
    try:
        if _git(["check-ignore", "-q", "--", "."], root).returncode != 1:
            return None  # not a work tree, or root itself is ignored: walk it
        out = []
        for extra in (["--cached", "--others", "--exclude-standard"], ["--others", "--ignored", "--exclude-standard", "--directory"]):
            r = _git(["ls-files", "-z", *extra], root)
            if r.returncode != 0:
                return None
            out += [n for n in r.stdout.split("\0") if n]
            if len(out) > cap:
                raise ScanTruncated(root)
        return out
    except (OSError, subprocess.SubprocessError):
        return None


def _grep_prescan(root, cap):
    """find_protected(grep=True) inside git: judge the listing; nested repos / submodules (dirs) are walked."""
    listing = _git_listing(root, cap)
    if listing is None:
        return None
    found, seen = [], len(listing)
    for name in dict.fromkeys(listing):
        full = os.path.join(root, name)
        if os.path.normpath(full) == root:
            continue  # "./": a dir collapsed by --directory lists itself; recursing into it never ends
        if name.endswith("/") or (os.path.isdir(full) and not os.path.islink(full)):
            if name.endswith("/") and _git(["check-ignore", "-q", "--", name], root).returncode == 0:
                continue  # an ignored dir collapsed by --directory
            sub = find_protected(full, grep=True, max_entries=cap - seen + 1)
            found += list(sub)
        elif is_protected(full):
            found.append(full)
    return found


def find_protected(root: str, max_depth: int = 6, max_entries: int = None, grep: bool = False):
    """Yield protected files under root (shallow, skipping heavy dirs). grep=True is the Grep tool's
    pre-scan: no depth limit, git decides what is searched, and exceeding the cap raises ScanTruncated
    (fail closed) instead of silently ending the scan."""
    root = os.path.abspath(os.path.expanduser(root))
    if os.path.isfile(root):
        if is_protected(root):
            yield root
        return
    cap = scan_cap(max_entries)
    if grep:
        listed = _grep_prescan(root, cap)
        if listed is not None:
            yield from listed
            return
    base_depth = root.rstrip("/").count("/")
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.count("/") - base_depth
        dirnames[:] = [d for d in dirnames if not _skippable(dirpath, d, grep) and (grep or depth < max_depth)]
        for f in filenames:
            seen += 1
            if seen > cap:
                if grep:
                    raise ScanTruncated(root)
                return
            p = os.path.join(dirpath, f)
            if is_protected(p):
                yield p


# ------------------------------------------------------------------ names in free text

# A name must start at a boundary so "os.environ" / "process.env" / ".venv" don't match.
_BOUND = r"\s/=:<>(|;&,@'\""  # no backtick: `.env` in markdown prose (heredocs, sed on *.md) is not a file
_B = rf"(?:^|(?<=[{_BOUND}]))"
NAME_RE = re.compile(
    _B + r"(?:"
    r"\.env(?:\.[\w.-]+)?"
    r"|\.envrc"
    r"|[\w-]+\.env"
    r"|parameters(?:_[\w-]+)?\.ya?ml(?:\.[\w-]+)?"
    r"|[\w-]+\.decrypt\.private\.php"
    r"|\w*ProjectContainer\.(?:php|xml)"
    r"|\w*Kernel\w*Container\.(?:php|xml)"
    r")(?![\w.-])"
)
# Any file-name-like token (credential files and custom patterns are checked through it).
CAND_RE = re.compile(_B + r"[\w.+~-]+(?![\w.+~-])")
# Path-like tokens, for PROTECTED_PATHS (~/.aws/credentials, /home/x/.kube/config, .ssh/id_rsa).
PATH_RE = re.compile(rf"(?:^|(?<=[\s=:<>(|;&,@'\"]))(?:~|\.{{0,2}}/|[\w.-]+/)[^\s;&|()<>'\"`]*")


def path_protected(p: str, cwd: str = None) -> bool:
    """A path (possibly relative) matches PROTECTED_PATHS."""
    p = os.path.expanduser(p)
    fulls = [os.path.join(cwd or os.getcwd(), p), "/" + p.lstrip("/")]
    return not _allowed(os.path.basename(p.rstrip("/"))) and any(
        fnmatch.fnmatch(os.path.normpath(f), pat) for f in fulls for pat in PROTECTED_PATHS)


def mention_forms(text: str):
    """Every file-name or path-like substring of text (used to resolve mentions to real files)."""
    return [m.group(0) for rx in (CAND_RE, PATH_RE) for m in rx.finditer(text)]


def mentioned_protected(text: str, cwd: str = None):
    """Protected file names / paths mentioned in text (allowlisted templates excluded)."""
    out = []
    for m in NAME_RE.finditer(text):
        if is_protected(m.group(0)):
            out.append(m.group(0))
    for m in CAND_RE.finditer(text):
        name = m.group(0)
        if name not in out and is_protected(name):
            out.append(name)
    for m in PATH_RE.finditer(text):
        p = m.group(0)
        if p not in out and path_protected(p, cwd):
            out.append(p)
    return out
