#!/usr/bin/env python3
"""Git policy tests: byte-exact 'committed and unchanged' (#2) and stash leaks (#3)."""
import os, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t


def git(d, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "-C", d, *args],
                   check=True, capture_output=True)


def new_repo(base, name):
    d = os.path.join(base, name)
    os.makedirs(d)
    git(d, "init", "-q")
    return d


def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def test_byte_exact(base):
    d = new_repo(base, "exact")
    write(f"{d}/.env.local", "APP_ENV=dev\n")
    write(f"{d}/.env", "APP_ENV=dev\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    t.check("committed unchanged .env: Read allowed", t.hook("Read", {"file_path": f"{d}/.env"}, d) == "allow")
    # skip-worktree hides the edit from `git diff HEAD`
    git(d, "update-index", "--skip-worktree", ".env.local")
    write(f"{d}/.env.local", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    t.check("skip-worktree + real value: Read denied", t.hook("Read", {"file_path": f"{d}/.env.local"}, d) == "deny")
    # a clean/smudge filter makes the worktree differ from the blob while diff stays quiet
    rot = "tr A-Za-z N-ZA-Mn-za-m"
    git(d, "config", "filter.crypt.clean", rot)
    git(d, "config", "filter.crypt.smudge", rot)
    write(f"{d}/.gitattributes", ".env.prod filter=crypt\n")
    write(f"{d}/.env.prod", "APP_ENV=dev\n")
    git(d, "add", ".gitattributes", ".env.prod"); git(d, "commit", "-qm", "crypt")
    t.check("filtered (git-crypt style) file: Read denied", t.hook("Read", {"file_path": f"{d}/.env.prod"}, d) == "deny")


def test_stash(base):
    d = new_repo(base, "stash")
    write(f"{d}/.env", "APP_ENV=dev\n")
    write(f"{d}/src.txt", "hello\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    write(f"{d}/src.txt", "hello\nplain stash\n")
    git(d, "stash")
    t.check("no protected file in stash: stash show -p allowed", h("git stash show -p") == "allow")
    git(d, "stash", "drop")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    git(d, "stash")
    for cmd in ("git stash show -p", "git stash show --patch stash@{0}", "git show stash@{0}",
                "git show stash@{0}:.env", "git show refs/stash:.env", "git diff stash@{0}",
                "git log -p --all", "git log -g -p", "git reflog --patch --all"):
        t.check(f"stash with .env: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git stash show -p -- . ':!.env'", "git stash show --stat", "git stash show --name-only",
                "git stash show", "git stash list", "git stash pop", "git stash apply", "git stash drop",
                "git log --all --oneline", "git show HEAD:.env"):
        t.check(f"stash with .env: allowed: {cmd}", h(cmd) == "allow")
    t.check("stash with .env: -p --stat still prints the patch: denied", h("git stash show -p --stat") == "deny")
    t.check("stash with .env: git show stash@{0}:src.txt allowed (not protected)", h("git show stash@{0}:src.txt") == "allow")
    git(d, "config", "stash.showPatch", "true")
    t.check("stash.showPatch=true: plain stash show denied", h("git stash show") == "deny")
    t.check("stash.showPatch=true: stash show --stat allowed", h("git stash show --stat") == "allow")
    git(d, "config", "--unset", "stash.showPatch")
    # other global options before the subcommand must not hide it (r0:F4)
    for cmd in ("git --no-pager stash show -p", "git --no-pager show stash@{0}",
                "git -c core.pager=cat show stash@{0}", "git -c stash.showPatch=true stash show",
                "git -c 'stash.showPatch=true' stash show", "git --no-pager -c stash.showPatch=yes stash show",
                "git --git-dir=.git --no-pager diff stash@{0}", "git -C . --no-pager log -p --all",
                "git -p show stash@{0}", "git --git-dir .git show refs/stash:.env"):
        t.check(f"global options: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git --no-pager stash show --stat", "git --no-pager stash list", "git --no-pager show HEAD:.env",
                "git -c core.pager=cat stash show", "git -c stash.showPatch=false stash show",
                "git --no-pager show stash@{0}:src.txt"):
        t.check(f"global options: allowed: {cmd}", h(cmd) == "allow")
    git(d, "config", "stash.showPatch", "true")
    t.check("global options: -c stash.showPatch=false overrides config: allowed",
            h("git -c stash.showPatch=false stash show") == "allow")
    git(d, "config", "--unset", "stash.showPatch")
    # untracked file saved with `stash -u` lives in the ^3 commit
    d2 = new_repo(base, "stash-u")
    write(f"{d2}/src.txt", "hello\n")
    git(d2, "add", "-A"); git(d2, "commit", "-qm", "init")
    write(f"{d2}/.env.local", f"DB_PASSWORD={t.SENTINEL}\n")
    git(d2, "stash", "-u")
    t.check("stash -u with untracked .env.local: show -p denied",
            t.hook("Bash", {"command": "git stash show -p --include-untracked"}, d2) == "deny")
    t.check("stash -u with untracked .env.local: git show stash@{0}^3:.env.local denied",
            t.hook("Bash", {"command": "git show stash@{0}^3:.env.local"}, d2) == "deny")


def test_git_targeting(base):
    """Token-based git parsing: -C / cd / GIT_DIR pick the repository, stash content is found by object id,
    exemptions must cover every protected file the output would print."""
    ws = os.path.join(base, "ws")
    os.makedirs(ws)
    d = new_repo(ws, "repo")
    write(f"{d}/.env", "APP_ENV=dev\n")
    write(f"{d}/s.txt", "one\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    write(f"{d}/s.txt", "one\ntwo\n")
    git(d, "stash")
    sha = subprocess.run(["git", "-C", d, "rev-parse", "stash@{0}"], capture_output=True, text=True).stdout.strip()
    w = lambda cmd: t.hook("Bash", {"command": cmd}, ws)
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    for cmd in ("git -C repo show stash@{0}", "git -C repo stash show -p", "cd repo && git show stash@{0}",
                "GIT_DIR=repo/.git git log -p --all", "(cd repo; git stash show -p)",
                "export GIT_DIR=repo/.git; git log -p --all", "git --git-dir=repo/.git log -p --all",
                "bash -c 'cd repo && git show stash@{0}'", "git -C repo -c stash.showPatch=1 stash show"):
        t.check(f"from workspace: denied: {cmd}", w(cmd) == "deny")
    for cmd in ("git -C repo log --oneline", "git -C repo stash show --stat", "cd repo && git stash list",
                "git -C nowhere show stash@{0}", "git status", "git --version"):
        t.check(f"from workspace: allowed: {cmd}", w(cmd) == "allow")
    # cd target that cannot be known statically: fail closed, but only for output that could print content
    t.check("cd $VAR: stash show -p denied", w("cd $SOMEWHERE && git stash show -p") == "deny")
    t.check("cd (no argument): git show stash@{0} denied", h("cd && git show stash@{0}") == "deny")
    t.check("cd $VAR: git log --oneline allowed", w("cd $SOMEWHERE && git log --oneline") == "allow")
    for cmd in (f"git show {sha}", "git diff-tree -p stash@{0}", "git cat-file -p stash@{0}:.env",
                "git format-patch -1 --stdout stash@{0}", "git archive stash@{0}", "git log --all -U3",
                "git log --all --cc", "git whatchanged -p --all", "git grep DB stash@{0}",
                "git --no-pager stash show -p", "git -c 'core.pager=less -R' show stash@{0}",
                "git -c stash.showPatch stash show", "git -c stash.showPatch=2 stash show",
                "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=stash.showPatch GIT_CONFIG_VALUE_0=true git stash show",
                "git --config-env=stash.showPatch=V stash show", "git stash show -p; git status --name-only",
                "git stash show -p -- . ':!s.txt'", "git show 'stash@{0}^{tree}'", "git log -p stash",
                "git stash list -p", "git log -L1,1:s.txt stash@{0}", f"git show {sha[:10]}",
                "git -c alias.x='stash show -p' x", "echo `git show stash@{0}`"):
        t.check(f"stash with .env: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git stash show -p -- . ':!.env'", "git stash show --stat", "git stash show", "git log --all --oneline",
                "git --version", "git show stash@{0}^1", "git show stash@{0}:s.txt", "git stash list",
                "git log --all --name-only", "git log -p HEAD", "git stash show -p --name-only",
                "git stash show -p -- . ':(exclude).env'", "git diff-tree stash@{0}", "git grep -l DB stash@{0}",
                "git commit -m 'git show stash'", "git -c stash.showPatch=false stash show"):
        t.check(f"stash with .env: allowed: {cmd}", h(cmd) == "allow")
    git(d, "config", "alias.sp", "stash show -p")
    t.check("stash with .env: alias from repository config: denied", h("git sp") == "deny")
    git(d, "config", "--unset", "alias.sp")
    t.check("stash with .env: --glob walks stash refs: denied", h("git log -p --glob='refs/*'") == "deny")
    t.check("stash with .env: odd brace token does not crash: allowed", h("git log -p 'a{b'") == "allow")
    # difftool / cat-file print content too (r0:F3)
    blob = subprocess.run(["git", "-C", d, "rev-parse", "stash@{0}:.env"], capture_output=True, text=True).stdout.strip()
    head = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    for cmd in ("git difftool -y -x cat stash@{0}^1 stash@{0}", "git difftool -y -x cat stash^1 stash",
                "git difftool --no-prompt --extcmd=cat stash@{0}", "git cat-file --batch-all-objects --batch",
                "git cat-file --batch-all-objects --batch='%(objectname) %(rest)'", f"git cat-file -p {blob}",
                f"git cat-file blob {blob}", f"git cat-file --textconv {blob}", f"echo {blob} | git cat-file --batch",
                "git cat-file -p stash@{0}^{tree}"):
        t.check(f"stash with .env: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git difftool -y -x cat HEAD~0 HEAD", "git cat-file --batch-all-objects --batch-check",
                f"git cat-file -t {blob}", f"git cat-file -s {blob}", f"git cat-file -p {head}",
                "git cat-file -p HEAD:s.txt", "git cat-file -p stash@{0}:s.txt"):
        t.check(f"stash with .env: allowed: {cmd}", h(cmd) == "allow")
    # a dirty tracked .env is read by git diff, not only by stash commands
    r = new_repo(ws, "dirty")
    write(f"{r}/.env", "APP_ENV=dev\n")
    git(r, "add", "-A"); git(r, "commit", "-qm", "init")
    write(f"{r}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    hd = lambda cmd: t.hook("Bash", {"command": cmd}, r)
    t.check("dirty .env: git --no-pager diff denied", hd("git --no-pager diff") == "deny")
    t.check("dirty .env: git -C dirty diff from the parent denied", w("git -C dirty diff") == "deny")
    t.check("dirty .env: git diff --stat allowed", hd("git diff --stat") == "allow")
    t.check("dirty .env: git diff -- . ':!.env' allowed", hd("git diff -- . ':!.env'") == "allow")
    t.check("dirty .env: git diff -p --stat denied (explicit -p prints the patch)", hd("git diff -p --stat") == "deny")
    t.check("dirty .env: exclusion of another file does not help", hd("git diff -- . ':!s.txt'") == "deny")
    t.check("dirty .env: git difftool -y -x cat denied", hd("git difftool -y -x cat") == "deny")
    t.check("dirty .env: git difftool -- . ':!.env' allowed", hd("git difftool -y -x cat -- . ':!.env'") == "allow")
    t.check("dirty .env: git stash show --stat allowed (no stash, nothing to read)", hd("git stash show --stat") == "allow")


def test_namespace(base):
    """--namespace / GIT_NAMESPACE hides refs/stash behind refs/namespaces/X/, so content-printing git commands
    cannot be judged by ref name: they are denied outright."""
    d = new_repo(base, "ns")
    write(f"{d}/.env", "APP_ENV=dev\n")
    write(f"{d}/s.txt", "one\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    for cmd in ("git --namespace=x show HEAD", "git --namespace x log -p", "git -C . --namespace=x show HEAD",
                "git --namespace=x diff HEAD~0", "git --namespace=x cat-file -p HEAD:s.txt",
                "git --namespace=x blame s.txt", "git --namespace=x difftool HEAD",
                "git --namespace=x log --oneline -n1 --no-patch -- s.txt",
                "GIT_NAMESPACE=x git show HEAD", "export GIT_NAMESPACE=x; git log -p"):
        t.check(f"namespace: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git show HEAD", "git --namespace=x status"):
        t.check(f"namespace: allowed: {cmd}", h(cmd) == "allow")


def test_unknown_repo(base):
    """r0:F4: when the repository cannot be determined, content-printing git commands fail closed."""
    d = new_repo(base, "unknown")
    write(f"{d}/.env", "APP_ENV=dev\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    git(d, "stash")
    sha = subprocess.run(["git", "-C", d, "rev-parse", "stash@{0}"], capture_output=True, text=True).stdout.strip()
    h = lambda cmd: t.hook("Bash", {"command": cmd}, base)
    for cmd in (f"R={d}; git -C $R show {sha}", f"R={d}; cd $R && git show {sha}",
                f'R={d}; git -C "$R" archive {sha}', f"G={d}/.git; GIT_DIR=$G git show {sha}",
                f"R={d}; git -C $R log -p -1 {sha}", 'cd "$OLDPWD" && git show HEAD',
                f"R={d}; git -C $R stash show -p"):
        t.check(f"unknown repo: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("R=.; git -C $R status", f"R={d}; git -C $R log --oneline -n1 --no-patch"):
        t.check(f"unknown repo: allowed: {cmd}", h(cmd) == "allow")


def test_unresolvable(base):
    """r0:F5: a revision, subcommand or alias that cannot be resolved statically is judged as if it might be the
    stash: content-printing git denies when a stash holds a protected file (or the worktree is dirty)."""
    d = new_repo(base, "unres")
    write(f"{d}/.env", "APP_ENV=dev\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "WIP on init")
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    clean = h("git show $(git rev-parse HEAD)")
    t.check("no stash: git show $(git rev-parse HEAD) allowed", clean == "allow")
    t.check("no stash: git show ':/WIP on' allowed", h("git show ':/WIP on'") == "allow")
    t.check("no stash: xargs git show allowed", h("git log --format=%H | xargs git show") == "allow")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    git(d, "stash")
    for cmd in ("git show $(git rev-parse stash@{0})", "git show `git rev-parse stash@{0}`",
                'git show "$(git rev-parse stash@{0})"', "S=$(git rev-parse stash); git show $S",
                "git stash list --format=%H | xargs git show", "git stash list --format=%H | xargs -n1 git show",
                "git stash list --format=%H | xargs -I{} git show {}", "git stash list --format=%gd | xargs -r git -C . diff",
                "X=show; git $X stash@{0}", "git -c 'alias.y=!git show stash@{0}' y",
                "git show ':/WIP on'", "git log -p :/WIP", "git diff HEAD :/WIP", "git log -p ^:/nothing :/WIP",
                "bash -c 'git show $(git rev-parse stash@{0})'", "git archive `git rev-parse stash`",
                "git log $(git rev-parse HEAD) -p", "git log \"$(git rev-parse HEAD)\" -p", "cd . && git log `git rev-parse HEAD`^ -p"):
        t.check(f"unresolvable rev with stash: denied: {cmd}", h(cmd) == "deny")
    for cmd in ("git show $(git rev-parse HEAD) -- . ':!.env'", "git log --oneline $(git rev-parse HEAD)",
                "git show $(git rev-parse stash@{0}) --stat", "git show --name-only `git rev-parse HEAD`",
                "echo $(git rev-parse HEAD)", "git status", "git stash list --format=%H | xargs echo",
                "git show ':/WIP on' --stat"):
        t.check(f"unresolvable rev with stash: allowed: {cmd}", h(cmd) == "allow")


def test_unparseable(base):
    """r0:F6: shlex cannot parse a command with an apostrophe in a trailing comment; the git rules still apply."""
    d = new_repo(base, "unparse")
    write(f"{d}/.env", "APP_ENV=dev\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    t.check("clean repo: git diff # don't allowed", h("git diff # don't") == "allow")
    t.check("clean repo: git status # don't allowed", h("git status # don't") == "allow")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    for cmd in ("git diff # don't", "git diff HEAD # it's", "git diff && git status # isn't"):
        t.check(f"dirty .env + unparseable: denied: {cmd}", h(cmd) == "deny")
    t.check("dirty .env + unparseable, excluded: allowed", h("git diff -- . ':!.env' # don't") == "allow")
    git(d, "stash")
    for cmd in ("git stash show -p # don't", "git show stash@{0} # it's", "git log -p --all # isn't"):
        t.check(f"stash with .env + unparseable: denied: {cmd}", h(cmd) == "deny")
    t.check("stash with .env + unparseable: --stat allowed", h("git log --stat --all # isn't") == "allow")


def test_suggested_exclusions(base):
    """r0:F7: the exclusions the deny message suggests must really hide a top-level protected file from git."""
    import json, shlex
    d = new_repo(base, "suggest")
    write(f"{d}/.env", "APP_ENV=dev\n")
    write(f"{d}/parameters.yml", "a: 1\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "init")
    write(f"{d}/.env", f"APP_ENV=dev\nDB_PASSWORD={t.SENTINEL}\n")
    write(f"{d}/parameters.yml", f"a: {t.SENTINEL}\n")
    for sub in ("diff", "grep -e ."):
        cmd = f"git {sub}"
        p = subprocess.run([sys.executable, t.HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": d}),
                           capture_output=True, text=True)
        reason = json.loads(p.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        m = re.search(r"-- (?:\. )?((?:'[^']*' ?)+)", reason)
        t.check(f"{cmd}: deny message suggests exclusions", bool(m))
        if not m:
            continue
        specs = shlex.split(m.group(1))
        out = subprocess.run(["git", "-C", d, *shlex.split(sub), "--", *(["."] if sub == "diff" else []), *specs],
                             capture_output=True, text=True).stdout
        t.check(f"{cmd}: suggested exclusions really hide a top-level secret from git", t.SENTINEL not in out)
        t.check(f"{cmd}: hook allows the suggested command",
                t.hook("Bash", {"command": f"git {sub} -- " + ("." if sub == "diff" else "") + " " + m.group(1)}, d) == "allow")


def main():
    d = tempfile.mkdtemp(prefix="sg-git-policy-")
    try:
        os.environ["SECRET_GUARD_CONFIG"] = f"{d}/sg-config.json"
        test_byte_exact(d)
        test_stash(d)
        test_git_targeting(d)
        test_namespace(d)
        test_unknown_repo(d)
        test_unresolvable(d)
        test_unparseable(d)
        test_suggested_exclusions(d)
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
