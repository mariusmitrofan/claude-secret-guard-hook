#!/usr/bin/env python3
"""Git policy tests: byte-exact 'committed and unchanged' (#2) and stash leaks (#3)."""
import os, shutil, subprocess, sys, tempfile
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


def main():
    d = tempfile.mkdtemp(prefix="sg-git-policy-")
    try:
        os.environ["SECRET_GUARD_CONFIG"] = f"{d}/sg-config.json"
        test_byte_exact(d)
        test_stash(d)
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
