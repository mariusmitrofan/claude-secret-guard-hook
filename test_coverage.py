#!/usr/bin/env python3
"""Coverage tests: new protected patterns (#6), symlinked secrets (#8), Grep pre-scan pruning (#9)."""
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t
import common


def git(d, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "-C", d, *args],
                   check=True, capture_output=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


SECRET = f"TOKEN={t.SENTINEL}\n"


def test_patterns(base):
    d = os.path.join(base, "patterns")
    for name in (".envrc", "terraform.tfstate", "terraform.tfstate.backup", "prod.tfvars", "prod.tfvars.json",
                 "credentials.tfrc.json", ".terraformrc", ".mcp.json", "kubeconfig", "x.kubeconfig",
                 "secrets.prod.yaml", "secrets.prod.yml", "secrets-prod.yaml", "secrets-prod.yml"):
        write(f"{d}/{name}", SECRET)
        t.check(f"{name}: Read denied", t.hook("Read", {"file_path": f"{d}/{name}"}, d) == "deny")
    home = os.path.join(base, "home", "u")
    for rel in (".claude.json", ".aws/sso/cache/abc.json", ".aws/cli/cache/abc.json", ".azure/accessTokens.json",
                ".terraform.d/credentials.tfrc.json"):
        write(f"{home}/{rel}", SECRET)
        t.check(f"~/{rel}: Read denied", t.hook("Read", {"file_path": f"{home}/{rel}"}, d) == "deny")
    t.check("cat .envrc denied", t.hook("Bash", {"command": "cat .envrc"}, d) == "deny")
    write(f"{d}/.envrc.example", "export FOO=bar\n")
    t.check(".envrc.example: Read allowed", t.hook("Read", {"file_path": f"{d}/.envrc.example"}, d) == "allow")
    t.check("cat .envrc.example allowed", t.hook("Bash", {"command": "cat .envrc.example"}, d) == "allow")
    t.check(".venv / foo.envrc in a command still allowed", t.hook("Bash", {"command": "echo .venv foo.envrc"}, d) == "allow")
    t.check("Write to a new .envrc allowed",
            t.hook("Write", {"file_path": f"{d}/new/.envrc", "content": "x"}, d) == "allow")
    # committed and unchanged .mcp.json is readable by policy
    g = os.path.join(base, "mcp")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/.mcp.json", '{"mcpServers": {}}\n')
    t.check(".mcp.json untracked: Read denied", t.hook("Read", {"file_path": f"{g}/.mcp.json"}, g) == "deny")
    git(g, "add", ".mcp.json"); git(g, "commit", "-qm", "init")
    t.check(".mcp.json committed unchanged: Read allowed", t.hook("Read", {"file_path": f"{g}/.mcp.json"}, g) == "allow")


def test_symlinks(base):
    d = os.path.join(base, "links")
    write(f"{d}/.env", SECRET)
    write(f"{d}/plain.txt", "hello\n")
    os.symlink(".env", f"{d}/notes.txt")
    os.symlink("plain.txt", f"{d}/ok.txt")
    os.symlink("missing.env", f"{d}/dangling.txt")
    os.symlink(d, f"{d}/selfdir")
    t.check("symlink -> .env: Read denied", t.hook("Read", {"file_path": f"{d}/notes.txt"}, d) == "deny")
    t.check("symlink -> .env: Read (relative) denied", t.hook("Read", {"file_path": "notes.txt"}, d) == "deny")
    t.check("symlink -> .env: Edit denied", t.hook("Edit", {"file_path": f"{d}/notes.txt", "old_string": "a", "new_string": "b"}, d) == "deny")
    t.check("symlink -> .env: Write denied", t.hook("Write", {"file_path": f"{d}/notes.txt", "content": "x"}, d) == "deny")
    t.check("symlink -> .env: Grep path denied", t.hook("Grep", {"pattern": "TOKEN", "path": f"{d}/notes.txt"}, d) == "deny")
    t.check("symlink -> .env: cat denied", t.hook("Bash", {"command": "cat notes.txt"}, d) == "deny")
    t.check("symlink -> .env: stdin redirect denied", t.hook("Bash", {"command": "head -1 < notes.txt"}, d) == "deny")
    t.check("symlink -> .env: mcp read_file denied", t.hook("mcp__fs__read_file", {"path": "notes.txt"}, d) == "deny")
    t.check("symlink -> .env: mcp read_file (absolute) denied", t.hook("mcp__fs__read_file", {"path": f"{d}/notes.txt"}, d) == "deny")
    t.check("symlinked dir -> secret inside: Read denied", t.hook("Read", {"file_path": f"{d}/selfdir/.env"}, d) == "deny")
    t.check("symlink -> plain file: Read allowed", t.hook("Read", {"file_path": f"{d}/ok.txt"}, d) == "allow")
    t.check("symlink -> plain file: Grep allowed", t.hook("Grep", {"pattern": "hello", "path": f"{d}/ok.txt"}, d) == "allow")
    t.check("symlink -> plain file: cat allowed", t.hook("Bash", {"command": "cat ok.txt"}, d) == "allow")
    t.check("symlink -> plain file: mcp read_file allowed", t.hook("mcp__fs__read_file", {"path": "ok.txt"}, d) == "allow")
    t.check("name-only on the symlink allowed: ls", t.hook("Bash", {"command": "ls -l notes.txt"}, d) == "allow")
    t.check("name-only on the symlink allowed: stat", t.hook("Bash", {"command": "stat notes.txt"}, d) == "allow")
    t.check("dangling symlink to a new .env-like name: Write allowed",
            t.hook("Write", {"file_path": f"{d}/dangling.txt", "content": "x"}, d) == "allow")
    # a committed, unchanged target stays readable through the link
    g = os.path.join(base, "links-git")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/.env", "APP_ENV=dev\n")
    git(g, "add", ".env"); git(g, "commit", "-qm", "init")
    os.symlink(".env", f"{g}/notes.txt")
    t.check("symlink -> committed unchanged .env: Read allowed", t.hook("Read", {"file_path": f"{g}/notes.txt"}, g) == "allow")
    write(f"{g}/.env", f"APP_ENV=dev\nTOKEN={t.SENTINEL}\n")
    t.check("symlink -> modified .env: Read denied", t.hook("Read", {"file_path": f"{g}/notes.txt"}, g) == "deny")


def test_grep_prescan(base):
    # build/ is in SKIP_DIRS: pruned only when git says it is ignored
    g = os.path.join(base, "grep-git")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/src.txt", "hello\n")
    write(f"{g}/build/parameters.yml", f"parameters:\n    secret: {t.SENTINEL}\n")
    grep = lambda pat="secret": t.hook("Grep", {"pattern": pat, "path": g}, g)
    t.check("Grep: matching parameters.yml in non-ignored build/ denied", grep() == "deny")
    t.check("Grep: non-matching pattern allowed", grep("zzz-no-match") == "allow")
    write(f"{g}/.gitignore", "build/\n")
    t.check("Grep: build/ gitignored: allowed", grep() == "allow")
    write(f"{g}/.gitignore", "build\n")
    t.check("Grep: build gitignored (no slash): allowed", grep() == "allow")
    write(f"{g}/.gitignore", "")
    t.check("Grep: .gitignore emptied again: denied", grep() == "deny")
    write(f"{g}/node_modules/pkg/.env", f"TOKEN={t.SENTINEL}\n")
    shutil.rmtree(f"{g}/build")
    t.check("Grep: non-ignored node_modules/ with .env denied", grep("TOKEN") == "deny")
    write(f"{g}/.gitignore", "node_modules/\n")
    t.check("Grep: ignored node_modules/ allowed", grep("TOKEN") == "allow")
    # outside a git repo today's pruning is kept
    n = os.path.join(base, "grep-nogit")
    write(f"{n}/build/parameters.yml", f"parameters:\n    secret: {t.SENTINEL}\n")
    t.check("Grep: not a git repo, build/ still pruned", t.hook("Grep", {"pattern": "secret", "path": n}, n) == "allow")
    # no depth limit
    deep = os.path.join(base, "grep-deep", *"abcdefgh")
    write(f"{deep}/parameters.yml", f"parameters:\n    secret: {t.SENTINEL}\n")
    root = os.path.join(base, "grep-deep")
    t.check("Grep: parameters.yml 8 dirs deep denied", t.hook("Grep", {"pattern": "secret", "path": root}, root) == "deny")


def test_grep_git_listing(base):
    # in a git repo the pre-scan lists what git sees (tracked + untracked, minus ignored dirs)
    g = os.path.join(base, "gl-git")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/.gitignore", "ignored/\n")
    write(f"{g}/src.txt", "hello\n")
    write(f"{g}/ignored/.env", SECRET)
    grep = lambda pat="TOKEN": t.hook("Grep", {"pattern": pat, "path": g}, g)
    t.check("Grep (git): protected file only in an ignored dir allowed", grep() == "allow")
    write(f"{g}/config/deep/.env", SECRET)
    t.check("Grep (git): protected file in a non-ignored dir denied", grep() == "deny")
    t.check("Grep (git): non-matching pattern allowed", grep("zzz-no-match") == "allow")
    os.remove(f"{g}/config/deep/.env")
    t.check("Grep (git): secret removed, allowed", grep() == "allow")
    # the cap fails closed: a truncated listing is never "nothing found"
    for i in range(6):
        write(f"{g}/many/f{i}.txt", "x\n")
    try:
        list(common.find_protected(g, max_entries=3, grep=True))
        raised = False
    except common.ScanTruncated:
        raised = True
    t.check("find_protected(grep=True): cap exceeded raises ScanTruncated", raised)
    n = os.path.join(base, "gl-nogit")
    for i in range(6):
        write(f"{n}/f{i}.txt", "x\n")
    try:
        list(common.find_protected(n, max_entries=3, grep=True))
        raised = False
    except common.ScanTruncated:
        raised = True
    t.check("find_protected(grep=True): cap exceeded raises outside git too", raised)
    t.check("find_protected(grep=True): under the cap does not raise",
            list(common.find_protected(g, max_entries=100, grep=True)) == [])
    os.environ["SECRET_GUARD_MAX_ENTRIES"] = "3"
    try:
        t.check("Grep: cap lowered via SECRET_GUARD_MAX_ENTRIES -> denied", grep() == "deny")
        t.check("Grep (not git): cap lowered -> denied", t.hook("Grep", {"pattern": "x", "path": n}, n) == "deny")
    finally:
        del os.environ["SECRET_GUARD_MAX_ENTRIES"]
    t.check("Grep: default cap, allowed again", grep() == "allow")


def test_symlink_paths(base):
    d = os.path.join(base, "link-paths")
    write(f"{d}/.env.local", SECRET)
    write(f"{d}/README.md", "hello\n")
    write(f"{d}/src/a.txt", "hello\n")
    os.symlink(".env.local", f"{d}/notes.txt")
    h = lambda cmd: t.hook("Bash", {"command": cmd}, d)
    t.check("glob reaching a symlink to .env.local: cat note* denied", h("cat note*") == "deny")
    t.check("glob not reaching it: cat READ* allowed", h("cat READ*") == "allow")
    t.check("grep -R --exclude=.env* DB . (follows the notes.txt link) denied", h("grep -R --exclude=.env* DB .") == "deny")
    t.check("grep -R --exclude=.env* --exclude=notes.txt DB . allowed",
            h("grep -R --exclude='.env*' --exclude=notes.txt DB .") == "allow")
    t.check("grep -R DB src/ (no secret links there) allowed", h("grep -R DB src/") == "allow")
    t.check("grep -R --exclude=.env* DB src/ allowed", h("grep -R --exclude='.env*' DB src/") == "allow")
    t.check("grep -r --exclude=.env* DB . (-r skips links, .env.local excluded) allowed",
            h("grep -r --exclude='.env*' DB .") == "allow")
    t.check("grep -r --exclude=*.log DB . (real .env.local not excluded) denied", h("grep -r --exclude='*.log' DB .") == "deny")
    t.check("inline python opening the link denied", h("""python3 -c "print(open('notes.txt').read())" """) == "deny")
    t.check("inline node reading the link denied",
            h("""node -e "console.log(require('fs').readFileSync('notes.txt','utf8'))" """) == "deny")
    t.check("inline python on an ordinary file allowed", h("""python3 -c "print(open('README.md').read())" """) == "allow")
    write(f"{d}/read.py", "print(open('notes.txt').read())\n")
    write(f"{d}/fine.py", "print(open('README.md').read())\n")
    t.check("script opening the link denied", h("python3 read.py") == "deny")
    t.check("script opening an ordinary file allowed", h("python3 fine.py") == "allow")
    t.check('cat "$PWD/notes.txt" denied', h('cat "$PWD/notes.txt"') == "deny")
    t.check("cat ${PWD}/notes.txt denied", h("cat ${PWD}/notes.txt") == "deny")
    t.check('cat "$PWD/README.md" allowed', h('cat "$PWD/README.md"') == "allow")
    t.check('cat "$PWD/.env.local" denied', h('cat "$PWD/.env.local"') == "deny")
    t.check("sh -c 'cat notes.txt' (link) denied", h("sh -c 'cat notes.txt'") == "deny")
    t.check('bash -c "cat note*" (glob reaching the link) denied', h('bash -c "cat note*"') == "deny")
    t.check("sh -c 'cat README.md' allowed", h("sh -c 'cat README.md'") == "allow")
    t.check("bash -c 'cat READ*' allowed", h("bash -c 'cat READ*'") == "allow")
    t.check("cat $PWD/note* denied", h("cat $PWD/note*") == "deny")
    t.check('cat "$PWD"/note* denied', h('cat "$PWD"/note*') == "deny")
    t.check("cat ${PWD}/note* denied", h("cat ${PWD}/note*") == "deny")
    t.check("cat $PWD/READ* allowed", h("cat $PWD/READ*") == "allow")
    t.check("rg -L P . (follows the link) denied", h("rg -L P .") == "deny")
    t.check("rg --follow P . denied", h("rg --follow P .") == "deny")
    t.check("rg P src/ allowed", h("rg P src/") == "allow")
    t.check("rg -L P src/ allowed", h("rg -L P src/") == "allow")
    # a committed, unchanged .env stays readable through $PWD
    g = os.path.join(base, "link-paths-git")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/.env", "APP_ENV=dev\n")
    git(g, "add", ".env"); git(g, "commit", "-qm", "init")
    t.check('cat "$PWD/.env" (committed, unchanged) allowed', t.hook("Bash", {"command": 'cat "$PWD/.env"'}, g) == "allow")


def test_grep_ignored_only_dir(base):
    # a dir holding only gitignored files is collapsed by ls-files --directory; it must not recurse forever
    # (RecursionError -> the hook fails open) next to an untracked protected file
    g = os.path.join(base, "gl-ignored-only")
    os.makedirs(g)
    git(g, "init", "-q")
    write(f"{g}/.gitignore", "*.log\n")
    write(f"{g}/logs/a.log", "x\n")
    write(f"{g}/.env", SECRET)
    t.check("Grep (git): ignored-only dir next to untracked .env denied",
            t.hook("Grep", {"pattern": "TOKEN", "path": g}, g) == "deny")
    os.remove(f"{g}/.env")
    t.check("Grep (git): ignored-only dir, no secret, allowed",
            t.hook("Grep", {"pattern": "TOKEN", "path": g}, g) == "allow")


def test_tfstate_backup(base):
    d = os.path.join(base, "tfstate")
    name = "terraform.tfstate.1700000000.backup"
    write(f"{d}/{name}", SECRET)
    t.check("Read terraform.tfstate.<ts>.backup denied", t.hook("Read", {"file_path": f"{d}/{name}"}, d) == "deny")
    t.check("cat terraform.tfstate.<ts>.backup denied", t.hook("Bash", {"command": f"cat {name}"}, d) == "deny")


def main():
    d = tempfile.mkdtemp(prefix="sg-coverage-")
    try:
        os.environ["SECRET_GUARD_CONFIG"] = f"{d}/sg-config.json"
        test_patterns(d)
        test_symlinks(d)
        test_grep_prescan(d)
        test_grep_git_listing(d)
        test_symlink_paths(d)
        test_grep_ignored_only_dir(d)
        test_tfstate_backup(d)
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
