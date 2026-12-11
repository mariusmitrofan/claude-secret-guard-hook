#!/usr/bin/env python3
"""Guard hardening: project .claude/settings*.json are guard files (#10); dependency dirs stay trusted (#11)."""
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t


def git(d, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=d, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def settings_tests(d):
    proj = os.path.join(d, "proj")
    os.makedirs(os.path.join(proj, ".claude"))
    local = os.path.join(proj, ".claude", "settings.local.json")
    shared = os.path.join(proj, ".claude", "settings.json")
    write(shared, "{}")
    # JSON-escaped spelling of the kill-switch must not slip past the plain-text check
    t.check("Write project settings.local.json (escaped kill-switch) denied",
            t.hook("Write", {"file_path": local, "content": '{"disable\\u0041llHooks": true}'}, proj) == "deny")
    t.check("Edit project settings.json denied",
            t.hook("Edit", {"file_path": shared, "old_string": "{}", "new_string": '{"a":1}'}, proj) == "deny")
    t.check("relative Write to .claude/settings.json denied",
            t.hook("Write", {"file_path": ".claude/settings.json", "content": "{}"}, proj) == "deny")
    t.check("Read project settings.json allowed", t.hook("Read", {"file_path": shared}, proj) == "allow")
    t.check("MCP write_file to project settings.json denied",
            t.hook("mcp__fs__write_file", {"path": shared, "content": "{}"}, proj) == "deny")
    t.check("Write to unrelated .claude/notes.json allowed",
            t.hook("Write", {"file_path": os.path.join(proj, ".claude", "notes.json"), "content": "{}"}, proj) == "allow")


def settings_path_tests(d):
    """Symlinked .claude dir, bare .claude dir operations, decoded kill-switch (round 2 section E)."""
    base = os.path.join(d, "e")
    proj = os.path.join(base, "proj")
    os.makedirs(os.path.join(base, "elsewhere"))
    os.makedirs(proj)
    os.symlink("../elsewhere", os.path.join(proj, ".claude"))
    t.check("Write via symlinked .claude dir to settings.local.json denied",
            t.hook("Write", {"file_path": os.path.join(proj, ".claude", "settings.local.json"), "content": "{}"}, proj) == "deny")
    for cmd in ("echo '{}' > .claude/settings.local.json", "cp x.json .claude/settings.json", "mv .claude x",
                "ln -s ../evil .claude", "rm -rf .claude", "rm -rf .claude/", "mv .claude/ x",
                "rsync -a x/ .claude/"):
        t.check(f"Bash {cmd!r} denied", t.hook("Bash", {"command": cmd}, proj) == "deny")
    for cmd in ("cat .claude/settings.json", "ls .claude", "ls .claude/"):
        t.check(f"Bash {cmd!r} allowed", t.hook("Bash", {"command": cmd}, proj) == "allow")
    other = os.path.join(base, "some", "other.json")
    key = '{"disable\\u0041llHooks": true}'
    t.check("Write other.json with unicode-escaped kill-switch key denied",
            t.hook("Write", {"file_path": other, "content": key}, proj) == "deny")
    t.check("MultiEdit other.json with unicode-escaped kill-switch in an edit denied",
            t.hook("MultiEdit", {"file_path": other, "edits": [{"old_string": "a", "new_string": key}]}, proj) == "deny")
    t.check("Write other.json with ordinary JSON allowed",
            t.hook("Write", {"file_path": other, "content": '{"a": 1}'}, proj) == "allow")


def bin_tests(d):
    repo = os.path.join(d, "repo")
    os.makedirs(repo)
    git(repo, "init", "-q")
    write(os.path.join(repo, ".gitignore"), "bin/\nvendor/\n")
    write(os.path.join(repo, "bin", "debug.py"), "import os; print(os.environ)\n")
    write(os.path.join(repo, "vendor", "bin", "debug.py"), "import os; print(os.environ)\n")
    t.check("gitignored vendor/bin/debug.py is trusted dependency code",
            t.hook("Bash", {"command": "python3 vendor/bin/debug.py"}, repo) == "allow")
    t.check("gitignored bin/debug.py printing os.environ is denied (#11)",
            t.hook("Bash", {"command": "python3 bin/debug.py"}, repo) == "deny")
    write(os.path.join(repo, "bin", "leak.php"), "<?php echo getenv('DB_PASSWORD');\n")
    t.check("gitignored bin/leak.php reading a secret-named variable is denied (#11)",
            t.hook("Bash", {"command": "php bin/leak.php"}, repo) == "deny")
    write(os.path.join(repo, "bin", "dump.php"), "<?php var_dump(getenv());\n")
    t.check("gitignored bin/dump.php dumping the whole environment is denied (#11)",
            t.hook("Bash", {"command": "php bin/dump.php"}, repo) == "deny")
    write(os.path.join(repo, "bin", "console"), "<?php $env = getenv('APP_ENV');\n")
    t.check("gitignored bin/console reading only APP_ENV stays allowed",
            t.hook("Bash", {"command": "php bin/console cache:clear"}, repo) == "allow")
    # committed, unchanged bin/console stays trusted
    repo2 = os.path.join(d, "repo2")
    os.makedirs(repo2)
    git(repo2, "init", "-q")
    write(os.path.join(repo2, "bin", "console"), "#!/usr/bin/env php\n<?php echo getenv('APP_ENV');\n")
    git(repo2, "add", "bin/console")
    git(repo2, "commit", "-q", "-m", "init")
    write(os.path.join(repo, "bin", "x.js"), "console.log(process.env.valueOf())\n")
    t.check("gitignored bin/x.js calling process.env.valueOf() is denied",
            t.hook("Bash", {"command": "node bin/x.js"}, repo) == "deny")
    for i, body in enumerate(("JSON.stringify(process.env.valueOf?.())", "process.env.valueOf/**/()",
                              "process.env.valueOf``", "process.env.valueOf ?. ()")):
        write(os.path.join(repo, "bin", f"z{i}.js"), f"console.log({body})\n")
        t.check(f"gitignored bin/z{i}.js dumping env via {body} is denied",
                t.hook("Bash", {"command": f"node bin/z{i}.js"}, repo) == "deny")
    write(os.path.join(repo, "bin", "y.js"), "console.log(process.env.APP_ENV)\n")
    t.check("gitignored bin/y.js reading process.env.APP_ENV stays allowed",
            t.hook("Bash", {"command": "node bin/y.js"}, repo) == "allow")
    t.check("committed unchanged bin/console allowed",
            t.hook("Bash", {"command": "php bin/console cache:clear"}, repo2) == "allow")


def main():
    d = tempfile.mkdtemp(prefix="sg-guard-")
    try:
        settings_tests(d)
        settings_path_tests(d)
        bin_tests(d)
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
