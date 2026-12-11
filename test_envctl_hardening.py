#!/usr/bin/env python3
"""envctl hardening: refuses unprotected destinations, protected temp name, keeps symlinks (#4, #12)."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t  # noqa: E402


def load_envctl():
    loader = importlib.machinery.SourceFileLoader("envctl_mod", t.ENVCTL)
    spec = importlib.util.spec_from_loader("envctl_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def main():
    d = tempfile.mkdtemp(prefix="sg-envctl-")
    try:
        os.environ["SECRET_GUARD_CONFIG"] = f"{d}/sg-config.json"   # never pick up the real user config
        E = f"{d}/.env"
        open(E, "w").write(t.ENV)

        # unprotected destinations are refused and never created
        rc, _ = t.envctl("copy", ".env", "DB_PASSWORD", "out.txt", "K", cwd=d)
        t.check("copy to unprotected file refused", rc != 0)
        t.check("copy to unprotected file creates nothing", not os.path.exists(f"{d}/out.txt"))
        rc, _ = t.envctl("set", "notes.txt", "K", "--generate", cwd=d)
        t.check("set on unprotected file refused", rc != 0)
        t.check("set on unprotected file creates nothing", not os.path.exists(f"{d}/notes.txt"))

        # protected destinations still work
        rc, _ = t.envctl("copy", ".env", "DB_PASSWORD", ".env.other", cwd=d)
        t.check("copy to .env.other works", rc == 0)
        rc, out = t.envctl("has", ".env.other", "DB_PASSWORD", cwd=d)
        t.check("copied key is defined", rc == 0 and "defined (non-empty)" in out, out)

        # templates are allowed (not protected) so they are refused
        open(f"{d}/.env.dist", "w").write("DB_PASSWORD=changeme\n")
        rc, _ = t.envctl("set", ".env.dist", "K", "v", cwd=d)
        t.check("set on .env.dist template refused", rc != 0)
        t.check("template left untouched", open(f"{d}/.env.dist").read() == "DB_PASSWORD=changeme\n")

        # YAML parameters file still works
        try:
            import yaml  # noqa: F401
            os.makedirs(f"{d}/app/config")
            open(f"{d}/app/config/parameters.yml", "w").write(t.PARAMS)
            rc, _ = t.envctl("set", "app/config/parameters.yml", "secret", "--generate", cwd=d)
            t.check("set on parameters.yml still works", rc == 0)
        except ImportError:
            t.check("PyYAML not installed: parameters.yml case skipped", True)

        # a custom user pattern makes a new file type writable
        cfg = f"{d}/custom.json"
        json.dump({"protected": ["*.secret"]}, open(cfg, "w"))
        p = subprocess.run([sys.executable, t.ENVCTL, "set", "x.secret", "K", "--generate"],
                           capture_output=True, text=True, cwd=d, env=dict(os.environ, SECRET_GUARD_CONFIG=cfg))
        t.check("custom *.secret pattern accepted", p.returncode == 0 and os.path.exists(f"{d}/x.secret"),
                p.stdout + p.stderr)
        t.check("no value leak: custom pattern run", t.SENTINEL not in p.stdout + p.stderr)

        # the write gate ignores the project .secret-guard.json: a repo must not widen what envctl writes
        pj = f"{d}/proj"
        os.mkdir(pj)
        json.dump({"protected": ["*.txt"]}, open(f"{pj}/.secret-guard.json", "w"))
        for verb, args in (("set", ("notes.txt", "K", "--generate")), ("copy", (".env", "DB_PASSWORD", "notes.txt"))):
            if verb == "copy":
                open(f"{pj}/.env", "w").write(t.ENV)
            rc, out = t.envctl(verb, *args, cwd=pj)
            t.check(f"{verb} into project-config-only *.txt refused", rc != 0, out)
            t.check(f"{verb} into project-config-only *.txt creates nothing", not os.path.exists(f"{pj}/notes.txt"))
        open(f"{pj}/old.txt", "w").write("K=1\n")
        rc, _ = t.envctl("unset", "old.txt", "K", cwd=pj)
        t.check("unset in project-config-only *.txt refused", rc != 0)
        t.check("unset leaves project-config-only file untouched", open(f"{pj}/old.txt").read() == "K=1\n")

        # unset goes through the same gate even when the key is absent (no write would happen)
        os.mkdir(f"{d}/un")
        open(f"{d}/un/.env.dist", "w").write("A=1\n")
        os.symlink(".env.dist", f"{d}/un/.env")
        rc, out = t.envctl("unset", ".env", "ABSENT", cwd=f"{d}/un")
        t.check("unset via link to unprotected target refused even for an absent key", rc != 0, out)

        # symlinked .env keeps its link; the target is updated with its mode
        os.mkdir(f"{d}/ln")
        real, link = f"{d}/ln/real.env", f"{d}/ln/link.env"
        open(real, "w").write("A=1\n")
        os.chmod(real, 0o640)
        os.symlink("real.env", link)
        rc, _ = t.envctl("set", "link.env", "K", "--generate", cwd=f"{d}/ln")
        t.check("set through symlink succeeds", rc == 0)
        t.check("symlink is still a symlink", os.path.islink(link))
        t.check("symlink target updated", "K=" in open(real).read())
        t.check("target mode preserved", stat.S_IMODE(os.stat(real).st_mode) == 0o640,
                oct(stat.S_IMODE(os.stat(real).st_mode)))

        # a protected-looking link to an unprotected target is refused (target would be readable)
        os.mkdir(f"{d}/lk")
        tpl = f"{d}/lk/.env.dist"
        open(tpl, "w").write("DB_PASSWORD=changeme\n")
        os.symlink(".env.dist", f"{d}/lk/.env")
        for verb, args in (("set", ("DB_PASSWORD", "--generate")), ("unset", ("DB_PASSWORD",))):
            rc, out = t.envctl(verb, ".env", *args, cwd=f"{d}/lk")
            t.check(f"{verb} via .env -> .env.dist link refused", rc != 0, out)
            t.check(f"{verb} via link leaves template unchanged", open(tpl).read() == "DB_PASSWORD=changeme\n")
            t.check(f"{verb} via link keeps the link", os.path.islink(f"{d}/lk/.env"))
        open(f"{d}/lk/notes.txt", "w").write("x\n")
        os.symlink("notes.txt", f"{d}/lk/x.env")
        rc, _ = t.envctl("set", "x.env", "K", "--generate", cwd=f"{d}/lk")
        t.check("set via x.env -> notes.txt link refused", rc != 0)
        t.check("notes.txt unchanged", open(f"{d}/lk/notes.txt").read() == "x\n")

        # temp file name matches a protected pattern
        mod = load_envctl()
        calls = []
        orig = mod.tempfile.mkstemp
        mod.tempfile.mkstemp = lambda **kw: (calls.append(kw), orig(**kw))[1]
        try:
            mod.write_lines(f"{d}/tmpcheck.env", ["A=1\n"])
        finally:
            mod.tempfile.mkstemp = orig
        t.check("write_lines passes suffix='.env' to mkstemp", bool(calls) and calls[0].get("suffix") == ".env", str(calls))
        t.check("temp name is protected", mod.is_protected(".envctl-abc.env") is True)
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
