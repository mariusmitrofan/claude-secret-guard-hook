# secret-guard

A Claude Code `PreToolUse` hook that keeps values from `.env`, `parameters.yml`, private keys,
credential files and similar config away from the agent, plus `envctl`, a helper that lets the
agent inspect and change those files **without ever seeing the values**.

## What it does

| Action | Result |
|---|---|
| `Read` / `Edit` / `Grep` / `cat` / `grep` / `source` on a protected file | denied |
| Dumping the environment (`env`, `printenv`, `docker inspect`, `compose config`, `debug:dotenv`, ...) | denied |
| Inline code that reads env vars or protected files (`python -c`, `php -r`, `node -e`, `ruby -e`, heredocs) | denied |
| Running a script the agent wrote (`python x.py`, `php x.php`, `node x.js`, `bash x.sh`, `./x.sh`) | the script is scanned first; denied if it reads env vars or protected files |
| Literal credentials on the command line (`mysql -pX`, `curl -H "Authorization: Bearer X"`, `https://u:X@host`, `PGPASSWORD=X`, `--token=X`, known token formats, `envctl set F DB_PASSWORD X`) | denied, so use `--generate` / `--stdin` / `--from-env` or a credentials file |
| Using a key without printing it (`ssh -i KEY`, `curl --cert C --key K`, `ssh-add KEY`, `openssl x509 -in CERT`) | allowed |
| MCP and other tools (`mcp__*`, `SendUserFile`, ...) with a path argument pointing at a protected file, or a `command` / `code` argument that breaks the Bash rules | denied |
| Creating a protected file that **does not exist yet** (`Write`, `cp X.dist .env`, `cat > .env <<EOF`, `openssl genrsa -out new.key`) | allowed |
| Overwriting an existing protected file | denied, so use `envctl set` |
| Protected files committed to git, unchanged vs `HEAD` **and without a recognizable credential** (unchanged means byte-identical to the `HEAD` blob: `skip-worktree` / `assume-unchanged` files and files a clean/smudge filter such as git-crypt decrypts count as changed) | readable (by policy they hold no real secrets) |
| Stash content that touches protected files (`git stash show -p`, `git show stash@{0}`, `git diff stash@{0}`, `git log -p --all`) | treated like local changes: denied unless you use `--stat` / `--name-only` or exclusions (`':!.env'`) |
| `*.dist`, `*.example`, `*.sample`, `*.template`, `*.tpl`, `*.pub` | always readable |
| Changing the hook files, its config or `~/.claude/settings*` | denied |

### Protected files

* **Env / parameters** (denied in shell commands even if the file doesn't exist locally, since it
  may exist in a container): `.env`, `.env.*`, `*.env`, `parameters*.yml`, Symfony vault keys and
  compiled containers.
* **Credential files** (denied when the file exists): `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`,
  `*.keystore`, `*.keytab`, `*.ppk`, `*.p8`, `id_rsa` / `id_ed25519` / ..., `credentials.json`,
  `*-credentials.json`, `client_secret*.json`, `service-account*.json`, `*-key.json`,
  `secrets.json`, Composer `auth.json`, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.my.cnf`,
  `.git-credentials`, `.htpasswd`, `.vault-token`, `secrets.yml`.
* **Paths**: `~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`,
  gcloud credentials, `~/.config/gh/hosts.yml`, `/proc/*/environ`.

### Custom patterns

`~/.config/secret-guard/config.json` (or `$SECRET_GUARD_CONFIG`):

```json
{
  "protected": ["*.secret", "deploy-*.json"],
  "protected_paths": ["*/keys/*"],
  "allowed": ["public-cert.pem"]
}
```

A project can add its own patterns in `.secret-guard.json` (searched upward from the cwd). It
can **only add** protections: `allowed` is ignored there, because the agent can write project
files. The agent may not write either config file.

**Threat model:** this stops *accidental* exposure by a cooperative agent. It relies on string
matching, so a determined adversary can get around it (`'.e'+'nv'` in a script, `npm run` /
`make` targets, `git log -p` of a committed secret). For hard guarantees use OS-level
sandboxing, or keep secrets off disk. Run [gitleaks](https://github.com/gitleaks/gitleaks) on
your repos: the "committed files hold no secrets" policy only holds if it is enforced.

## envctl

```
envctl ls    [DIR]                         protected files under DIR
envctl keys  FILE                          key names + status (set / empty)
envctl has   FILE KEY [KEY...]             defined (non-empty) | defined (empty) | not defined
envctl set   FILE KEY VALUE|--generate|--stdin|--from-env VAR
envctl copy  SRC KEY DST [DST_KEY]         copy a value between files without showing it
envctl unset FILE KEY
```

## Install

```bash
git clone <this-repo> ~/.claude/hooks/secret-guard
chmod +x ~/.claude/hooks/secret-guard/{secret_guard.py,envctl}
mkdir -p ~/.local/bin && ln -sf ~/.claude/hooks/secret-guard/envctl ~/.local/bin/envctl
```

Add the following to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|MultiEdit|Write|NotebookEdit|Grep|SendUserFile|mcp__.*",
        "hooks": [
          { "type": "command", "command": "python3 ~/.claude/hooks/secret-guard/secret_guard.py" }
        ]
      }
    ]
  }
}
```

`mcp__.*` sends every MCP tool call through the hook. Without it, an MCP filesystem / shell /
publishing server can read protected files without any check.

The hook never auto-approves anything. When it allows a call, your normal permission rules
still apply.

## Tests

```bash
python3 ~/.claude/hooks/secret-guard/test_secret_guard.py | tail -1   # -> ALL PASSED
```

The tests use throwaway fixtures with fake values and need `git` on `PATH`. They cover the file
tools, Grep, Bash, credential files, literal CLI secrets, Python / PHP / Node.js / Ruby / Perl
access (inline and through script files), MCP tools, custom config and the git policy.
