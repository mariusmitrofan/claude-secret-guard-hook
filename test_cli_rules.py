#!/usr/bin/env python3
"""CLIs that print secrets directly are denied; their harmless forms stay allowed (#7)."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t  # noqa: E402

DENY = [
    # ash is a shell too: the git section must not shadow the module-level SHELLS (r0:F8)
    "ash -c printenv", "ash -c env", "echo 'vault read x' | ash",
    # a shell behind a wrapper still runs the heredoc body (r0:F9)
    "cat <<EOF | env bash\ncat .env\nEOF", "cat <<EOF | timeout 5 bash\ncat .env\nEOF",
    "cat <<EOF | busybox sh\ncat .env\nEOF", "cat <<EOF | timeout 5 sh\nvault read x\nEOF",
    "cat <<EOF | stdbuf -o0 sh\nvault read x\nEOF", "cat <<EOF | su -c sh\nvault read x\nEOF",
    "cat <<EOF | parallel\ncat .env\nEOF",
    # kubernetes
    "kubectl get secret x -o yaml", "kubectl get secret x -o json", "kubectl get secret x -ojson",
    "kubectl get secret x -o jsonpath={.data}", "kubectl get secret x --output=jsonpath={.data.pw}",
    "kubectl get -o yaml secret x", "kubectl get secret/x -ojson", "kubectl -n prod get secrets -o yaml",
    "kubectl get secret x -o go-template={{.data}}",
    "kubectl config view --raw", "kubectl config view --flatten",
    # terraform / opentofu / terragrunt
    "terraform state pull", "terraform show -json", "terraform show -json plan.out", "terraform output -json",
    "terraform output -raw db_password", "tofu output -json", "tofu state pull", "terragrunt output -raw x",
    "terraform -chdir=infra output -json",
    # github cli
    "gh auth token", "gh auth status --show-token", "gh auth status -t",
    # aws
    "aws configure export-credentials", "aws configure get aws_secret_access_key",
    "aws configure get aws_session_token --profile p", "aws configure get AWS_SECRET_ACCESS_KEY",
    "aws sts get-session-token", "aws sts assume-role --role-arn r --role-session-name s",
    "aws secretsmanager get-secret-value --secret-id x", "aws ssm get-parameter --name x --with-decryption",
    "aws ssm get-parameters --names a b --with-decryption", "aws ssm get-parameters-by-path --path /a --with-decryption",
    "aws ecr get-login-password",
    # gcp / azure
    "gcloud auth print-access-token", "gcloud auth print-identity-token",
    "gcloud auth application-default print-access-token", "gcloud secrets versions access latest --secret=x",
    "az account get-access-token", "az keyvault secret show --name x --vault-name v",
    # secret managers
    "vault kv get secret/x", "vault read secret/x", "vault print token", "sops -d secrets.yaml",
    "sops --decrypt secrets.yaml", "sops exec-env secrets.yaml env",
    "sops exec-file secrets.yaml \"cat {}\"", "op read op://vault/item/field",
    # frameworks
    "php artisan config:show database", "python manage.py diffsettings", "rails credentials:show",
    "bin/rails credentials:show",
    # process environment
    "ps e", "ps eww", "ps aux e", "ps auxe", "ps ewwp 1", "systemctl show-environment",
    # inline code
    "awk 'BEGIN{print ENVIRON[\"A\"]}'", "jq -n env", "jq -n '$ENV'", "jq -n 'env'", "jq -n env.HOME",
    "jq -n '$ENV.PATH'",
    # r0:F11: string interpolation is jq code
    "jq -n '\"\\(env)\"'", "jq -n '\"x\\(env.HOME)\"'", "jq -n '\"a\\(\"b\\($ENV)\")\"'",
    # git
    "git credential fill",
    # inside a pipeline / after another command
    "cd infra && terraform output -json | jq .", "echo hi; gh auth token",
    "op read op://vault/db/password | cat", "op read op://vault/db/password | envctl set .env DB_PASSWORD",
    # the envctl pipe exemption covers exactly `<producer> | envctl set F K --stdin`, nothing around it
    "gh auth token\necho hi | envctl set .env T --stdin", "gh auth token\ngh auth token | envctl set .env T --stdin\ngh auth token",
    "gh auth token | envctl set .env T --stdin\ngh auth token", "gh auth token | tee t.txt | envctl set .env T --stdin",
    "gh auth token > t.txt | envctl set .env T --stdin", "gh auth token | envctl get .env T --stdin",
    "echo hi; gh auth token | envctl set .env T --stdin; gh auth token",
    # a newline separates commands (shlex drops it); a line continuation does not
    "echo a\ncat .env", "echo a\nprintenv", "true\nenv", "echo a\nps e", "echo a\nvault read secret/x",
    "cd infra\nterraform output -json", "gh auth \\\ntoken", "echo a\n\n  gh auth token",
    "cat <<'EOF' > notes.md\nhello\nEOF\ncat .env", "echo x &&\ngh auth token",
    # ps / kubectl / vault / jq are recognised as commands, wherever the command appears
    "ps -p 1 e", "ps -C redis e", "ps -o pid,comm e", "kubectl exec p -- ps e", "docker exec c ps eww",
    "sudo -u bob vault read secret/x", "docker exec c vault read secret/x", "ssh h 'vault read secret/x'",
    "bash -c 'kubectl get secret x -o yaml'", "echo \"$(vault read secret/x)\"", "echo `vault read secret/x`",
    "echo 'vault read secret/x' | bash", "xargs -n1 vault read < paths.txt", "/usr/local/bin/vault read secret/x",
    "vault -address=http://v:8200 kv get secret/x", "vault -address http://v:8200 read secret/x",
    "kubectl get pods,secrets -o yaml", "kubectl get -o yaml secrets", "kubectl -n secrets get secret x -o yaml",
    "kubectl get secret.v1 x -o json", "kubectl get -f secret.yaml -o yaml", "kubectl --context c get secrets -ojson",
    "jq -n --arg a b env", "jq -n '{a: env}'", "jq -n 'env|keys'", "jq -n '[1, env]'", "jq -r '.a | env.HOME' f.json",
    "docker exec c jq -n env", "python3 -c \"import os; os.system('vault read secret/x')\"",
    "perl -e 'system(\"kubectl get secret x -o yaml\")'", "env vault read secret/x", "eval \"ps e\"",
    "vault read secret/x # don't", "kubectl get secret x -o yaml # don't",
    # a heredoc body is code for a shell / interpreter, data for cat
    "bash <<EOF\nvault read secret/x\nEOF", "cat <<EOF | bash\nvault read secret/x\nEOF",
    "docker exec -i c sh <<EOF\nps e\nEOF",
    # r0:F10: vault global flags take a value; compose exec/run still run a real ps; jq's file arguments are still read
    "vault -namespace ns kv get secret/x", "vault -namespace ns read secret/x", "vault -format json read secret/x",
    "docker compose exec web ps e", "docker-compose run web ps eww", "docker compose -f a.yml exec web ps e",
    "jq . .env", "jq .a .env", "jq -f .env data.json", "jq -n --arg a b . .env", "jq -f prog.jq .env",
]
ALLOW = [
    "op read op://vault/db/password | envctl set .env DB_PASSWORD --stdin",
    "vault kv get -field=pw secret/x | envctl set .env DB_PASSWORD --stdin",
    "kubectl get secrets", "kubectl get secret", "kubectl get secret x", "kubectl get secrets -o name",
    "kubectl describe secret x", "kubectl get pods -o yaml", "kubectl get configmap x -o json",
    "kubectl get pods; echo secret -o yaml", "kubectl config view", "kubectl config get-contexts",
    "terraform output", "terraform output db_host", "terraform plan", "terraform show", "terraform state list",
    "terraform fmt -check", "tofu validate",
    "gh auth status", "gh pr list", "gh auth login",
    "aws s3 ls", "aws configure get region", "aws configure get region --profile secret-profile",
    "aws ssm get-parameter --name x", "aws sts get-caller-identity", "aws secretsmanager list-secrets",
    "gcloud config list", "gcloud secrets list", "az account show", "az keyvault secret list --vault-name v",
    "vault status", "vault kv list secret/", "sops -e secrets.yaml", "op --version",
    "php artisan route:list", "python manage.py migrate", "rails routes",
    "ps -ef", "ps -e", "ps aux", "ps aux | grep nginx", "ps -ef | grep java", "ps -u deploy", "ps",
    "ps aux\nls", "systemctl status nginx", "systemctl show nginx",
    "jq .environment file.json", "jq .envs file.json", "jq -n '1+1'", "jq . env.json", "jq '.a|.b' f.json",
    "awk '{print $1}' f.txt", "git credential-cache exit", "git log --oneline", "git log --oneline -5", "make test",
    # newlines
    "printf 'x\\n'", "echo a\nls", "echo a\n\nls\n", "ls \\\n-la", "gh auth status\ngh pr list",
    "cat <<'EOF' > notes.md\nhello\nEOF\nls", "echo \"a\nb\"",
    # quoted text and names that merely contain the words are not the commands
    "echo kubectl get secret x -o yaml", "git commit -m 'docs: kubectl get secret x -o yaml'",
    "echo 'vault read secret/x'", "grep 'vault kv get' notes.md", "ls my-vault read", "git commit -m 'fix ps e'",
    "grep ps etc", "echo ps e", "gh pr create --body 'run vault read secret/x'",
    "kubectl get pods -n secrets -o yaml", "kubectl get deploy secret-reader -o yaml", "kubectl get pods -l app=secret -o json",
    "kubectl -n secrets get pods -o yaml", "kubectl get pods,svc -o yaml", "kubectl get secret x -o wide",
    "kubectl config view -o yaml", "kubectl config view --minify",
    "ps -C redis", "ps -u deploy", "ps -o pid,comm -p 1", "ps -fu deploy", "ps -eo pid,cmd", "ps aux --sort=-pcpu",
    "ps -p 1 -o comm", "kubectl exec p -- ps aux",
    "vault kv metadata get secret/x", "vault status -address=http://v:8200", "vault kv list secret/", "vault list read",
    "docker compose ps web", "docker-compose ps service", "docker compose -f a.yml ps web", "docker ps -a",
    "vault -namespace ns status", "vault -namespace ns kv list secret/", "vault status -namespace ns",
    "jq .env file.json", "jq --arg a b .env f.json", "jq -r .env f.json", "jq '.env | keys' f.json",
    "jq --arg env prod .a f.json", "jq '.[] | select(.name == \"env\")' f.json", "jq '{env: .x}' f.json",
    "jq -n --arg k env '$k'", "jq '.a | env_name' f.json",
    "jq -n '\"\\(.a) env\"'", "jq '\"\\(.env)\"' f.json",
    "cat <<EOF > notes.md\nvault read secret/x\nps e\nenv\nprintenv\nEOF",
    "cat <<'EOF' > notes.md\nkubectl get secret x -o yaml\nEOF", "git commit -F - <<EOF\nuse env\nEOF",
    "git commit -m \"$(cat <<'EOF'\nfix: don't print env\nEOF\n)\"",
    # the safe pipe still works
    "terraform output -raw db_password | envctl set .env DB_PASSWORD --stdin",
    "gh auth token | envctl set .env GH_TOKEN --stdin", "gh auth token | envctl set .env GH_TOKEN --stdin\n",
    "gh auth token |\n envctl set .env GH_TOKEN --stdin",
]


def main():
    d = tempfile.mkdtemp(prefix="sg-cli-")
    try:
        for c in DENY:
            t.check(f"deny: {c!r}", t.hook("Bash", {"command": c}, d) == "deny", t.hook("Bash", {"command": c}, d))
        for c in ALLOW:
            t.check(f"allow: {c!r}", t.hook("Bash", {"command": c}, d) == "allow", t.hook("Bash", {"command": c}, d))
        # scripts are scanned for ENVIRON too
        open(os.path.join(d, "x.sh"), "w").write("awk 'BEGIN{print ENVIRON[\"A\"]}'\n")
        open(os.path.join(d, "x.py"), "w").write("print('hello')\n")
        t.check("deny: bash x.sh containing awk ENVIRON", t.hook("Bash", {"command": "bash x.sh"}, d) == "deny")
        t.check("allow: python3 x.py without ENVIRON", t.hook("Bash", {"command": "python3 x.py"}, d) == "allow")
    finally:
        shutil.rmtree(d)
    print(f"\n{'ALL PASSED' if not t.fails else f'{t.fails} FAILED'}")
    return 1 if t.fails else 0


if __name__ == "__main__":
    sys.exit(main())
