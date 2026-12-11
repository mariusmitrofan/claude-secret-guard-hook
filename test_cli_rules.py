#!/usr/bin/env python3
"""CLIs that print secrets directly are denied; their harmless forms stay allowed (#7)."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import test_secret_guard as t  # noqa: E402

DENY = [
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
    # git
    "git credential fill",
    # inside a pipeline / after another command
    "cd infra && terraform output -json | jq .", "echo hi; gh auth token",
    "op read op://vault/db/password | cat", "op read op://vault/db/password | envctl set .env DB_PASSWORD",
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
