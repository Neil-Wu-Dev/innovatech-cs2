"""Run portable checks against checked-in configuration."""
import json
from pathlib import Path
import subprocess
import unicodedata
from zipfile import ZipFile

import yaml

ROOT = Path(__file__).resolve().parents[1]
project_files = subprocess.check_output(
    ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
).decode("utf-8").split("\0")


def check_english(content, name):
    for index, line in enumerate(content.splitlines(), 1):
        if any(unicodedata.name(char, "").startswith(("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH"))
               or ord(char) in (0x3005, 0x3007, 0x303B) for char in line):
            raise SystemExit(f"Han character in {name}:{index}")


for relative in sorted(set(project_files) - {""}):
    file = ROOT / relative
    if not file.is_file():
        continue
    check_english(relative, relative)
    if file.suffix == ".zip":
        with ZipFile(file) as archive:
            for member in archive.namelist():
                check_english(member, relative)
                if member.endswith(".py"):
                    check_english(archive.read(member).decode("utf-8-sig"), f"{relative}:{member}")
    else:
        check_english(file.read_text(encoding="utf-8-sig"), relative)
print("No Han characters found in project files.")

for file in ROOT.rglob("*.yml"):
    if not any(part.startswith(".") and part != ".github" for part in file.relative_to(ROOT).parts):
        yaml.safe_load(file.read_text(encoding="utf-8"))
for folder in ("monitoring", "terraform"):
    for file in (ROOT / folder).rglob("*.json"):
        if ".terraform" not in file.parts:
            json.loads(file.read_text(encoding="utf-8"))

for stack in ("monitoring/docker", "shuffle/deployment"):
    directory = ROOT / stack
    subprocess.run(
        ["docker", "compose", "--env-file", ".env.example", "-f", "compose.yml",
         "config", "--quiet"],
        cwd=directory, check=True,
    )

rules_file = ROOT / "monitoring/grafana/provisioning/alerting/rules.json"
rules = json.loads(rules_file.read_text(encoding="utf-8"))["groups"][0]["rules"]
for rule in rules:
    assert rule["data"][0]["model"]["expr"].startswith("sum by (host)")
    assert rule["data"][1]["model"]["expression"] == "$A >= 5"
    assert rule["labels"]["route"] == "shuffle"
pattern = json.loads((ROOT / "terraform/modules/a1/sqli-pattern.json").read_text())
assert pattern == {"source": ["innovatech.cs2.waf"], "detail-type": ["SQLInjectionDetected"],
                   "detail": {"ip_version": [4]}}

workflow_dir = ROOT / ".github/workflows"
build, deploy = (yaml.load((workflow_dir / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
                 for name in ("build.yml", "deploy.yml"))
assert build["on"]["push"]["branches"] == ["develop", "main"]
assert set(deploy["on"]) == {"workflow_dispatch"}
job = deploy["jobs"]["deploy"]
assert job["env"]["CS2_AWS_ACCOUNT"] == "${{ vars.AWS_ACCOUNT_ID }}"
assert job["permissions"]["id-token"] == "write" and job["environment"] == "cs2-sandbox"
assert job["runs-on"] == ["self-hosted", "Windows", "X64", "cs2-lab"]
assert "github.ref == 'refs/heads/main'" in job["if"]
oidc, = (step for step in job["steps"] if step.get("uses", "").startswith("aws-actions/configure-aws-credentials@"))
assert oidc["with"]["role-to-assume"] == "${{ vars.AWS_ROLE_ARN }}"
assert oidc["with"]["aws-region"] == "${{ vars.AWS_REGION }}"
assert oidc["with"]["allowed-account-ids"] == "${{ vars.AWS_ACCOUNT_ID }}"
assert not {"aws-access-key-id", "aws-secret-access-key", "aws-profile"} & oidc["with"].keys()
print("YAML, JSON, Compose models and rule contracts passed.")
