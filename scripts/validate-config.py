"""Run portable checks against checked-in configuration."""
import json
from pathlib import Path
import subprocess

import yaml

ROOT = Path(__file__).resolve().parents[1]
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
print("YAML, JSON, Compose models and rule contracts passed.")
