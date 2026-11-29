"""Prepare a portable Shuffle workflow using an instance-exported HTTP app node."""
import argparse
import json
from pathlib import Path
from uuid import uuid4


def build(seed):
    actions = seed["actions"]
    if len(actions) != 1:
        raise ValueError("Export a workflow containing exactly one HTTP POST action")
    node = actions[0]
    if node["app_name"].casefold() != "http" or node["name"].casefold() != "post":
        raise ValueError("Select the built-in HTTP app and its POST action")
    values = {
        "url": "http://10.72.20.10:9080/v1/alerts",
        "body": "$exec",
        "headers": "Content-Type: application/json\nAuthorization: Bearer CS2_CHANGE_ON_IMPORT",
        "timeout": "30",
    }
    seen = set()
    for param in node["parameters"]:
        name = param.get("name")
        if name in values:
            seen.add(name)
            param["value"] = values[name]
    if not {"url", "body", "headers"} <= seen:
        raise ValueError("The exported HTTP POST action lacks URL, Body or Headers")
    action_id = str(uuid4())
    node.update(id=action_id, label="Create incident and notify", isStartNode=True,
                authentication_id="")
    return {
        "id": str(uuid4()), "name": "CS2 Login Incident Response",
        "description": "Validates the event type, source and severity, persists the incident, "
                       "and delivers administrator email via the private CS2 responder.",
        "sharing": "private", "is_valid": True, "start": action_id,
        "actions": [node], "branches": [], "triggers": [], "workflow_variables": [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    workflow = build(json.loads(arguments.seed.read_text(encoding="utf-8-sig")))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(workflow, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
