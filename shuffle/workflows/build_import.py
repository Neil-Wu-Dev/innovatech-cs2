"""Prepare a portable Shuffle workflow using an instance-exported HTTP app node."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4


WORKFLOW = "CS2 Login Incident Response"
API = "http://10.72.20.10:3001/api/v1"


def responder_action(actions, token):
    if len(actions) != 1:
        raise ValueError("Export a workflow containing exactly one HTTP POST action")
    node = actions[0]
    if node["app_name"].casefold() != "http" or node["name"].casefold() != "post":
        raise ValueError("Select the built-in HTTP app and its POST action")
    values = {
        "url": "http://10.72.20.10:9080/v1/alerts",
        "body": "$exec",
        "headers": f"Content-Type: application/json\nAuthorization: Bearer {token}",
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
    return node


def build(seed):
    node = responder_action(deepcopy(seed["actions"]), "CS2_CHANGE_ON_IMPORT")
    action_id = str(uuid4())
    node.update(id=action_id, label="Create incident and notify", isStartNode=True,
                authentication_id="")
    return {
        "id": str(uuid4()), "name": WORKFLOW,
        "description": "Validates the event type, source and severity, persists the incident, "
                       "and delivers administrator email via the private CS2 responder.",
        "sharing": "private", "is_valid": True, "start": action_id,
        "actions": [node], "branches": [], "triggers": [], "workflow_variables": [],
    }


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_settings(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("Expected a protected Management configuration file")
    return dict((key, value.strip().strip("\"'")) for key, value in
                (line.split("=", 1) for line in path.read_text().splitlines()
                 if "=" in line and not line.lstrip().startswith("#")))


def reconcile(config):
    settings = read_settings(config / "shuffle.env")
    workflow_id = str(UUID(settings["SHUFFLE_WORKFLOW_ID"]))
    webhook = read_settings(config / "monitoring.env")["SHUFFLE_WEBHOOK_URL"]
    prefix = API + "/hooks/"
    if not webhook.startswith(prefix):
        raise ValueError("Expected the CS2 private Shuffle webhook")
    hook_id = str(UUID(webhook[len(prefix):].removeprefix("webhook_")))
    token = settings["RESPONDER_TOKEN"]
    if not re.fullmatch(r"[a-fA-F0-9]{64}", token):
        raise ValueError("The protected responder token must be a 32-byte hexadecimal value")
    headers = {"Authorization": f"Bearer {settings['SHUFFLE_API_KEY']}", "Content-Type": "application/json"}
    endpoint = API + "/workflows/" + workflow_id
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(method, data=None):
        encoded = None if data is None else json.dumps(data).encode()
        with opener.open(Request(endpoint, encoded, headers, method=method), timeout=12) as result:
            return json.load(result)

    current = request("GET")
    if (current.get("id") != workflow_id or current.get("name") != WORKFLOW
            or current.get("sharing") != "private" or not any(
                trigger.get("id") == hook_id for trigger in current.get("triggers") or [])):
        raise ValueError("The configured private CS2 workflow and webhook did not match the live installation")
    updated = deepcopy(current)
    node = responder_action(updated["actions"], token)
    if updated.get("start") != node.get("id"):
        raise ValueError("The CS2 workflow start node did not match the responder action")
    node["label"] = "Create incident and notify"
    if current != updated:
        if request("PUT", updated).get("success") is not True:
            raise RuntimeError("Shuffle did not accept the managed workflow update")
        installed = request("GET")
        if installed.get("actions") != updated["actions"]:
            raise RuntimeError("The live Shuffle action did not match the managed responder configuration")
    print("Verified the private CS2 Shuffle workflow and its responder action.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--reconcile", type=Path, metavar="MANAGEMENT_CONFIG")
    arguments = parser.parse_args()
    if arguments.reconcile and not arguments.seed and not arguments.output:
        try:
            reconcile(arguments.reconcile)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            parser.exit(1, f"Shuffle reconciliation failed ({type(error).__name__}). Check the protected workflow setup.\n")
        return
    if arguments.reconcile or not arguments.seed or not arguments.output:
        parser.error("Provide a seed and output, or reconcile the existing protected CS2 workflow.")
    workflow = build(json.loads(arguments.seed.read_text(encoding="utf-8-sig")))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(workflow, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
