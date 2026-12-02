"""Prepare a portable Shuffle workflow using an instance-exported HTTP app node."""
import argparse
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4


WORKFLOW = "CS2 Login Incident Response"
API = "http://10.72.20.10:3001/api/v1"
WEBHOOK = API + "/hooks/webhook_"
TOPIC = re.compile(r"arn:aws:sns:eu-west-1:228755392058:innovatech-cs2-soar-notifications")
MARKER = "# Managed by CS2 protected deployment settings\n"
HOOK_USER = "cs2-grafana"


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
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid():
        raise ValueError(f"{path.name} must be a regular, user-owned file with mode 0600")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_][A-Z_0-9]*", key) or key in values:
            raise ValueError(f"{path.name} contains a malformed or duplicate key")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def write_settings(path, values):
    if any(not re.fullmatch(r"[^'\\\r\n\x00]*", value) for value in values.values()):
        raise ValueError(f"{path.name} contains a value unsafe for Compose")
    content = MARKER + "".join(f"{key}='{value}'\n" for key, value in values.items())
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stage:
        temporary = Path(stage.name)
        try:
            stage.write(content)
            stage.flush()
            os.fsync(stage.fileno())
            stage.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def initialize(config, topic):
    if not TOPIC.fullmatch(topic):
        raise ValueError("Apply the reviewed notification resources before deploying services")
    config.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = config.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Management configuration directory must be user-owned and private")
    shuffle_path, monitoring_path = (config / name for name in ("shuffle.env", "monitoring.env"))
    shuffle = read_settings(shuffle_path) if shuffle_path.exists() or shuffle_path.is_symlink() else None
    monitoring = read_settings(monitoring_path) if monitoring_path.exists() or monitoring_path.is_symlink() else None
    if shuffle is None:
        if monitoring and monitoring.get("SHUFFLE_WEBHOOK_URL"):
            raise ValueError("Existing Monitoring webhook requires its original shuffle.env")
        shuffle = {
            "SHUFFLE_OPENSEARCH_PASSWORD": "Cs2!" + secrets.token_hex(32),
            "SHUFFLE_ENCRYPTION_MODIFIER": secrets.token_hex(32),
            "RESPONDER_TOKEN": secrets.token_hex(32),
        }
    if monitoring is None:
        monitoring = {"GRAFANA_ADMIN_PASSWORD": secrets.token_urlsafe(32)}
    for values, fields in (
        (shuffle, ("SHUFFLE_OPENSEARCH_PASSWORD", "SHUFFLE_ENCRYPTION_MODIFIER", "RESPONDER_TOKEN")),
        (monitoring, ("GRAFANA_ADMIN_PASSWORD",)),
    ):
        for field in fields:
            value = values.get(field, "")
            if not value or value.upper().startswith("REPLACE"):
                raise ValueError(f"Existing settings require a valid {field}")
    for key in list(shuffle):
        if key.startswith("SMTP_") or key == "OPS_EMAIL":
            del shuffle[key]
    if shuffle.setdefault("SNS_TOPIC_ARN", topic) != topic:
        raise ValueError("Protected SNS topic differs from the Terraform output")
    if all(monitoring.get(key) for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "OPS_EMAIL")):
        monitoring.setdefault("GRAFANA_SMTP_ENABLED", "true")
    if (shuffle.get("SOAR_BIND_IP", "10.72.20.10") != "10.72.20.10"
            or monitoring.get("MONITORING_BIND_IP", "10.72.10.10") != "10.72.10.10"):
        raise ValueError("Service binding must match the CS2 private interfaces")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", shuffle["RESPONDER_TOKEN"]):
        raise ValueError("Expected a 32-byte hexadecimal responder token")
    if not shuffle.get("SHUFFLE_API_KEY"):
        if shuffle.get("SHUFFLE_WORKFLOW_ID") or monitoring.get("SHUFFLE_WEBHOOK_URL"):
            raise ValueError("Existing Shuffle workflow requires its original API key")
        shuffle["SHUFFLE_DEFAULT_PASSWORD"] = "Cs2!" + secrets.token_hex(32)
        shuffle["SHUFFLE_API_KEY"] = str(uuid4())
    if shuffle.get("SHUFFLE_WORKFLOW_ID"):
        UUID(shuffle["SHUFFLE_WORKFLOW_ID"])
    url = monitoring.get("SHUFFLE_WEBHOOK_URL")
    if url:
        prefix = API + "/hooks/"
        if not url.startswith(prefix):
            raise ValueError("Expected the CS2 private Shuffle webhook")
        hook_id = str(UUID(url[len(prefix):].removeprefix("webhook_")))
        monitoring["SHUFFLE_WEBHOOK_URL"] = WEBHOOK + hook_id
    else:
        monitoring["SHUFFLE_WEBHOOK_URL"] = WEBHOOK + str(uuid4())
    if "SHUFFLE_WEBHOOK_PASSWORD" not in monitoring:
        monitoring["SHUFFLE_WEBHOOK_PASSWORD"] = secrets.token_hex(32)
    if not re.fullmatch(r"[0-9a-f]{64}", monitoring["SHUFFLE_WEBHOOK_PASSWORD"]):
        raise ValueError("Expected a 32-byte hexadecimal webhook password")
    write_settings(shuffle_path, shuffle)
    write_settings(monitoring_path, monitoring)


def reconcile(config, request=None):
    settings = read_settings(config / "shuffle.env")
    monitoring = read_settings(config / "monitoring.env")
    webhook = monitoring["SHUFFLE_WEBHOOK_URL"]
    hook_path = webhook.removeprefix(API)
    hook_id = str(UUID(webhook.removeprefix(WEBHOOK)))
    token = settings["RESPONDER_TOKEN"]
    if not re.fullmatch(r"[a-fA-F0-9]{64}", token):
        raise ValueError("The protected responder token must be a 32-byte hexadecimal value")
    headers = {"Authorization": f"Bearer {settings['SHUFFLE_API_KEY']}", "Content-Type": "application/json"}
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def api(method, path, data=None, authenticated=True):
        encoded = None if data is None else json.dumps(data).encode()
        selected_headers = headers if authenticated else {"Content-Type": "application/json"}
        with opener.open(Request(API + path, encoded, selected_headers, method=method), timeout=12) as result:
            return json.load(result)

    request = request or api
    for attempt in range(30):
        try:
            state = request("GET", "/checkusers", authenticated=False)
            if state.get("success") and state.get("reason") == "redirect":
                break
        except (URLError, TimeoutError, json.JSONDecodeError):
            pass
        if attempt == 29:
            raise RuntimeError("The private Shuffle backend did not initialize its first user")
        time.sleep(5)

    workflow_id = settings.get("SHUFFLE_WORKFLOW_ID")
    if not workflow_id:
        workflows = request("GET", "/workflows")
        if not isinstance(workflows, list):
            raise ValueError("Unexpected response from the authenticated workflow list")
        matches = [workflow for workflow in workflows if workflow.get("name") == WORKFLOW]
        if len(matches) > 1:
            raise ValueError("More than one CS2 workflow exists")
        if not matches:
            template = build({"actions": [http_action(request)]})
            template["actions"][0] = responder_action(template["actions"], token)
            matches = [request("POST", "/workflows", template)]
        workflow_id = str(UUID(matches[0]["id"]))
        settings["SHUFFLE_WORKFLOW_ID"] = workflow_id
        write_settings(config / "shuffle.env", settings)
    path = "/workflows/" + str(UUID(workflow_id))
    current = request("GET", path)
    if current.get("id") != workflow_id or current.get("name") != WORKFLOW or current.get("sharing") != "private":
        raise ValueError("The configured workflow did not match the private CS2 workflow")
    updated = deepcopy(current)
    node = responder_action(updated["actions"], token)
    if updated.get("start") != node.get("id"):
        raise ValueError("The CS2 workflow start node did not match the responder action")
    node["label"] = "Create incident and notify"
    triggers = updated.get("triggers") or []
    if triggers and (len(triggers) != 1 or triggers[0].get("id") != hook_id
                     or triggers[0].get("trigger_type") != "WEBHOOK"):
        raise ValueError("The configured webhook does not match the CS2 workflow")
    auth_value = base64.b64encode(f"{HOOK_USER}:{monitoring['SHUFFLE_WEBHOOK_PASSWORD']}".encode()).decode()
    auth = "Authorization: Basic " + auth_value
    hook = triggers[0] if triggers else {
        "id": hook_id, "name": "Webhook", "app_name": "Webhook", "label": "Grafana alerts",
        "trigger_type": "WEBHOOK", "environment": "Shuffle", "status": "uninitialized",
        "position": {"x": 0, "y": 0},
    }
    params = {param["name"]: param for param in hook.get("parameters") or []}
    existing_auth = params.get("auth_headers", {}).get("value")
    for key, value in {"url": webhook, "tmp": "webhook_" + hook_id, "auth_headers": auth}.items():
        params.setdefault(key, {"name": key})["value"] = value
    hook["parameters"] = list(params.values())
    updated["triggers"] = [hook]
    branches = updated.get("branches") or []
    if not branches:
        branches = [{"id": str(uuid4()), "source_id": hook_id, "destination_id": node["id"], "conditions": []}]
    if len(branches) != 1 or (branches[0]["source_id"], branches[0]["destination_id"]) != (hook_id, node["id"]):
        raise ValueError("The CS2 webhook must point to the responder action only")
    updated["branches"] = branches
    if current != updated:
        if request("PUT", path, updated).get("success") is not True:
            raise RuntimeError("Shuffle did not accept the managed workflow update")
    if hook.get("status") != "running" or existing_auth != auth or not protected_hook(request, hook_path):
        body = {"name": hook["label"], "type": "webhook", "id": hook_id, "workflow": workflow_id,
                "start": node["id"], "environment": "Shuffle", "auth": auth}
        if request("POST", "/hooks", body).get("success") is not True:
            raise RuntimeError("Shuffle did not start the protected webhook")
    installed = request("GET", path)
    installed_values = {param["name"]: param["value"] for param in installed["actions"][0]["parameters"]}
    if (installed["start"] != node["id"] or len(installed["actions"]) != 1
            or any(installed_values.get(param["name"]) != param["value"] for param in node["parameters"])
            or not any(trigger["id"] == hook_id and trigger["status"] == "running" for trigger in installed["triggers"])
            or not protected_hook(request, hook_path)):
        raise RuntimeError("The live Shuffle workflow or webhook did not match its managed configuration")
    print("Verified the private Shuffle workflow and webhook authentication.")


def protected_hook(request, path):
    try:
        request("POST", path, {"alerts": []}, authenticated=False)
    except HTTPError as error:
        if error.code == 401:
            return json.load(error).get("reason") == "Bad authentication headers"
        if error.code == 400:
            return False
        raise
    return False


def http_action(request):
    for attempt in range(18):
        try:
            summaries = request("POST", "/apps/actions", {"app_names": ["HTTP"]})
        except HTTPError as error:
            if error.code != 404:
                raise
            summaries = []
        for summary in summaries:
            app_id = summary.get("app_id", "")
            if summary.get("app_name", "").casefold() != "http" or not re.fullmatch(r"[a-zA-Z0-9-]{16,64}", app_id):
                continue
            result = request("GET", f"/apps/{app_id}/config")
            app = json.loads(base64.b64decode(result["app"], validate=True))
            if app.get("id") != app_id or app.get("name", "").casefold() != "http":
                raise ValueError("Shuffle returned a different app from the requested HTTP app")
            for action in app.get("actions") or []:
                if action.get("name", "").casefold() == "post":
                    params = [dict(param, variant="STATIC_VALUE", value=param.get("value", "") or "")
                              for param in action["parameters"]]
                    return {"app_name": app["name"], "app_id": app["id"], "app_version": app["app_version"],
                            "name": action["name"], "environment": "Shuffle", "is_valid": True,
                            "parameters": params, "position": {"x": 280, "y": 0}}
        if attempt < 17:
            time.sleep(5)
    raise RuntimeError("The instance did not load the built-in HTTP POST app")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--reconcile", type=Path, metavar="MANAGEMENT_CONFIG")
    parser.add_argument("--initialize", nargs=2, metavar=("MANAGEMENT_CONFIG", "SNS_TOPIC_ARN"))
    arguments = parser.parse_args()
    if (arguments.reconcile or arguments.initialize) and not arguments.seed and not arguments.output:
        try:
            if arguments.reconcile:
                reconcile(arguments.reconcile)
            else:
                initialize(Path(arguments.initialize[0]), arguments.initialize[1])
        except HTTPError as error:
            parser.exit(1, f"Shuffle API request failed (HTTP {error.code}). Check private service health and the protected API key.\n")
        except (ValueError, RuntimeError) as error:
            parser.exit(1, f"CS2 service configuration failed: {error}\n")
        except (OSError, KeyError, TypeError, AttributeError) as error:
            parser.exit(1, f"CS2 service configuration failed ({type(error).__name__}).\n")
        return
    if not arguments.seed or not arguments.output:
        parser.error("Provide a seed and output, or reconcile the existing protected CS2 workflow.")
    workflow = build(json.loads(arguments.seed.read_text(encoding="utf-8-sig")))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(workflow, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
