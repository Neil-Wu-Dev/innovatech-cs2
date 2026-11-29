"""Fail closed on saved plans outside the approved CS2 deployment scope."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

CS2 = "innovatech-cs2"
EXECUTION_BOUNDARY = "arn:aws:iam::228755392058:policy/innovatech-cs2-execution-boundary"
MANAGED = {
    "network": {
        "aws_vpc.this", "aws_internet_gateway.this", "aws_subnet.host", "aws_route_table.host",
        "aws_route_table_association.host", "aws_route.internet", "aws_route.private", "aws_route.vpn",
        "aws_security_group.host", "aws_vpc_security_group_ingress_rule.host",
        "aws_vpc_security_group_ingress_rule.nat", "aws_vpc_security_group_egress_rule.gateway",
        "aws_vpc_security_group_egress_rule.private", "aws_key_pair.this", "aws_instance.host",
        "aws_eip.gateway",
    },
    "a1": {
        "aws_cloudwatch_event_bus.a1", "aws_scheduler_schedule_group.a1", "aws_iam_role.scheduler",
        "aws_iam_role_policy.scheduler", "aws_iam_role.lambda", "aws_cloudwatch_log_group.functions",
        "aws_iam_role_policy.lambda", "aws_lambda_function.a1", "aws_lambda_function_event_invoke_config.a1",
        "aws_lambda_permission.waf_logs", "aws_cloudwatch_log_subscription_filter.waf",
        "aws_cloudwatch_event_rule.sqli", "aws_lambda_permission.events", "aws_cloudwatch_event_target.block",
        "aws_scheduler_schedule.reconcile", "aws_api_gateway_rest_api.mock", "aws_api_gateway_method.mock",
        "aws_api_gateway_integration.mock", "aws_api_gateway_method_response.ok",
        "aws_api_gateway_integration_response.ok", "aws_api_gateway_deployment.mock", "aws_api_gateway_stage.mock",
        "aws_api_gateway_method_settings.throttle", "aws_wafv2_ip_set.blocked", "aws_wafv2_web_acl.mock",
        "aws_wafv2_web_acl_association.mock", "aws_cloudwatch_log_group.waf",
        "aws_wafv2_web_acl_logging_configuration.mock",
    },
}
DATA = {
    "network": {"aws_ssm_parameter.ubuntu"},
    "a1": {"archive_file.a1", "aws_caller_identity.current", "aws_partition.current", "aws_region.current"},
}
ADDRESS = re.compile(r'module\.(network|a1)\.(data\.)?([a-z0-9_]+\.[a-z0-9_]+)(?:\["([^"\\]+)"\])?')
HOSTS = {"gateway", "monitoring", "soar"}
PRIVATE_HOSTS = HOSTS - {"gateway"}
FUNCTIONS = {"event-processor", "block-ip", "unblock-ip"}
INGRESS = {
    "gateway_bootstrap", "gateway_ssh", "dns_tcp", "dns_udp", "monitoring_ssh", "soar_ssh",
    "grafana", "loki_vpn", "loki_gateway", "loki_soar", "prometheus_vpn", "prometheus_gw",
    "prometheus_soar", "shuffle_ui", "shuffle_grafana", "responder_metrics",
}
INDEXES = {
    **{name: HOSTS for name in ("aws_instance.host", "aws_subnet.host", "aws_route_table.host",
                               "aws_route_table_association.host", "aws_security_group.host")},
    **{name: PRIVATE_HOSTS for name in ("aws_route.private", "aws_route.vpn")},
    **{name: FUNCTIONS for name in ("aws_iam_role.lambda", "aws_iam_role_policy.lambda", "archive_file.a1",
                                   "aws_cloudwatch_log_group.functions", "aws_lambda_function.a1",
                                   "aws_lambda_function_event_invoke_config.a1")},
    "aws_vpc_security_group_ingress_rule.host": INGRESS,
    "aws_vpc_security_group_ingress_rule.nat": {"10.72.10.0/24", "10.72.20.0/24"},
    "aws_vpc_security_group_egress_rule.private": {
        f"{host}-{port}" for host in PRIVATE_HOSTS for port in (80, 443, 3001, 3100, 9090, 9080, 587, 465)
    },
}


def allowed_index(resource, key):
    if resource == "aws_vpc_security_group_ingress_rule.host" and key and key.startswith("wg-"):
        return ipaddress.IPv4Network(key[3:], strict=False).prefixlen >= 24
    return key in INDEXES.get(resource, {None})


def check_resource(item):
    address, change = item["address"], item["change"]
    match = ADDRESS.fullmatch(address)
    mode = item["mode"]
    if not match or mode not in {"managed", "data"} or bool(match[2]) != (mode == "data"):
        raise ValueError(f"Unexpected plan address: {address}")
    allowed = DATA if mode == "data" else MANAGED
    if match[3] not in allowed[match[1]] or not allowed_index(match[3], match[4]):
        raise ValueError(f"Resource is outside the CS2 allowlist: {address}")
    provider = "archive" if match[3].startswith("archive_file.") else "aws"
    if item["provider_name"] != f"registry.terraform.io/hashicorp/{provider}":
        raise ValueError(f"Unexpected provider for {address}")
    valid_actions = (["read"], ["no-op"]) if mode == "data" else (["create"], ["update"], ["no-op"])
    if change["actions"] not in valid_actions or "importing" in change or "previous_address" in item:
        raise ValueError(f"Unexpected change for {address}: {change['actions']}")
    for values in (change.get("before"), change.get("after")):
        if mode == "managed" and values and "tags_all" in values:
            if (values["tags_all"] or {}).get("Project") != CS2:
                raise ValueError(f"Unexpected project ownership: {address}")


def check(plan, account, region):
    variables = plan["variables"]
    if (variables["aws_account_id"]["value"] != account or
            variables["aws_region"]["value"] != region):
        raise ValueError("The plan targets another AWS account or region")
    if not plan.get("complete") or plan.get("errored") or plan.get("action_invocations"):
        raise ValueError("The plan is incomplete, errored, or contains action invocations")
    for item in plan.get("resource_changes", []) + plan.get("resource_drift", []):
        check_resource(item)
    for item in plan.get("resource_changes", []):
        if item["address"].startswith("module.a1.aws_iam_role."):
            if (item["change"].get("after") or {}).get("permissions_boundary") != EXECUTION_BOUNDARY:
                raise ValueError(f"CS2 runtime role is missing the approved boundary: {item['address']}")


def check_state(state):
    if state.get("version") != 4 or not state.get("lineage"):
        raise ValueError("Expected a Terraform v4 state snapshot with a lineage")
    for resource in state["resources"]:
        mode = resource["mode"]
        base = f'{resource["module"]}.'
        if mode == "data":
            base += "data."
        base += f'{resource["type"]}.{resource["name"]}'
        provider = re.fullmatch(r'provider\["([^"]+)"\]', resource["provider"])
        if provider is None:
            raise ValueError(f"Unexpected state provider: {base}")
        for instance in resource["instances"]:
            if instance.get("deposed"):
                raise ValueError(f"Deposed state instance requires review: {base}")
            address = base
            if "index_key" in instance:
                address += f'[{json.dumps(instance["index_key"])}]'
            check_resource({"address": address, "mode": mode, "provider_name": provider[1],
                            "change": {"actions": ["no-op"], "before": instance["attributes"]}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("account")
    parser.add_argument("region")
    parser.add_argument("--state", type=Path)
    args = parser.parse_args()
    try:
        if args.state:
            check_state(json.loads(args.state.read_text(encoding="utf-8-sig")))
        else:
            check(json.load(sys.stdin), args.account, args.region)
    except (KeyError, TypeError, ValueError) as exc:
        raise SystemExit(f"CS2 deployment scope rejected: {exc}") from exc
    print("CS2 deployment scope verified.")


if __name__ == "__main__":
    main()
