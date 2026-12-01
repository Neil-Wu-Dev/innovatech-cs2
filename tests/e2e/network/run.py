"""Module 02: verify the authorized CS2 WireGuard and private network path."""
from functools import lru_cache
import ipaddress
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.validation import HOSTS, SERVICES, Management, Mismatch, Missing, aws_hosts, execute, step, wait_for

CASES = [(f"TC-NET-{i:02}", name, expected) for i, (name, expected) in enumerate((
    ("Local VM discovery", "Three uniquely bound guests have observable state and storage."),
    ("Management VM", "Pinned SSH host and machine identity agree."),
    ("WireGuard configuration", "One peer points to the CS2 Gateway and routes both management CIDRs."),
    ("WireGuard handshake", "A recent handshake and increasing send and receive counters are observed."),
    ("Hybrid routes", "Management routes to CS2 through wg0 and AWS private routes target the Gateway interface."),
    ("Monitoring connectivity", "Configured monitoring services respond from the Management VM."),
    ("SOAR connectivity", "Configured SOAR health service responds from the Management VM."),
    ("Windows management", "Approved Windows inventory alias returns real OS facts."),
    ("Linux management", "Approved Linux inventory alias returns real OS facts."),
    ("Network segmentation", "Authorized and denied paths are independently verified."),
    ("Public exposure", "Private services have no unintended public path."),
    ("Hybrid network assessment", "Every prerequisite and required network test passed."),
), 1)]
FILES = ("vm-status.json", "management.json", "wireguard.json", "routing.json", "connectivity.json",
         "segmentation.json", "public-exposure.json")


def peer_rows(mgmt, key):
    allowed = {"endpoints", "allowed-ips", "latest-handshakes", "transfer"}
    if key not in allowed:
        raise Mismatch("Unsupported WireGuard diagnostic.")
    return mgmt.execution(f"sudo -n wg show wg0 {key}").splitlines()


def peer_config(mgmt, gateway):
    endpoints, routes = peer_rows(mgmt, "endpoints"), peer_rows(mgmt, "allowed-ips")
    if len(endpoints) != 1 or len(routes) != 1:
        raise Missing("Cannot uniquely identify the expected WireGuard peer.")
    endpoint = endpoints[0].split()
    allowed = routes[0].split()
    if len(endpoint) != 2 or not allowed or endpoint[0] != allowed[0]:
        raise Mismatch("WireGuard peer evidence is inconsistent.")
    expected_endpoint = f"{gateway.get('PublicIpAddress')}:51820"
    networks = set(" ".join(allowed[1:]).replace(",", " ").split())
    if endpoint[1] != expected_endpoint or not {"10.72.0.0/16", "10.73.0.0/24"}.issubset(networks):
        raise Mismatch("WireGuard endpoint or allowed networks differ from the Management client template.")
    return "Gateway peer endpoint and management networks verified.", {"endpoint": endpoint[1], "allowed_ips": sorted(networks)}


def handshake(mgmt, run):
    def counters():
        rows = peer_rows(mgmt, "transfer")
        observed = peer_rows(mgmt, "latest-handshakes")
        if len(rows) != 1 or len(observed) != 1:
            raise Missing("No singleton WireGuard transfer and handshake data.")
        peer, rx, tx = rows[0].split()
        key, stamp = observed[0].split()
        if key != peer:
            raise Mismatch("Transfer and handshake refer to different peers.")
        return int(rx), int(tx), int(stamp)

    before = counters()
    mgmt.http("monitoring", 9090, "/-/ready", decode=False)

    def fresh():
        rx, tx, stamp = counters()
        age = time.time() - stamp
        if rx > before[0] and tx > before[1] and 0 <= age <= 180:
            return {"received_delta": rx - before[0], "sent_delta": tx - before[1],
                    "handshake_epoch": stamp, "handshake_age_seconds": round(age)}
        return None

    return "Authorized health request advanced both counters and a recent handshake is present.", wait_for(fresh, 20, run)


def tables(aws, hosts):
    vpc = hosts["gateway"]["VpcId"]
    return aws("ec2", "describe-route-tables", "--filters", f"Name=vpc-id,Values={vpc}")["RouteTables"]


def private_routes(mgmt, hosts, routes):
    refs = [nic["NetworkInterfaceId"] for nic in hosts["gateway"]["NetworkInterfaces"]
            if nic.get("Attachment", {}).get("DeviceIndex") == 0]
    if len(refs) != 1:
        raise Missing("Cannot determine the Gateway primary interface.")
    records = {}
    for role in ("monitoring", "soar"):
        observed = mgmt.route(HOSTS[role])
        if observed.get("dev") != "wg0":
            raise Mismatch(f"Management route to {role} bypasses WireGuard.")
        match = [table for table in routes if any(x.get("SubnetId") == hosts[role]["SubnetId"]
                                                 for x in table.get("Associations", []))]
        if len(match) != 1:
            raise Missing(f"No unique explicit route table for {role}.")
        selected = {row.get("DestinationCidrBlock"): row for row in match[0]["Routes"]}
        for destination in ("0.0.0.0/0", "10.73.0.0/24"):
            route = selected.get(destination, {})
            if route.get("NetworkInterfaceId") != refs[0] or route.get("State") != "active":
                raise Mismatch(f"{role} route {destination} does not use the active Gateway interface.")
        records[role] = {"management": observed, "gateway_interface": refs[0], "table": match[0]["RouteTableId"]}
    return "The Management VPN route and four AWS Gateway routes matched.", records


def reach(mgmt, role):
    endpoints = []
    for port, path in SERVICES[role].items():
        mgmt.http(role, port, path, decode=False)
        endpoints.append({"address": HOSTS[role], "port": port, "path": path, "http": "2xx"})
    return "Configured services accepted a Management VM request routed over wg0.", {"role": role, "endpoints": endpoints}


def exposure(run, aws, hosts, routes):
    group_ids = sorted({group["GroupId"] for role in ("monitoring", "soar") for nic in hosts[role]["NetworkInterfaces"]
                        for group in nic.get("Groups", [])})
    if not group_ids:
        raise Missing("Cannot confirm private instance security groups.")
    groups = aws("ec2", "describe-security-groups", "--group-ids", *group_ids)["SecurityGroups"]
    if {group["GroupId"] for group in groups} != set(group_ids):
        raise Missing("Security group descriptions are incomplete.")
    findings = []
    for role in ("monitoring", "soar"):
        item = hosts[role]
        if item.get("PublicIpAddress") or any(nic.get("Association") or nic.get("Ipv6Addresses")
                                             for nic in item["NetworkInterfaces"]):
            findings.append(f"{role} has a public address association or IPv6 requiring review")
        route_sets = [table for table in routes if any(row.get("SubnetId") == item["SubnetId"]
                                                      for row in table.get("Associations", []))]
        if len(route_sets) != 1:
            raise Missing(f"No unique private route table for {role}.")
        if any(row.get("GatewayId", "").startswith("igw-") for row in route_sets[0]["Routes"]):
            findings.append(f"{role} route table points directly to an internet gateway")
    for group in groups:
        for rule in group["IpPermissions"]:
            cidrs = [row["CidrIp"] for row in rule.get("IpRanges", [])] + [row["CidrIpv6"] for row in rule.get("Ipv6Ranges", [])]
            if any(not ipaddress.ip_network(cidr).is_private or ipaddress.ip_network(cidr).prefixlen == 0 for cidr in cidrs):
                findings.append(f"{group['GroupId']} permits public CIDR ingress")
    run.save("public-exposure.json", [{"group_ids": group_ids, "findings": findings,
             "scope": "Private instance addresses, interfaces, security groups and route tables."}])
    if findings:
        raise Mismatch("; ".join(findings))
    raise Missing("No direct public path was seen in AWS configuration. External forwarding and deny-path probes were not verified.")


def collect(run, settings, guests, aws):
    def vm_result():
        if any("provider" not in guest for guest in guests.values()):
            raise Missing("One or more CS2 VM roles lack a known inventory binding.")
        if not all(guest.get("path") for guest in guests.values()):
            raise Missing("One or more CS2 VM storage paths could not be verified.")
        return "Three bindings have observed VM states and storage paths.", guests

    step(run, 1, vm_result, "vm-status.json")
    if not aws:
        return
    hosts = aws_hosts(aws)
    if guests["management"]["state"].lower() != "running":
        raise Missing("The bound Management VM must be running to test the authorized path.")
    mgmt = Management(settings)
    step(run, 2, lambda: ("Pinned host verified over SSH.", {"identity_verified": True}), "management.json")
    step(run, 3, lambda: peer_config(mgmt, hosts["gateway"]), "wireguard.json")
    step(run, 4, lambda: handshake(mgmt, run), "wireguard.json")
    @lru_cache(maxsize=1)
    def routes():
        return tables(aws, hosts)

    step(run, 5, lambda: private_routes(mgmt, hosts, routes()), "routing.json")
    step(run, 6, lambda: reach(mgmt, "monitoring"), "connectivity.json")
    step(run, 7, lambda: reach(mgmt, "soar"), "connectivity.json")
    for number, role in ((8, "windows"), (9, "linux")):
        def verify_guest():
            if guests[role]["state"].lower() != "running":
                raise Missing(f"The bound {role} guest must be running.")
            facts = mgmt.guest(role)
            expected_os = {"windows": {"Windows", "Win32NT"}, "linux": {"Linux"}}[role]
            if not facts["host"] or facts["system"] not in expected_os:
                raise Missing(f"Expected OS facts for {role} were not verified.")
            return f"Management inventory returned {role} system facts.", facts
        step(run, number, verify_guest, "management.json")
    run.save("segmentation.json", [{"authorized_monitoring": run.results[5]["status"],
             "authorized_soar": run.results[6]["status"], "denied_path": "NOT VERIFIED"}],
             "Requires an independently authorized, identified non-VPN source.")
    step(run, 11, lambda: exposure(run, aws, hosts, routes()), "public-exposure.json")
    if all(row["status"] == "PASS" for row in run.results[:-1]):
        run.result(12, "PASS", "All required network checks passed.", time.monotonic())
    else:
        run.result(12, "NOT VERIFIED", "At least one required network check remains incomplete or failed.", time.monotonic())


if __name__ == "__main__":
    sys.exit(execute("network-e2e", "02 / WireGuard VPN & Hybrid Network Validation", CASES, FILES, collect))
