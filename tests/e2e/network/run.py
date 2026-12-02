"""Module 02: verify the authorized CS2 WireGuard and private network path."""
import errno
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.validation import CLIENT_IPS, HOSTS, SERVICES, Management, Mismatch, Missing, aws_hosts, execute, step, wait_for
from common.auth import EvidenceError
from common.vm import command, executable

CASES = [(f"TC-NET-{i:02}", name, expected) for i, (name, expected) in enumerate((
    ("Local VM discovery", "Three uniquely bound guests have observable state and storage."),
    ("Management VM", "Pinned SSH host and machine identity agree and identify the Ubuntu controller."),
    ("WireGuard configuration", "One peer points to the CS2 Gateway and routes both management CIDRs."),
    ("WireGuard handshake", "A recent handshake and increasing send and receive counters are observed."),
    ("Hybrid routes", "Management routes to CS2 through wg0 and AWS private routes target the Gateway interface."),
    ("Monitoring connectivity", "Configured monitoring services respond from the Management VM."),
    ("SOAR connectivity", "Configured SOAR health service responds from the Management VM."),
    ("Client 1 management", "Ansible over the Management WireGuard path verifies the bound Ubuntu client."),
    ("Client 2 management", "Ansible over the Management WireGuard path verifies the bound Ubuntu client."),
    ("Network segmentation", "Authorized and denied paths are independently verified."),
    ("Public exposure", "Private services have no unintended public path."),
    ("Hybrid network assessment", "Every prerequisite and required network test passed."),
), 1)]
FILES = ("vm-status.json", "management.json", "wireguard.json", "routing.json", "connectivity.json",
         "segmentation.json", "public-exposure.json", "aws-network.json")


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


def aws_private_routes(hosts, routes):
    refs = [nic["NetworkInterfaceId"] for nic in hosts["gateway"]["NetworkInterfaces"]
            if nic.get("Attachment", {}).get("DeviceIndex") == 0]
    if len(refs) != 1:
        raise Missing("Cannot determine the Gateway primary interface.")
    records = {}
    for role in ("monitoring", "soar"):
        match = [table for table in routes if any(x.get("SubnetId") == hosts[role]["SubnetId"]
                                                 for x in table.get("Associations", []))]
        if len(match) != 1:
            raise Missing(f"No unique explicit route table for {role}.")
        selected = {row.get("DestinationCidrBlock"): row for row in match[0]["Routes"]}
        for destination in ("0.0.0.0/0", "10.73.0.0/24"):
            route = selected.get(destination, {})
            if route.get("NetworkInterfaceId") != refs[0] or route.get("State") != "active":
                raise Mismatch(f"{role} route {destination} does not use the active Gateway interface.")
        records[role] = {"gateway_interface": refs[0], "table": match[0]["RouteTableId"],
                         "destinations": ["0.0.0.0/0", "10.73.0.0/24"]}
    return records


def private_routes(mgmt, hosts, routes):
    records = aws_private_routes(hosts, routes)
    for role, record in records.items():
        observed = mgmt.route(HOSTS[role])
        if observed.get("dev") != "wg0":
            raise Mismatch(f"Management route to {role} bypasses WireGuard.")
        record["management"] = observed
    return "The Management VPN route and four AWS Gateway routes matched.", records


def reach(mgmt, role):
    endpoints = []
    for port, path in SERVICES[role].items():
        mgmt.http(role, port, path, decode=False)
        endpoints.append({"address": HOSTS[role], "port": port, "path": path, "http": "2xx"})
    return "Configured services accepted a Management VM request routed over wg0.", {"role": role, "endpoints": endpoints}


def public_check(gateway):
    address = ipaddress.IPv4Address(gateway.get("PublicIpAddress"))
    if not address.is_global or not any(
        nic.get("Association", {}).get("PublicIp") == str(address) for nic in gateway["NetworkInterfaces"]
    ):
        raise Missing("Cannot verify the exact CS2 Gateway public interface.")
    powershell = executable("powershell.exe")
    if not powershell:
        raise Missing("A Windows host with an identifiable physical egress interface is required.")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$candidate = @(Find-NetRoute -RemoteIPAddress '{address}'); "
        "$physical = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up'); "
        "$route = @($candidate | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' "
        "-and $_.InterfaceIndex -in $physical.InterfaceIndex }); "
        "$source = @($candidate | Where-Object { $_.IPAddress -and $_.InterfaceIndex -in $route.InterfaceIndex }); "
        "if ($route.Count -ne 1 -or $source.Count -ne 1) { throw 'No unique physical default route' }; "
        "[pscustomobject]@{ip=$source[0].IPAddress; interface=$route[0].InterfaceIndex} | ConvertTo-Json -Compress"
    )
    try:
        source = json.loads(command(powershell, "-NoProfile", "-NonInteractive", "-Command", script))
        local_ip = str(ipaddress.IPv4Address(source["ip"]))
    except (EvidenceError, KeyError, ValueError) as exc:
        raise Missing("Could not verify an independent physical egress route to the Gateway.") from exc

    def connect(port):
        try:
            with socket.create_connection((str(address), port), timeout=3, source_address=(local_ip, 0)):
                return "connected"
        except TimeoutError:
            return "timed out"
        except ConnectionRefusedError:
            return "refused"
        except OSError as exc:
            if exc.errno not in {errno.ETIMEDOUT, errno.ECONNREFUSED}:
                raise Missing("The physical source could not complete its TCP connectivity check.") from exc
            return "refused" if exc.errno == errno.ECONNREFUSED else "timed out"

    if connect(22) != "connected":
        raise Missing("The independent source could not reach the existing Gateway SSH positive control.")
    return {"gateway": str(address), "physical_interface": source["interface"], "positive_control": "Gateway TCP 22",
            "service_ports": {port: connect(port) for paths in SERVICES.values() for port in paths}}


def exposure(run, aws, hosts, routes, public):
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
    if not public:
        raise Missing("No direct public path in AWS configuration; the physical-source checks remain unverified.")
    if "connected" in public["service_ports"].values():
        raise Mismatch("A private service port accepted a TCP connection on the public Gateway.")
    interfaces = aws("ec2", "describe-network-interfaces", "--filters",
                     f"Name=vpc-id,Values={hosts['gateway']['VpcId']}")["NetworkInterfaces"]
    gateway_interfaces = {nic["NetworkInterfaceId"] for nic in hosts["gateway"]["NetworkInterfaces"]}
    if not gateway_interfaces.issubset({nic["NetworkInterfaceId"] for nic in interfaces}):
        raise Missing("The project VPC network-interface inventory is incomplete.")
    if any(nic["NetworkInterfaceId"] not in gateway_interfaces and (
        nic.get("Association", {}).get("PublicIp") or nic.get("Ipv6Addresses") or nic.get("RequesterManaged")
    ) for nic in interfaces):
        raise Missing("Another public, IPv6 or service-managed interface requires separate verification.")
    return "Private addresses, ingress and routes matched; the independent source could not reach private service ports.", public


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
    run.save("aws-network.json", [{"vpc": hosts["gateway"]["VpcId"], "instances": {
        role: {"instance_id": item["InstanceId"], "private_ip": item["PrivateIpAddress"],
               "public_ip_assigned": bool(item.get("PublicIpAddress")), "subnet_id": item["SubnetId"]}
        for role, item in hosts.items()
    }}])
    routes = None
    try:
        routes = tables(aws, hosts)
        route_evidence = aws_private_routes(hosts, routes)
    except EvidenceError as exc:
        run.log(f"AWS route check incomplete | {exc}", "NOT VERIFIED")
        route_status = ("FAIL" if isinstance(exc, Mismatch) else
                        "NOT VERIFIED" if isinstance(exc, Missing) else "ERROR")
        run.result(5, route_status, str(exc), time.monotonic())
    else:
        run.save("routing.json", [{"aws": route_evidence}],
                 "Four AWS routes verified. Management routing requires a pinned guest.")
    public = None
    try:
        public = public_check(hosts["gateway"])
    except (EvidenceError, ValueError) as exc:
        run.save("segmentation.json", [], str(exc))
    else:
        run.save("segmentation.json", [{"physical_source": public}],
                 "Management-side service checks are required to complete segmentation.")
    if routes is not None:
        step(run, 11, lambda: exposure(run, aws, hosts, routes, public), "public-exposure.json")

    if guests["management"]["state"].lower() != "running":
        reason = "The Management VM must be bound and running to test the authorized path."
        for number in (2, 3, 4, 6, 7, 8, 9, 10, 12):
            run.result(number, "NOT VERIFIED", reason, time.monotonic())
        if run.results[4]["status"] == "NOT VERIFIED":
            run.result(5, "NOT VERIFIED", reason, time.monotonic())
        return
    mgmt = Management(settings)
    def verified_management():
        host, system, release = mgmt.execution(
            """hostname; uname -s; . /etc/os-release; printf '%s %s\n' "$ID" "$VERSION_ID" """
        ).splitlines()
        expected = settings.get("vms", {}).get("management", {}).get("hostname") or "cs2-management"
        if (host, system, release) != (expected, "Linux", "ubuntu 24.04"):
            raise Mismatch("The pinned Management host is not the expected Ubuntu 24.04 controller.")
        return "Pinned Ubuntu Management VM verified over SSH.", {"host": host, "system": system, "release": release}

    step(run, 2, verified_management, "management.json")
    step(run, 3, lambda: peer_config(mgmt, hosts["gateway"]), "wireguard.json")
    step(run, 4, lambda: handshake(mgmt, run), "wireguard.json")
    if routes is not None:
        step(run, 5, lambda: private_routes(mgmt, hosts, routes), "routing.json")
    step(run, 6, lambda: reach(mgmt, "monitoring"), "connectivity.json")
    step(run, 7, lambda: reach(mgmt, "soar"), "connectivity.json")
    for number, role in ((8, "client-1"), (9, "client-2")):
        def verify_guest():
            if guests[role]["state"].lower() != "running":
                raise Missing(f"The bound {role} guest must be running.")
            route = mgmt.route(CLIENT_IPS[role])
            if route.get("dev") != "wg0":
                raise Mismatch(f"Management route to {role} bypasses WireGuard.")
            facts = mgmt.guest(role)
            expected_host = settings.get("vms", {}).get(role, {}).get("hostname") or f"cs2-{role}"
            if (facts["host"] != expected_host or facts["system"] != "Linux"
                    or facts["distribution"] != "Ubuntu" or facts["version"] != "24.04"):
                raise Mismatch(f"Ansible did not identify {role} as the expected Ubuntu 24.04 guest.")
            return f"Management Ansible verified {role} over WireGuard.", {"role": role, "route": route, **facts}
        step(run, number, verify_guest, "management.json")
    def segmentation():
        if not public:
            raise Missing("No verified independent physical-source evidence is available.")
        if "connected" in public["service_ports"].values():
            raise Mismatch("A private service port accepted a connection on the public Gateway.")
        if any(run.results[index]["status"] != "PASS" for index in (5, 6)):
            raise Missing("Monitoring and SOAR must also be reachable through the authorized WireGuard route.")
        return "Authorized service requests passed and the physical source could not access the same ports.", public

    step(run, 10, segmentation, "segmentation.json")
    if all(row["status"] == "PASS" for row in run.results[:-1]):
        run.result(12, "PASS", "All required network checks passed.", time.monotonic())
    else:
        run.result(12, "NOT VERIFIED", "At least one required network check remains incomplete or failed.", time.monotonic())

if __name__ == "__main__":
    sys.exit(execute("network-e2e", "02 / WireGuard VPN & Hybrid Network Validation", CASES, FILES, collect,
                     manage_vms=True))
