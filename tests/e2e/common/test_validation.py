"""Offline regressions for shared VM and private service validation."""
import importlib.util
import time
import unittest
from unittest.mock import Mock, patch

# Test the same import paths used by the independent entry points.
def load_entry(name):
    from tests.e2e.common.vm import ROOT

    spec = importlib.util.spec_from_file_location(name, ROOT / "tests/e2e" / name / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


network = load_entry("network")
monitor = load_entry("monitoring-soar")
from common import validation, vm


class VirtualMachines(unittest.TestCase):
    def setUp(self):
        self.vm_id = "12345678-2222-3333-4444-123456789abc"
        self.guest = {"id": self.vm_id, "name": "CS2 Management", "state": "running",
                      "path": r"D:\guests\management.vbox"}
        self.providers = {"virtualbox": {"tool": "VBoxManage", "vms": [self.guest]}}
        self.binding = {"provider": "virtualbox", "id": self.vm_id}
        self.settings = {"vms": {"management": self.binding}}

    def test_inventory_uses_registered_uuid_and_preserves_storage(self):
        with patch.object(vm, "command", side_effect=[
                f'"CS2 Management" {{{self.vm_id}}}',
                f'VMState="running"\nCfgFile="{self.guest["path"]}"']) as command:
            self.assertEqual(list(vm.virtualbox("VBoxManage")), [self.guest])
        command.assert_called_with("VBoxManage", "showvminfo", self.vm_id, "--machinereadable")

    def test_candidate_detection_and_duplicate_binding(self):
        candidate = vm.selected({}, self.providers, "management")
        self.assertEqual(candidate["state"], "unbound")
        self.assertEqual(candidate["candidates"][0]["id"], self.vm_id)
        self.settings["vms"]["linux"] = self.binding
        self.assertEqual(vm.selected(self.settings, self.providers, "management")["state"], "ambiguous")

    def test_unavailable_hypervisor_is_distinguished_from_missing_guest(self):
        self.assertEqual(vm.selected(self.settings, {}, "management")["state"], "unavailable")
        self.providers["virtualbox"]["vms"] = []
        self.assertEqual(vm.selected(self.settings, self.providers, "management")["state"], "missing")

    def test_lifecycle_requires_confirmation_and_requests_graceful_shutdown(self):
        with patch.object(vm, "inventory", return_value=self.providers), patch.object(vm, "command") as command:
            with self.assertRaisesRegex(validation.EvidenceError, "--execute"):
                vm.change(self.settings, "management", "shutdown")
            command.assert_not_called()
            vm.change(self.settings, "management", "shutdown", confirm=True)
        command.assert_called_once_with("VBoxManage", "controlvm", self.vm_id, "acpipowerbutton")

    def test_wait_services_uses_only_bound_management_service_paths(self):
        with patch.object(vm, "wait_running") as wait, patch.object(validation, "Management") as management:
            result = vm.wait_ready(self.settings, "management", services=True)
        wait.assert_called_once_with(self.settings, "management", 60)
        observed = {(row["role"], row["port"]) for row in result["services"]}
        self.assertEqual(observed, {("monitoring", 3000), ("monitoring", 3100),
                                    ("monitoring", 9090), ("soar", 3001)})
        self.assertEqual(management.return_value.http.call_count, 4)


class NetworkAndMonitoring(unittest.TestCase):
    def test_private_service_requires_wireguard_and_http_success(self):
        management = validation.Management.__new__(validation.Management)
        management.route = Mock(return_value={"dev": "eth0"})
        management.execution = Mock()
        with self.assertRaisesRegex(validation.Mismatch, "WireGuard"):
            management.http("monitoring", 3000, "/api/health")
        management.execution.assert_not_called()

        management.route.return_value = {"dev": "wg0"}
        management.execution.return_value = '{}\n302'
        with self.assertRaisesRegex(validation.Mismatch, "HTTP 2xx"):
            management.http("monitoring", 3000, "/api/health")
        management.execution.return_value = '{"database":"ok"}\n200'
        self.assertEqual(management.http("monitoring", 3000, "/api/health"), {"database": "ok"})
        self.assertIn("10.72.10.10:3000/api/health", management.execution.call_args.args[0])

    def test_all_four_private_routes_must_target_gateway(self):
        hosts = {"gateway": {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-cs2", "Attachment": {"DeviceIndex": 0}}]},
                 "monitoring": {"SubnetId": "subnet-monitoring"}, "soar": {"SubnetId": "subnet-soar"}}
        tables = [
            {"RouteTableId": f"rtb-{role}", "Associations": [{"SubnetId": hosts[role]["SubnetId"]}],
             "Routes": [{"DestinationCidrBlock": destination, "NetworkInterfaceId": "eni-cs2", "State": "active"}
                        for destination in ("0.0.0.0/0", "10.73.0.0/24")]}
            for role in ("monitoring", "soar")
        ]
        mgmt = Mock()
        mgmt.route.return_value = {"dev": "wg0"}
        self.assertEqual(set(network.private_routes(mgmt, hosts, tables)[1]), {"monitoring", "soar"})
        tables[1]["Routes"][1]["NetworkInterfaceId"] = "eni-other"
        with self.assertRaisesRegex(validation.Mismatch, "soar route"):
            network.private_routes(mgmt, hosts, tables)

    def test_aws_host_discovery_uses_scope_and_expected_addresses(self):
        instances = [{"PrivateIpAddress": ip, "VpcId": "vpc-cs2",
                      "Tags": [{"Key": "Name", "Value": f"{validation.PREFIX}-{role}"},
                               {"Key": "Project", "Value": validation.PREFIX}]}
                     for role, ip in validation.HOSTS.items()]
        reservation = {"OwnerId": validation.ACCOUNT, "Instances": instances}
        aws = Mock(return_value={"Reservations": [reservation]})
        self.assertEqual(set(validation.aws_hosts(aws)), set(validation.HOSTS))
        self.assertIn(f"Name=tag:Project,Values={validation.PREFIX}", aws.call_args.args)
        reservation["OwnerId"] = "000000000000"
        with self.assertRaisesRegex(validation.Mismatch, "outside"):
            validation.aws_hosts(aws)

    def test_prometheus_guest_label_and_stale_sample(self):
        mgmt, run = Mock(), Mock()
        sample = {"value": [1, str(time.time() - 3)]}
        mgmt.http.return_value = {"status": "success", "data": {"resultType": "vector", "result": [sample]}}
        record = monitor.fresh_metrics(mgmt, run, "windows", "CS2-WIN", grafana=True)
        self.assertEqual(record["instance"], "CS2-WIN")
        self.assertIn('windows_cpu_time_total{job="cs2_alloy",instance="CS2-WIN"}',
                      mgmt.http.call_args.args[-1]["query"])
        sample["value"][1] = str(time.time() - 121)
        with self.assertRaises(validation.Missing):
            monitor.fresh_metrics(mgmt, run, "windows", "CS2-WIN", grafana=True)

    def test_alloy_config_digests_are_derived_from_repository(self):
        self.assertEqual(len(monitor.expected_alloy_digests("windows")), 2)
        self.assertEqual(len(monitor.expected_alloy_digests("linux")), 4)
        self.assertNotEqual(monitor.expected_alloy_digests("windows"), monitor.expected_alloy_digests("linux"))
