"""Offline regressions for shared VM and private service validation."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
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
            self.assertEqual(list(vm.virtualbox("VBoxManage", {})), [self.guest])
        command.assert_called_with("VBoxManage", "showvminfo", self.vm_id, "--machinereadable", environment={})

    def test_restores_only_manifest_guests_and_reuses_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            registry = root / "virtualbox"
            registry.mkdir()
            config = root / "settings.json"
            settings = {"vms": {}, "virtualbox": {"user_home": str(registry)}}
            manifest = {"project": "innovatech-cs2-script2", "vms": {}}
            provider = {"tool": "VBoxManage", "vms": []}
            for index, role in enumerate(vm.ROLES, 1):
                name = f"cs2-{role}"
                vm_id = f"12345678-2222-3333-4444-{index:012d}"
                parent = root / "machines" / name
                parent.mkdir(parents=True)
                path, disk = parent / f"{name}.vbox", parent / f"{name}.vdi"
                path.write_text(f'<VirtualBox><Machine name="{name}" uuid="{{{vm_id}}}"/></VirtualBox>')
                disk.touch()
                settings["vms"][role] = {"id": vm_id, "provider": "virtualbox"}
                manifest["vms"][role] = {"name": name, "uuid": vm_id, "disk": str(disk)}
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            xml = vm.ET.Element("VirtualBox")
            entries = vm.ET.SubElement(vm.ET.SubElement(xml, "Global"), "MachineRegistry")

            def register(tool, operation, path, *, environment):
                self.assertEqual((tool, operation, environment),
                                 ("VBoxManage", "registervm", {"VBOX_USER_HOME": str(registry)}))
                machine = vm.ET.parse(path).find("Machine")
                vm.ET.SubElement(entries, "MachineEntry", uuid=machine.attrib["uuid"], src=path)
                vm.ET.ElementTree(xml).write(registry / "VirtualBox.xml")
                provider["vms"].append({"id": machine.attrib["uuid"].strip("{}"),
                                        "name": machine.attrib["name"], "path": path})

            with patch.object(vm, "command", side_effect=register) as command:
                self.assertEqual(vm.register_bound_virtualbox(settings, config, provider), list(vm.ROLES))
                self.assertEqual(vm.register_bound_virtualbox(settings, config, provider), [])
                (registry / "VirtualBox.xml").unlink()
                with self.assertRaisesRegex(validation.EvidenceError, "differs from the dedicated CS2 registry"):
                    vm.register_bound_virtualbox(settings, config, provider)
                self.assertEqual(command.call_count, 3)

    def test_candidate_detection_and_duplicate_binding(self):
        candidate = vm.selected({}, self.providers, "management")
        self.assertEqual(candidate["state"], "unbound")
        self.assertEqual(candidate["candidates"][0]["id"], self.vm_id)
        self.settings["vms"]["client-1"] = self.binding
        self.assertEqual(vm.selected(self.settings, self.providers, "management")["state"], "ambiguous")

    def test_unavailable_hypervisor_is_distinguished_from_missing_guest(self):
        self.assertEqual(vm.selected(self.settings, {}, "management")["state"], "unavailable")
        self.providers["virtualbox"]["vms"] = []
        self.assertEqual(vm.selected(self.settings, self.providers, "management")["state"], "missing")

    def test_auto_bind_is_persistent_and_never_uses_generic_guest_names(self):
        unscoped = {**self.guest, "name": "Client 1", "id": "other-id"}
        self.providers["virtualbox"]["vms"].append(unscoped)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            updated = vm.auto_bind({}, self.providers, path)
            self.assertEqual(updated["vms"], {"management": self.binding})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), updated)

    def test_one_key_start_refuses_partial_or_unpinned_bindings(self):
        with patch.object(validation, "change") as change:
            with self.assertRaisesRegex(validation.Missing, "client-1, client-2"):
                validation.start_bound_guests(self.settings, {
                    "management": {"provider": "virtualbox"}, "client-1": {}, "client-2": {}
                }, Mock())
            with self.assertRaisesRegex(validation.Missing, "pinned"):
                validation.start_bound_guests(self.settings, {role: self.guest | {"provider": "virtualbox"}
                    for role in vm.ROLES}, Mock())
        change.assert_not_called()

    def test_create_refuses_duplicate_or_unavailable_platform(self):
        with patch.object(vm, "inventory", return_value=self.providers), patch.object(vm, "command") as command:
            with self.assertRaisesRegex(validation.EvidenceError, "duplicate"):
                vm.create_guest({}, Path("unused"), "management", None, None, confirm=True)
            self.providers["virtualbox"] = {"tool": None, "vms": []}
            with self.assertRaisesRegex(validation.EvidenceError, "VirtualBox"):
                vm.create_guest({}, Path("unused"), "client-1", None, None, confirm=True)
        command.assert_not_called()

    def test_create_verifies_media_and_runs_dry_run_before_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            ova, config, storage = root / "approved.ova", root / "settings.json", root / "vms"
            descriptor = b"<Envelope><VirtualSystem /></Envelope>"
            with tarfile.open(ova, "w") as archive:
                entry = tarfile.TarInfo("guest.ovf")
                entry.size = len(descriptor)
                archive.addfile(entry, io.BytesIO(descriptor))
            digest = hashlib.sha256(ova.read_bytes()).hexdigest()
            imported = {**self.guest, "name": "cs2-management", "path":
                        str(storage / "cs2-management" / "cs2-management.vbox")}
            before = {"virtualbox": {"tool": "VBoxManage", "vms": []}}
            after = {"virtualbox": {"tool": "VBoxManage", "vms": [imported]}}
            with patch.object(vm, "VM_ROOT", storage), patch.object(vm, "inventory", side_effect=[before, after]), \
                    patch.object(vm, "command") as command:
                created = vm.create_guest({}, config, "management", ova, digest, confirm=True)
            self.assertEqual(created["id"], self.vm_id)
            self.assertEqual(command.call_args_list[0].args[-1], "--dry-run")
            self.assertEqual(command.call_args_list[1].args[-1], f"--basefolder={storage}")
            self.assertEqual(json.loads(config.read_text(encoding="utf-8"))["vms"]["management"], self.binding)

    def test_lifecycle_requires_confirmation_and_requests_graceful_shutdown(self):
        with patch.object(vm, "inventory", return_value=self.providers), patch.object(vm, "command") as command:
            with self.assertRaisesRegex(validation.EvidenceError, "--execute"):
                vm.change(self.settings, "management", "shutdown")
            command.assert_not_called()
            vm.change(self.settings, "management", "shutdown", confirm=True)
        command.assert_called_once_with("VBoxManage", "controlvm", self.vm_id, "acpipowerbutton", environment={})

    def test_wait_services_uses_only_bound_management_service_paths(self):
        with patch.object(vm, "wait_running") as wait, patch.object(validation, "Management") as management:
            result = vm.wait_ready(self.settings, "management", services=True)
        wait.assert_called_once_with(self.settings, "management", 60)
        observed = {(row["role"], row["port"]) for row in result["services"]}
        self.assertEqual(observed, {("monitoring", 3000), ("monitoring", 3100),
                                    ("monitoring", 9090), ("soar", 3001)})
        self.assertEqual(management.return_value.http.call_count, 4)


class NetworkAndMonitoring(unittest.TestCase):
    def test_public_check_requires_physical_route_before_any_socket(self):
        gateway = {"PublicIpAddress": "8.8.8.8", "NetworkInterfaces": [{"Association": {"PublicIp": "8.8.8.8"}}]}
        with patch.object(network, "executable", return_value="powershell.exe"), patch.object(
            network, "command", side_effect=validation.EvidenceError("fixture route failure")
        ), patch.object(network.socket, "create_connection") as connect:
            with self.assertRaisesRegex(validation.Missing, "physical egress route"):
                network.public_check(gateway)
        connect.assert_not_called()

    def test_public_check_uses_only_the_verified_gateway_and_known_ports(self):
        gateway = {"PublicIpAddress": "8.8.8.8", "NetworkInterfaces": [{"Association": {"PublicIp": "8.8.8.8"}}]}
        with patch.object(network, "executable", return_value="powershell.exe"), patch.object(
            network, "command", return_value='{"ip":"192.168.10.3","interface":5}'
        ), patch.object(network.socket, "create_connection", side_effect=[
            unittest.mock.MagicMock(), TimeoutError(), ConnectionRefusedError(), TimeoutError(), TimeoutError()
        ]) as connect:
            result = network.public_check(gateway)
        self.assertEqual(result["service_ports"][3100], "refused")
        self.assertEqual([call.args[0] for call in connect.call_args_list],
                         [("8.8.8.8", port) for port in (22, 3000, 3100, 9090, 3001)])
        self.assertTrue(all(call.kwargs["source_address"] == ("192.168.10.3", 0) for call in connect.call_args_list))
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
        record = monitor.fresh_metrics(mgmt, run, "client-1", "client-1", grafana=True)
        self.assertEqual(record["instance"], "client-1")
        self.assertIn('node_cpu_seconds_total{job="cs2_alloy",instance="client-1"}',
                      mgmt.http.call_args.args[-1]["query"])
        sample["value"][1] = str(time.time() - 121)
        with self.assertRaises(validation.Missing):
            monitor.fresh_metrics(mgmt, run, "client-1", "client-1", grafana=True)

    def test_alloy_config_digests_are_derived_from_repository(self):
        self.assertEqual(len(monitor.expected_alloy_digests("client-1")), 4)
        self.assertEqual(len(monitor.expected_alloy_digests("client-2")), 4)
        self.assertNotEqual(monitor.expected_alloy_digests("client-1"), monitor.expected_alloy_digests("client-2"))

class ProvisioningContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.e2e.common.vm import ROOT
        spec = importlib.util.spec_from_file_location("cs2_vpn_provisioner", ROOT / "tests/e2e/network/configure-vpn.py")
        cls.provisioner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.provisioner)

    def test_scoped_split_tunnel_templates(self):
        key = "A" * 43 + "="
        for role, address in (("management", "10.73.0.4"), ("client-1", "10.73.0.2"), ("client-2", "10.73.0.3")):
            with self.subTest(role=role):
                content = self.provisioner.render_peer(role, "52.50.215.114", key)
                self.assertIn(f"Address = {address}/32", content)
                self.assertIn("AllowedIPs = 10.72.0.0/16, 10.73.0.0/24", content)
                self.assertNotIn("0.0.0.0/0", content)
                self.assertIn("~cs2.internal", content)
                self.assertEqual(content.count("CS2_LOCAL_PRIVATE_KEY"), 1)

    def test_peer_renderer_rejects_out_of_scope_inputs(self):
        for role, ip, key in (("unknown", "52.50.215.114", "A" * 43 + "="),
                              ("management", "127.0.0.1", "A" * 43 + "="),
                              ("management", "52.50.215.114", "invalid")):
            with self.subTest(role=role, ip=ip), self.assertRaises(ValueError):
                self.provisioner.render_peer(role, ip, key)

    def test_remote_installer_is_valid_python(self):
        import ast
        ast.parse(self.provisioner.INSTALLER)
        self.assertIn("wg-quick", self.provisioner.INSTALLER)
        self.assertIn('"disable"', self.provisioner.INSTALLER)
