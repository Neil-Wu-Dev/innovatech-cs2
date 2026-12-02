from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


def load(relative_path):
    path = ROOT / relative_path
    spec = spec_from_file_location(path.parent.name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


processor = load("lambda/event-processor/handler.py")
mutator = load("lambda/block-ip/handler.py")
unblock = load("lambda/unblock-ip/handler.py")
ACL = "arn:aws:wafv2:eu-central-1:123456789012:regional/webacl/innovatech-cs2-mock/sample"
FIXTURE = ROOT / "tests/integration/waf-count.json"


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.row = json.loads(FIXTURE.read_text())

    def test_nested_count_and_label(self):
        self.assertEqual(processor.detection(self.row, ACL)["ip"], "192.0.2.44")
        self.row["ruleGroupList"] = []
        self.assertEqual(processor.detection(self.row, ACL)["rules"], ["SQLi_QUERYARGUMENTS"])

    def test_old_count_format(self):
        self.row["labels"] = []
        group = self.row["ruleGroupList"][0]
        group["nonTerminatingMatchingRules"] = []
        group["excludedRules"] = [{"ruleId": "SQLi_BODY", "exclusionType": "EXCLUDED_AS_COUNT"}]
        self.assertEqual(processor.detection(self.row, ACL)["rules"], ["SQLi_BODY"])

    def test_benign_wrong_acl_wrong_rule_and_ipv6(self):
        self.assertIsNone(processor.detection(self.row, "other-acl"))
        for address in ("2001:db8::1", "192.0.2.44/32", "010.0.0.1", 123):
            with self.subTest(address=address):
                self.row["httpRequest"]["clientIp"] = address
                self.assertIsNone(processor.detection(self.row, ACL))
        self.row["httpRequest"]["clientIp"] = "192.0.2.44"
        self.row["ruleGroupList"][0]["ruleGroupId"] = "AWS#Unrelated"
        self.row["labels"] = [{"name": "awswaf:managed:aws:core-rule-set:SQLi_QueryArguments"}]
        self.assertIsNone(processor.detection(self.row, ACL))
        self.row["ruleGroupList"] = []
        self.row["labels"] = []
        self.assertIsNone(processor.detection(self.row, ACL))

    def test_bus_contract_batching_and_failed_entry(self):
        config = {"WEB_ACL_ARN": ACL, "WAF_LOG_GROUP": "waf", "BUS_NAME": "cs2"}
        envelope = {"logGroup": "waf", "messageType": "DATA_MESSAGE",
                    "logEvents": [{"id": str(i), "message": json.dumps(self.row)} for i in range(11)]}
        envelope["logEvents"].append({"id": "malformed", "message": "?"})
        events = Mock()
        events.put_events.side_effect = [
            {"FailedEntryCount": 0, "Entries": [{"EventId": f"event-{i}"} for i in range(10)]},
            {"FailedEntryCount": 0, "Entries": [{"EventId": "event-10"}]},
        ]
        with self.assertLogs(processor.LOG) as logs:
            self.assertEqual(processor.publish(envelope, events, config), 11)
        self.assertIn('{"stage": "event-published", "waf_log_id": "10", "event_id": "event-10"}', logs.output[-1])
        self.assertEqual([len(call.kwargs["Entries"]) for call in events.put_events.call_args_list], [10, 1])
        entry = events.put_events.call_args.kwargs["Entries"][0]
        pattern = json.loads((ROOT / "terraform/modules/a1/sqli-pattern.json").read_text())
        self.assertIn(entry["Source"], pattern["source"])
        self.assertIn(entry["DetailType"], pattern["detail-type"])
        self.assertIn(json.loads(entry["Detail"])["ip_version"], pattern["detail"]["ip_version"])
        events.put_events.side_effect = None
        events.put_events.return_value = {"FailedEntryCount": 1, "Entries": [{} for _ in range(10)]}
        with self.assertRaises(RuntimeError):
            processor.publish(envelope, events, config)


class FakeWaf:
    class exceptions:
        class WAFOptimisticLockException(Exception):
            pass

    def __init__(self):
        self.addresses = []
        self.calls = 0
        self.lock_conflict = False

    def get_ip_set(self, **params):
        return {"IPSet": {"Addresses": self.addresses}, "LockToken": str(self.calls)}

    def update_ip_set(self, *, Addresses, LockToken, **params):
        assert LockToken == str(self.calls)
        self.calls += 1
        if self.lock_conflict:
            self.lock_conflict = False
            self.addresses = ["192.0.2.45/32"]
            raise self.exceptions.WAFOptimisticLockException
        self.addresses = Addresses


class FakeScheduler:
    class exceptions:
        class ResourceNotFoundException(Exception):
            pass

        class ConflictException(Exception):
            pass

    def __init__(self):
        self.schedules = {}
        self.fail = False

    def get_schedule(self, *, Name, **params):
        if Name not in self.schedules:
            raise self.exceptions.ResourceNotFoundException
        return self.schedules[Name]

    def create_schedule(self, *, Name, **params):
        if self.fail:
            raise RuntimeError("Scheduler unavailable")
        self.schedules[Name] = params


class ResponderTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.waf = FakeWaf()
        self.scheduler = FakeScheduler()
        self.responder = mutator.Responder(self.waf, self.scheduler, {
            "IP_SET_NAME": "cs2", "IP_SET_ID": "id", "GROUP_NAME": "cs2",
            "UNBLOCK_ARN": "lambda", "SCHEDULE_ROLE": "role",
        }, lambda: self.now)
        self.detail = {"ip": "192.0.2.44", "ip_version": 4, "detected_at_ms": self.now * 1000}
        self.name = "ip-192-0-2-44"

    def test_block_duplicate_expire_and_replayed_detection(self):
        self.assertEqual(self.responder.block(self.detail), "blocked")
        schedule = self.scheduler.schedules[self.name]
        self.assertEqual(schedule["ActionAfterCompletion"], "DELETE")
        expiry = datetime.fromtimestamp(self.now + 300, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        self.assertEqual(schedule["ScheduleExpression"], f"at({expiry})")
        self.assertEqual(self.responder.block(self.detail), "already-blocked")
        self.assertEqual(self.waf.calls, 1)
        self.assertEqual(self.waf.addresses, ["192.0.2.44/32"])
        self.now += 300
        self.scheduler.schedules.clear()
        payload = json.loads(schedule["Target"]["Input"])
        self.assertEqual(self.responder.dispatch(payload), "unblocked")
        self.assertEqual(self.waf.addresses, [])
        self.assertEqual(self.responder.block(self.detail), "expired-event")

    def test_prior_callback_keeps_new_block(self):
        self.responder.block(self.detail)
        old = json.loads(self.scheduler.schedules.pop(self.name)["Target"]["Input"])
        self.now += 300
        self.responder.expire(old)
        self.detail["detected_at_ms"] = self.now * 1000
        self.responder.block(self.detail)
        self.assertEqual(self.responder.expire(old), "active-lease")
        self.assertEqual(self.waf.addresses, ["192.0.2.44/32"])

    def test_scheduler_failure_creates_no_block(self):
        self.scheduler.fail = True
        with self.assertRaises(RuntimeError):
            self.responder.block(self.detail)
        self.assertFalse(self.waf.addresses)
        self.scheduler.fail = False
        self.assertEqual(self.responder.block(self.detail), "blocked")

    def test_failed_waf_update_can_reuse_original_lease(self):
        with patch.object(self.waf, "update_ip_set", side_effect=RuntimeError("transient")):
            with self.assertRaises(RuntimeError):
                self.responder.block(self.detail)
        original = self.scheduler.schedules[self.name]
        self.now += 20
        self.assertEqual(self.responder.block(self.detail), "blocked")
        self.assertIs(self.scheduler.schedules[self.name], original)

    def test_waf_conflict_keeps_concurrent_change(self):
        self.waf.lock_conflict = True
        with patch.object(mutator.time, "sleep"):
            self.responder.block(self.detail)
        self.assertEqual(self.waf.addresses, ["192.0.2.44/32", "192.0.2.45/32"])

    def test_reconcile_lost_callback(self):
        self.responder.block(self.detail)
        self.assertEqual(self.responder.reconcile(), {"reconciled": 0})
        self.now += 391
        self.assertEqual(self.responder.reconcile(), {"reconciled": 1})
        self.assertFalse(self.waf.addresses)

    def test_unblock_delegates_and_checks_result(self):
        client = Mock()
        client.invoke.return_value = {"StatusCode": 202}
        event = {"operation": "expire", "ip": "192.0.2.44", "expires_at": self.now}
        self.assertTrue(unblock.forward(event, client, "block")["queued"])
        self.assertEqual(json.loads(client.invoke.call_args.kwargs["Payload"]), event)
        client.invoke.return_value = {"StatusCode": 400}
        with self.assertRaises(RuntimeError):
            unblock.forward(event, client, "block")

    def test_expiry_audit_links_delivery_and_records_actual_removal_only(self):
        detection = {"source": "innovatech.cs2.waf", "detail-type": "SQLInjectionDetected",
                     "id": "event-1", "detail": {**self.detail, "log_id": "waf-1"}}
        with self.assertLogs(mutator.LOG) as block_logs:
            self.responder.dispatch(detection)
        schedule = self.scheduler.schedules.pop(self.name)
        payload = json.loads(schedule["Target"]["Input"])
        self.assertTrue(payload["lease_id"])
        self.assertEqual(payload["event_id"], "event-1")
        self.assertEqual(payload["waf_log_id"], "waf-1")
        self.assertIn(payload["lease_id"], block_logs.output[0])

        self.now += 300
        client = Mock()
        client.invoke.return_value = {"StatusCode": 202}
        with self.assertLogs(unblock.LOG) as forwarding_logs:
            unblock.forward(payload, client, "block")
        self.assertIn(payload["lease_id"], forwarding_logs.output[0])
        with patch.object(mutator.time, "sleep"), self.assertLogs(mutator.LOG) as expiry_logs:
            self.responder.expire(payload)
            self.responder.expire(payload)
        self.assertIn('"removed": true', expiry_logs.output[0])
        self.assertIn('"removed": false', expiry_logs.output[1])
