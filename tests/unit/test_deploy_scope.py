import copy
import json
from pathlib import Path
import unittest

from unit.test_a1 import load

guard = load("scripts/check-plan.py")
ACCOUNT = "123456789012"
REGION = "eu-central-1"
POLICIES = Path(__file__).resolve().parents[2] / "terraform/policies"


class DeploymentScopeTests(unittest.TestCase):
    def setUp(self):
        self.change = {
            "address": 'module.network.aws_instance.host["gateway"]',
            "mode": "managed", "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": ["create"], "before": None,
                       "after": {"tags_all": {"Project": "innovatech-cs2"}}},
        }
        self.plan = {
            "variables": {"aws_account_id": {"value": ACCOUNT}, "aws_region": {"value": REGION}},
            "complete": True, "errored": False, "resource_changes": [self.change],
        }

    def test_approved_create_and_noop(self):
        guard.check(self.plan, ACCOUNT, REGION)
        self.change["change"]["actions"] = ["no-op"]
        guard.check(self.plan, ACCOUNT, REGION)

    def test_wrong_account_region_and_incomplete_plan(self):
        for account, region in (("999999999999", REGION), (ACCOUNT, "us-east-1")):
            with self.assertRaises(ValueError):
                guard.check(self.plan, account, region)
        self.plan["complete"] = False
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)

    def test_reject_deletion_replacement_import_and_move(self):
        for action in (["delete"], ["create", "delete"], ["delete", "create"], ["forget"]):
            self.change["change"]["actions"] = action
            with self.assertRaises(ValueError):
                guard.check(self.plan, ACCOUNT, REGION)
        self.change["change"]["actions"] = ["create"]
        self.change["change"]["importing"] = {"id": "foreign-id"}
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)
        del self.change["change"]["importing"]
        self.change["previous_address"] = 'module.other.aws_instance.host["gateway"]'
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)

    def test_reject_foreign_address_and_ownership_even_after_retag(self):
        changed = copy.deepcopy(self.change)
        self.plan["resource_drift"] = [changed]
        changed["address"] = "module.network.aws_instance.unapproved"
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)
        changed["address"] = 'module.network.aws_instance.host["another-host"]'
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)
        changed["address"] = self.change["address"]
        changed["change"]["before"] = {"tags_all": {"Project": "other"}}
        with self.assertRaises(ValueError):
            guard.check(self.plan, ACCOUNT, REGION)

    def test_persistent_state_rejected_before_terraform_if_ownership_differs(self):
        state = {"version": 4, "lineage": "sample", "resources": [{
            "module": "module.network", "mode": "managed", "type": "aws_instance", "name": "host",
            "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
            "instances": [{"index_key": "gateway", "attributes": {"tags_all": {"Project": "innovatech-cs2"}}}],
        }]}
        guard.check_state(state)
        state["resources"][0]["instances"][0]["attributes"]["tags_all"]["Project"] = "other"
        with self.assertRaises(ValueError):
            guard.check_state(state)

    def test_requires_expected_execution_boundary_on_planned_roles(self):
        for address in ('module.a1.aws_iam_role.lambda["block-ip"]', "module.a1.aws_iam_role.scheduler"):
            self.change["address"] = address
            for boundary in (None, guard.EXECUTION_BOUNDARY.replace("228755392058", "999999999999")):
                self.change["change"]["after"]["permissions_boundary"] = boundary
                with self.assertRaises(ValueError):
                    guard.check(self.plan, ACCOUNT, REGION)
            self.change["change"]["after"]["permissions_boundary"] = guard.EXECUTION_BOUNDARY
            guard.check(self.plan, ACCOUNT, REGION)

    def test_policy_role_fences(self):
        boundary = json.loads((POLICIES / "execution-boundary.json").read_text())
        deploy = json.loads((POLICIES / "github-deploy.json").read_text())
        self.assertLessEqual(len(json.dumps(deploy, separators=(",", ":"))), 10_240)
        role_prefix = "arn:aws:iam::228755392058:role/innovatech-cs2-"
        roles = {role_prefix + name for name in ("event-processor", "block-ip", "unblock-ip", "scheduler")}
        denied, = (rule for rule in deploy["Statement"] if rule["Action"] == "iam:*")
        self.assertEqual(denied["Effect"], "Deny")
        self.assertEqual(set(denied["NotResource"]), roles)
        for role in roles:
            grants = [rule for rule in deploy["Statement"] if rule["Effect"] == "Allow" and
                      rule["Action"] == "iam:PassRole" and role in (
                          rule["Resource"] if isinstance(rule["Resource"], list) else [rule["Resource"]]
                      )]
            self.assertEqual(len(grants), 1)
            service = "scheduler" if role.endswith("-scheduler") else "lambda"
            self.assertEqual(grants[0]["Condition"], {"StringEquals": {
                "iam:PassedToService": service + ".amazonaws.com"
            }})
        runtime_pass, = (rule for rule in boundary["Statement"] if rule["Action"] == "iam:PassRole")
        self.assertEqual(runtime_pass["Resource"], role_prefix + "scheduler")
