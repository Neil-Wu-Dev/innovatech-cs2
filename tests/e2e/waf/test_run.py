"""Local regression tests with no real AWS or HTTP calls."""
import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import run


ACL = f"arn:aws:wafv2:{run.REGION}:{run.ACCOUNT}:regional/webacl/innovatech-cs2-mock/" + "a" * 36


class EvidenceTests(unittest.TestCase):
    def test_credentials_parse_one_paste_without_executing_input(self):
        blob = '$Env:AWS_SESSION_TOKEN="session+/="\r\n$env:aws_access_key_id="fixture"\r\n$Env:AWS_SECRET_ACCESS_KEY = "secret"'
        self.assertEqual(run.read_credentials(io.StringIO(blob)), {
            "AWS_ACCESS_KEY_ID": "fixture",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "AWS_SESSION_TOKEN": "session+/=",
        })
        malicious = blob.replace('"secret"', '"secret"; Invoke-Expression "anything"')
        with self.assertRaises(ValueError):
            run.read_credentials(io.StringIO(malicious))
        with self.assertRaises(ValueError):
            run.read_credentials(io.StringIO(blob.replace("AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")))

    def test_long_credentials_with_crlf_lf_and_terminal_wrapping(self):
        token = "Fixture+/=_.%~-" * 2048
        access = '$Env:AWS_ACCESS_KEY_ID="fixture-access";'
        secret = "$Env:AWS_SECRET_ACCESS_KEY='fixture-secret' ;"
        for newline in ("\r\n", "\n"):
            for wrap in (False, True):
                with self.subTest(newline=repr(newline), wrap=wrap):
                    token_parts = textwrap.wrap(token, width=67) if wrap else [token]
                    assignment = '$Env:AWS_SESSION_TOKEN="' + (newline + "  ").join(token_parts) + '";'
                    # Putting the token in the middle proves its continuation cannot consume
                    # the secret key or make authentication start before that key arrives.
                    blob = newline.join(["", "  \ufeff" + access + " \t", "", "  " + assignment, " ", "  " + secret + " "])
                    self.assertEqual(run.read_credentials(io.StringIO(blob)), {
                        "AWS_ACCESS_KEY_ID": "fixture-access",
                        "AWS_SECRET_ACCESS_KEY": "fixture-secret",
                        "AWS_SESSION_TOKEN": token,
                    })

    def test_wrapped_block_is_collected_before_mocked_sts(self):
        blob = '\r\n  $Env:AWS_SESSION_TOKEN="long+/\r\n\r\n  -continued=";\r\n' \
               '  $Env:AWS_ACCESS_KEY_ID="fixture-access";\r\n  $Env:AWS_SECRET_ACCESS_KEY="fixture-secret";\r\n'
        stream = io.StringIO(blob)
        with (
            patch.object(run.sys, "stdin", stream),
            patch.object(run, "Aws") as aws,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            def after_paste(credentials):
                self.assertEqual(stream.tell(), len(blob))
                self.assertEqual(credentials["AWS_SESSION_TOKEN"], "long+/-continued=")
                return unittest.mock.Mock(return_value={"Account": run.ACCOUNT})

            aws.side_effect = after_paste
            client = run.authenticate()
            client.assert_called_once_with("sts", "get-caller-identity")
            aws.assert_called_once()
            self.assertNotIn("Paste a new block", output.getvalue())
            self.assertNotIn("fixture-secret", output.getvalue())

    def test_incomplete_wrapped_token_never_reaches_authentication(self):
        blob = '$Env:AWS_ACCESS_KEY_ID="fixture"\n$Env:AWS_SECRET_ACCESS_KEY="secret"\n$Env:AWS_SESSION_TOKEN="unfinished\nmore-token'
        with (
            patch.object(run.sys, "stdin", io.StringIO(blob)),
            patch.object(run, "Aws") as aws,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(run.EvidenceError, "input ended"):
                run.authenticate()
            aws.assert_not_called()

    def test_eof_never_falls_back_to_parent_credentials(self):
        inherited = {key: "fixture" for key in run.TEMP_CREDENTIALS}
        with (
            patch.dict(os.environ, inherited),
            patch.object(run.sys, "stdin", io.StringIO("")),
            patch.object(run, "Aws") as aws,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(run.EvidenceError, "input ended"):
                run.authenticate()
            aws.assert_not_called()

    def test_authentication_retries_bad_format_expired_and_foreign_account(self):
        def block(prefix):
            return "".join(f'$Env:{key}="{prefix}-{index}"\n' for index, key in enumerate(run.TEMP_CREDENTIALS))

        stdin = io.StringIO("bad\nvalue\nblock\n" + block("expired") + block("foreign") + block("valid"))
        with (
            patch.object(run.sys, "stdin", stdin),
            patch.object(run, "Aws") as aws,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            expired = unittest.mock.Mock(side_effect=run.AwsRequestError("sts get-caller-identity", "ExpiredToken"))
            foreign = unittest.mock.Mock(return_value={"Account": "123456789012"})
            valid = unittest.mock.Mock(return_value={"Account": run.ACCOUNT})
            aws.side_effect = [expired, foreign, valid]
            self.assertIs(run.authenticate(), valid)
            for identity in (expired, foreign, valid):
                identity.assert_called_once_with("sts", "get-caller-identity")
            self.assertEqual(aws.call_count, 3)
            self.assertEqual(aws.call_args.args[0]["AWS_SESSION_TOKEN"], "valid-2")
            self.assertIn("ExpiredToken", output.getvalue())
            self.assertIn("outside CS2 Sandbox", output.getvalue())
            for prefix in ("expired", "foreign", "valid"):
                self.assertNotIn(f"{prefix}-2", output.getvalue())

    def test_aws_subprocess_has_no_profile_or_external_credential_providers(self):
        supplied = {key: f"fixture-{index}" for index, key in enumerate(run.TEMP_CREDENTIALS)}
        inherited = {key: "old-fixture" for key in run.TEMP_CREDENTIALS}
        inherited.update(AWS_PROFILE="fallback", AWS_ROLE_ARN="fixture-role", AWS_REGION="us-east-1",
                         AWS_CONTAINER_CREDENTIALS_FULL_URI="https://example.test", AWS_ENDPOINT_URL="https://example.test",
                         USERPROFILE=r"C:\Users\fixture", HOMEDRIVE="C:", HOMEPATH=r"\Users\fixture")
        with (
            patch.dict(os.environ, inherited, clear=True),
            patch.object(shutil, "which", return_value="fixture-aws"),
            patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="{}")) as call,
        ):
            run.Aws(supplied)("sts", "get-caller-identity")
            command = call.call_args.args[0]
            environ = call.call_args.kwargs["env"]
            self.assertNotIn("--profile", command)
            self.assertEqual(command[command.index("--region") + 1], run.REGION)
            self.assertEqual(environ["AWS_STS_REGIONAL_ENDPOINTS"], "regional")
            for key in run.TEMP_CREDENTIALS:
                self.assertEqual(environ[key], supplied[key])
                self.assertNotIn(supplied[key], command)
                self.assertEqual(os.environ[key], "old-fixture")
            for key in ("AWS_PROFILE", "AWS_ROLE_ARN", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_ENDPOINT_URL", "AWS_REGION"):
                self.assertNotIn(key, environ)
            self.assertEqual(environ["AWS_CONFIG_FILE"], os.devnull)
            self.assertEqual(environ["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)
            self.assertEqual(environ["USERPROFILE"], inherited["USERPROFILE"])
            self.assertEqual(environ["HOMEDRIVE"], inherited["HOMEDRIVE"])
            self.assertEqual(environ["HOMEPATH"], inherited["HOMEPATH"])
            self.assertEqual(environ["AWS_CLI_TELEMETRY_DISABLED"], "true")

    def test_cli_errors_distinguish_startup_service_and_connection_failures(self):
        examples = (
            (1, "RuntimeError: Could not determine home directory.", None, "Windows user home directory"),
            (254, "aws: [ERROR]: An error occurred (ExpiredToken)", "ExpiredToken", None),
            (255, 'Could not connect to the endpoint URL: "https://sts.eu-west-1.amazonaws.com/"', None,
             "AWS endpoint connection failed"),
            (1, "aws: [ERROR]: custom startup error fixture-secret", None, "custom startup error [redacted]"),
        )
        for returncode, stderr, expected_code, expected_detail in examples:
            with self.subTest(stderr=stderr):
                code, detail = run.aws_cli_diagnostic(returncode, stderr, ("fixture-secret",))
                self.assertEqual(code, expected_code)
                if expected_detail:
                    self.assertIn(expected_detail, detail)
                else:
                    self.assertIsNone(detail)

    def test_artifacts_are_unique_and_incomplete_run_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = run.Run(root)
            self.assertNotEqual(first.path, run.Run(root).path)
            self.assertEqual(root / "test-artifacts" / "waf-e2e", first.path.parent)
            first.error = "Unable to collect <evidence>."
            with contextlib.redirect_stdout(io.StringIO()) as capture:
                self.assertEqual(first.finish(), 1)
            self.assertIn(str(first.path / "report.html"), capture.getvalue())
            self.assertIn("Unable to collect &lt;evidence&gt;", (first.path / "report.html").read_text(encoding="utf-8"))
            self.assertEqual(set(run.FILES) | {"results.json", "report.html", "summary.md", "execution.log"},
                             {file.name for file in first.path.iterdir()})
            evidence = json.loads((first.path / "waf-events.json").read_text())
            self.assertEqual(evidence["status"], "NOT VERIFIED")

    def test_discovery_rejects_ambiguous_api(self):
        api = {"id": "test", "name": "innovatech-cs2-mock", "tags": {"Project": "innovatech-cs2"},
               "endpointConfiguration": {"types": ["REGIONAL"]}}
        with self.assertRaisesRegex(run.EvidenceError, "uniquely"):
            run.discover(lambda *args: {"items": [api, api]})

    def test_aws_discovery_checks_live_api_stage_and_web_acl(self):
        api = {"id": "example", "name": "innovatech-cs2-mock", "tags": {"Project": "innovatech-cs2"},
               "endpointConfiguration": {"types": ["REGIONAL"]}}
        stage = {"stageName": "cs2", "tags": {"Project": "innovatech-cs2"}}
        responses = {
            "get-rest-apis": {"items": [api]},
            "get-stage": stage, "get-web-acl-for-resource": {"WebACL": {"ARN": ACL}},
        }
        endpoint = f"https://example.execute-api.{run.REGION}.amazonaws.com/cs2"
        def aws(*args):
            return responses[args[1]]

        self.assertEqual(run.discover(aws), (endpoint + "/", {"ARN": ACL}))
        stage["tags"]["Project"] = "foreign-project"
        with self.assertRaisesRegex(run.EvidenceError, "Stage"):
            run.discover(aws)
        stage["tags"]["Project"] = "innovatech-cs2"
        responses["get-web-acl-for-resource"]["WebACL"]["ARN"] = ACL.replace(run.ACCOUNT, "000000000000")
        with self.assertRaisesRegex(run.EvidenceError, "WebACL"):
            run.discover(aws)

    def test_state_discovery_checks_live_api_and_stage(self):
        api = {"id": "example", "name": "innovatech-cs2-mock", "tags": {"Project": "innovatech-cs2"},
               "endpointConfiguration": {"types": ["REGIONAL"]}}
        stage = {"stageName": "cs2", "tags": {"Project": "innovatech-cs2"}}
        responses = {
            "get-rest-api": api,
            "get-stage": stage, "get-web-acl-for-resource": {"WebACL": {"ARN": ACL}},
        }
        endpoint = f"https://example.execute-api.{run.REGION}.amazonaws.com/cs2"
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "fixture.json"
            state.write_text(json.dumps({"outputs": {"test_api_url": {"value": endpoint}}}))
            self.assertEqual(run.discover(lambda *args: responses[args[1]], state)[0], endpoint + "/")
            stage["tags"]["Project"] = "foreign-project"
            with self.assertRaisesRegex(run.EvidenceError, "Stage"):
                run.discover(lambda *args: responses[args[1]], state)

    def test_waf_evidence_requires_exact_id_acl_window_and_excludes_secrets(self):
        at = datetime(2026, 12, 1, tzinfo=timezone.utc)
        stamp = int(at.timestamp() * 1000)
        event = {"timestamp": stamp, "webaclId": ACL, "action": "ALLOW",
                 "labels": [{"name": "awswaf:managed:aws:sql-database:SQLi_QueryArguments"}],
                 "httpRequest": {"requestId": "request-1", "clientIp": "192.0.2.1",
                                 "headers": [{"name": "Authorization", "value": "secret-fixture"}]}}
        events = [{"message": json.dumps(row), "eventId": str(index)} for index, row in enumerate(
            [dict(event, webaclId="foreign"), dict(event, timestamp=stamp - 1), event])]
        result = list(run.waf_records(lambda *args: {"events": events}, ACL, "request-1", at, at))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["sqli_rules"], ["SQLi_QUERYARGUMENTS"])
        self.assertNotIn("secret-fixture", json.dumps(result))

    def test_denied_collection_preserves_benign_http_evidence(self):
        def denied(*args):
            raise run.EvidenceError("AccessDeniedException")

        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            collector = run.Run(Path(directory))
            args = SimpleNamespace(request_id="fixture", start=run.now(), end=run.now())
            with (
                patch.object(run, "discover", return_value=("https://example.test", {"ARN": ACL})),
                patch.object(run, "probe", return_value={"status": 200, "identity_matched": True}),
            ):
                run.collect(collector, args, denied)
            self.assertEqual(collector.results[0]["status"], "PASS")
            self.assertEqual(collector.results[2]["status"], "NOT VERIFIED")
            self.assertEqual(collector.evidence["http-responses.json"]["records"][0]["status"], 200)
            self.assertEqual(collector.finish(), 1)

    def test_live_observation_distinguishes_count_block_and_service_recovery(self):
        stamp = datetime(2026, 12, 1, tzinfo=timezone.utc)
        ip = "192.0.2.1"
        origin = {"client_ip": ip, "source_type": "APIGW", "source_id": "cs2-stage",
                  "request_id": "baseline", "observed_utc": stamp.isoformat(), "action": "ALLOW"}
        incident = dict(origin, request_id="recorded-detection", log_event_id="waf-event-1",
                        sqli_rules=["SQLi_QUERYARGUMENTS"])
        block = dict(origin, action="BLOCK", terminating_rule="TemporaryIPv4Block")
        recovery = dict(origin, request_id="recovery")
        ipset_arn = f"arn:aws:wafv2:{run.REGION}:{run.ACCOUNT}:regional/ipset/{run.PREFIX}-blocked-ipv4/" + "a" * 36
        acl = {"ARN": ACL, "Rules": [{"Name": "TemporaryIPv4Block",
              "Statement": {"IPSetReferenceStatement": {"ARN": ipset_arn}}}]}
        expiry = stamp + timedelta(seconds=300)
        lease = {"State": "ENABLED", "ActionAfterCompletion": "DELETE", "FlexibleTimeWindow": {"Mode": "OFF"},
                 "ScheduleExpression": expiry.strftime("at(%Y-%m-%dT%H:%M:%S)"), "ScheduleExpressionTimezone": "UTC",
                 "Target": {"Arn": f"arn:aws:lambda:{run.REGION}:{run.ACCOUNT}:function:{run.PREFIX}-unblock-ip",
                            "RoleArn": f"arn:aws:iam::{run.ACCOUNT}:role/{run.PREFIX}-scheduler",
                            "Input": json.dumps({"operation": "expire", "ip": ip, "expires_at": int(expiry.timestamp())})}}
        addresses = iter([[], [f"{ip}/32"], []])
        schedules = iter([None, lease])
        healthy = {"status": 200, "identity_matched": True}

        def fake_aws(*args):
            self.assertEqual(args[:2], ("wafv2", "get-ip-set"))
            return {"IPSet": {"ARN": ipset_arn, "IPAddressVersion": "IPV4", "Addresses": next(addresses)}}

        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            collector = run.Run(Path(directory))
            with (
                patch.object(run, "now", return_value=stamp),
                patch.object(run, "live_probe", side_effect=[
                    (healthy, origin), (healthy, origin), ({"status": 403}, block), (healthy, recovery),
                ]),
                patch.object(run.time, "sleep"),
                patch.object(run, "waf_records", return_value=[incident]),
                patch.object(run, "read_lease", side_effect=schedules),
                patch.object(run, "collect_context"),
                patch.object(run, "review_audit"),
            ):
                run.observe(collector, fake_aws, "https://example.test", acl, 5)
            summary = {row["id"]: row["status"] for row in collector.results}
            for key in ("TC-01", "TC-02", "TC-03", "TC-06", "TC-08", "TC-10"):
                self.assertEqual(summary[key], "PASS")
            for key in ("TC-04", "TC-05", "TC-09"):
                self.assertEqual(summary[key], "NOT VERIFIED")
            self.assertEqual(summary["TC-07"], "SKIPPED")
            self.assertEqual([row["present"] for row in collector.evidence["ipset-transitions.json"]["records"]],
                             [False, True, False])
            self.assertFalse(run.same_source(origin, dict(recovery, client_ip="192.0.2.2")))
            self.assertEqual(collector.finish(), 1)

    def test_only_tc07_is_skipped_and_other_verdicts_still_control_overall(self):
        examples = (
            ("PASS", "PASS", 9, 0, 0, 0),
            ("FAIL", "FAIL", 8, 1, 0, 1),
            ("NOT VERIFIED", "NOT VERIFIED", 8, 0, 1, 1),
        )
        for last_status, overall, passed, failed, unverified, code in examples:
            with self.subTest(last_status=last_status), tempfile.TemporaryDirectory() as directory:
                terminal = io.StringIO()
                with contextlib.redirect_stdout(terminal):
                    collector = run.Run(Path(directory))
                    for number in range(1, 11):
                        if number != 7:
                            collector.result(number, last_status if number == 10 else "PASS",
                                             "Offline fixture verdict.", run.time.monotonic())
                    self.assertEqual(collector.finish(), code)
                result = json.loads((collector.path / "results.json").read_text(encoding="utf-8"))
                report = (collector.path / "report.html").read_text(encoding="utf-8")
                summary = (collector.path / "summary.md").read_text(encoding="utf-8")
                self.assertEqual((result["overall"], result["passed"], result["skipped"], result["failed"],
                                  result["not_verified"]), (overall, passed, 1, failed, unverified))
                self.assertEqual([row["id"] for row in result["tests"] if row["status"] == "SKIPPED"], ["TC-07"])
                self.assertIn("AWS Sandbox IAM restrictions", result["tests"][6]["actual"])
                self.assertIn('<tr class="skipped"><td>TC-07</td>', report)
                self.assertIn("TC-07 SKIPPED", summary)
                self.assertIn("TC-07 SKIPPED", terminal.getvalue())

    def test_tc07_remains_skipped_when_no_incident_is_observed(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            collector = run.Run(Path(directory))
            with patch.object(run, "live_probe", return_value=({"status": 503, "identity_matched": False}, None)):
                run.observe(collector, lambda *args: {}, "https://example.test", {"ARN": ACL}, 5)
            self.assertEqual(collector.results[6]["status"], "SKIPPED")
            self.assertEqual(collector.results[9]["status"], "NOT VERIFIED")
            self.assertEqual(collector.finish(), 1)

    def test_audit_history_requires_exact_event_lease_and_removal(self):
        instant = run.now()
        incident = {"log_event_id": "waf-1", "sqli_rules": ["fixture"]}
        shared = {"waf_log_id": "waf-1", "event_id": "event-1"}
        lease = dict(shared, lease_id="lease-1", expires_at=100, schedule_name="fixture-schedule")
        records = {
            "event-processor": [dict(shared, stage="event-published")],
            "block-ip": [dict(shared, stage="event-handled", outcome="blocked"),
                         dict(lease, stage="ip-blocked", lease_event_id="event-1", lease_waf_log_id="waf-1"),
                         dict(lease, stage="ip-expired", removed=True)],
            "unblock-ip": [dict(lease, stage="expiry-forwarded")],
        }

        def fake_aws(*args):
            component = args[3].removeprefix("/aws/lambda/innovatech-cs2-")
            return {"events": [{"message": "CS2_AUDIT " + json.dumps(row), "timestamp": 1000}
                               for row in records[component]]}

        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            collector = run.Run(Path(directory))
            full_audit = run.read_audit(fake_aws, "waf-1", instant, instant)
            with (
                patch.object(run, "read_audit", side_effect=[([], []), full_audit]) as audit,
                patch.object(run.time, "sleep"),
            ):
                run.review_audit(collector, fake_aws, incident, instant, instant, removed=True)
            self.assertEqual(audit.call_count, 2)
            self.assertEqual([collector.results[i - 1]["status"] for i in (4, 5, 9)], ["PASS"] * 3)
            records["unblock-ip"][0]["lease_id"] = "different"
            run.review_audit(collector, fake_aws, incident, instant, instant)
            self.assertEqual(collector.results[8]["status"], "NOT VERIFIED")
            records["block-ip"][0]["event_id"] = "different"
            run.review_audit(collector, fake_aws, incident, instant, instant)
            self.assertEqual(collector.results[4]["status"], "NOT VERIFIED")

    def test_recovery_retries_and_checks_actual_same_source_allow(self):
        origin = {"client_ip": "192.0.2.1", "source_type": "APIGW", "source_id": "cs2"}
        healthy = {"status": 200, "identity_matched": True}
        with (
            patch.object(run, "live_probe", side_effect=[
                ({"status": 403}, dict(origin, action="BLOCK")),
                (healthy, dict(origin, client_ip="192.0.2.2", action="ALLOW")),
                (healthy, dict(origin, action="ALLOW")),
            ]) as probe,
            patch.object(run.time, "sleep") as pause,
        ):
            self.assertTrue(run.verify_recovered_health(None, None, "https://example.test", None, origin))
        self.assertEqual(probe.call_count, 3)
        self.assertEqual([call.args[0] for call in pause.call_args_list], [2, 4])


if __name__ == "__main__":
    unittest.main()
