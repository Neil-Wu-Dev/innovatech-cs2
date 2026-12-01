"""Shared terminal reporting and per-run evidence archive."""
from datetime import datetime, timezone
import html
import json
import os
import sys
import time
from uuid import uuid4

from .auth import ACCOUNT, REGION


def now():
    return datetime.now(timezone.utc)


class Run:
    def __init__(self, root, module, title, cases, files=(), limitations=None, scope="", method=""):
        self.title, self.scope, self.method = title, scope, method
        self.started = now()
        self.clock = time.monotonic()
        self.run_id = uuid4().hex
        folder = self.started.strftime("%Y%m%dT%H%M%S.%fZ") + "-" + self.run_id
        self.path = (root / "test-artifacts" / module / folder).resolve()
        self.path.mkdir(parents=True, exist_ok=False)
        self.results = [
            {"id": test_id, "name": name, "expected": expected,
             "status": "NOT VERIFIED", "actual": (limitations or {}).get(index, "No evidence collected."), "duration_seconds": None}
            for index, (test_id, name, expected) in enumerate(cases, 1)
        ]
        self.evidence = {}
        self.context = {"account": ACCOUNT, "region": REGION, "module": module}
        self.error = None
        for name in files:
            self.save(name, [], "Collection did not complete.")

    def log(self, message, status=None):
        line = f"{now().isoformat()} {message}"
        color = {"PASS": "32", "FAIL": "31", "ERROR": "31", "NOT VERIFIED": "33", "SKIPPED": "33"}.get(status)
        if color and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
            print(f"\x1b[{color}m{line}\x1b[0m", flush=True)
        else:
            print(line, flush=True)
        with (self.path / "execution.log").open("a", encoding="utf-8") as file:
            file.write(line + "\n")

    def write_json(self, filename, content):
        temp = self.path / (filename + ".tmp")
        temp.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        temp.replace(self.path / filename)

    def save(self, filename, records, reason=None):
        entry = {"status": "OBSERVED" if records else "NOT VERIFIED", "reason": reason, "records": records}
        self.evidence[filename] = entry
        self.write_json(filename, entry)

    def result(self, number, status, actual, started):
        row = self.results[number - 1]
        row.update(status=status, actual=actual, observed_utc=now().isoformat(),
                   duration_seconds=round(time.monotonic() - started, 3))
        self.log(f"{row['id']} {status} | {row['name']} | Expected: {row['expected']} | Actual: {actual}", status)

    def finish(self):
        passed = sum(row["status"] == "PASS" for row in self.results)
        failed = sum(row["status"] in {"FAIL", "ERROR"} for row in self.results)
        skipped = sum(row["status"] == "SKIPPED" for row in self.results)
        remaining = len(self.results) - passed - failed - skipped
        overall = "FAIL" if failed or self.error else "PASS" if passed and not remaining else "NOT VERIFIED"
        duration = round(time.monotonic() - self.clock, 3)
        result = {
            "run_id": self.run_id, "started_utc": self.started.isoformat(), "overall": overall,
            "duration_seconds": duration, "passed": passed, "skipped": skipped, "failed": failed, "not_verified": remaining,
            "environment": self.context, "error": self.error, "tests": self.results,
            "last_ip_set_observation": (self.evidence.get("ipset-transitions.json", {}).get("records") or [None])[-1],
            "evidence_directory": str(self.path), "evidence": self.evidence,
        }
        self.write_json("results.json", result)
        highlights = [
            f"Overall Test Result: {overall}",
            f"Passed / Skipped / Failed / Not Verified: {passed} / {skipped} / {failed} / {remaining}",
            f"Total Execution Duration: {duration:.3f}s", f"Run ID: {self.run_id}",
            f"Evidence Directory: {self.path}", f"HTML Report: {self.path / 'report.html'}",
            f"Summary File: {self.path / 'summary.md'}",
        ]
        if self.error:
            highlights.append(f"Collection error: {self.error}")
        last = result["last_ip_set_observation"]
        if last:
            highlights.append(f"Last IP Set observation: {last['client_ip']} present={last['present']} at {last['observed_utc']}")
        details = [f"- {row['id']} {row['status']} | {row['name']}. {row['actual']}" for row in self.results]
        (self.path / "summary.md").write_text(
            f"# {self.title}\n\n" + "\n".join(f"- {line}" for line in highlights) +
            "\n\n" + "\n".join(details) + "\n", encoding="utf-8",
        )
        self.render_report(highlights)
        self.log("---- CS2 FINAL RESULT ----")
        for index, line in enumerate(highlights):
            self.log(line, overall if index == 0 else None)
        for row, line in zip(self.results, details):
            self.log(line, row["status"])
        return 0 if overall == "PASS" else 1

    def render_report(self, highlights):
        esc = html.escape
        rows = "".join(
            f'<tr class="{esc(row["status"].lower().replace(" ", "-"))}">' +
            "".join(f"<td>{esc(str(row[key]))}</td>" for key in ("id", "name", "status", "expected", "actual")) +
            f"<td>{row['duration_seconds'] if row['duration_seconds'] is not None else '—'}</td></tr>"
            for row in self.results
        )
        artifacts = "".join(
            f'<li><a href="{name}">{name}</a> — {esc(entry["status"])}. {esc(entry["reason"] or "")}</li>'
            for name, entry in self.evidence.items()
        )
        timeline = []
        for name, entry in self.evidence.items():
            for record in entry["records"]:
                if record.get("observed_utc"):
                    timeline.append((record["observed_utc"], name, record.get("action", record.get("status", "Observed"))))
        events = "".join(f"<li>{esc(stamp)} — {esc(name)} — {esc(str(action))}</li>"
                         for stamp, name, action in sorted(timeline)) or "<li>No time-correlated evidence.</li>"
        (self.path / "report.html").write_text(
            """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport"
content="width=device-width, initial-scale=1"><title>CS2 Infrastructure Validation</title><style>
body{background:#101820;color:#eef6fa;font:16px/1.5 system-ui;margin:0}main{max-width:1100px;margin:auto;padding:2rem}
a{color:#86d3e2}table{border-collapse:collapse;width:100%;background:#17242d}td,th{padding:.6rem;text-align:left;
border-bottom:1px solid #43505a}th{background:#243946}.pass td:nth-child(3){color:#86e2a2}
.fail td:nth-child(3),.error td:nth-child(3){color:#ff9797}.not-verified td:nth-child(3),.skipped td:nth-child(3){color:#f4cc78}
pre{white-space:pre-wrap;overflow-wrap:anywhere}ul{padding-left:1.5rem}</style><main>
<h1>Innovatech Solutions / CS2 Infrastructure Validation</h1>
""" + f"<h2>{esc(self.title)}</h2><p>{esc(self.scope)}</p><p>{esc(self.method)}</p><h2>Final conclusion</h2><ul>" + "".join(f"<li>{esc(line)}</li>" for line in highlights) +
            "</ul><h2>Environment</h2><pre>" + esc(json.dumps(self.context, indent=2)) +
            "</pre><h2>Test results</h2><table><thead><tr><th>ID</th><th>Test</th><th>Result</th><th>Expected</th>"
            "<th>Actual</th><th>Seconds</th></tr></thead><tbody>" + rows +
            "</tbody></table><h2>Evidence timeline</h2><ul>" + events +
            "</ul><h2>Evidence and limitations</h2><ul>" + artifacts +
            '</ul><p><a href="results.json">Machine-readable results</a> · <a href="summary.md">Summary</a> · '
            '<a href="execution.log">Execution log</a></p></main></html>', encoding="utf-8",
        )
