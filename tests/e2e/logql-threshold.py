"""Exercise checked-in LogQL against an explicitly selected CS2 Loki instance.

The generated fixture can create a Grafana firing alert on a deployed stack.
Use a local validation stack or run in an operator-approved test window.
"""
import argparse
import json
from pathlib import Path
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loki", required=True)
    args = parser.parse_args()
    base = args.loki.rstrip("/")
    rules = json.loads((ROOT / "monitoring/grafana/provisioning/alerting/rules.json").read_text(
        encoding="utf-8"))["groups"][0]["rules"]
    fixture = "cs2-test-" + uuid4().hex[:10]
    timestamp = time.time_ns()
    streams = []
    for source, message in (("windows_security", "Synthetic audited event 4625"),
                            ("linux_ssh", "Failed password for invalid user cs2-test from 192.0.2.44")):
        for suffix, count in (("a", 5), ("b", 3), ("c", 2)):
            stream = {"host": fixture + "-" + suffix, "source": source}
            values = [[str(timestamp - (count - i) * 1_000_000), f"{message} (fixture {i})"]
                      for i in range(count)]
            if source == "linux_ssh":
                values.append([str(timestamp), "Accepted publickey for cs2-test"])
            streams.append({"stream": stream, "values": values})
    request = Request(base + "/loki/api/v1/push", data=json.dumps({"streams": streams}).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=15) as response:
        if response.status != 204:
            raise RuntimeError("Loki did not accept test records")
    for rule in rules:
        expression = rule["data"][0]["model"]["expr"].replace("{source=", '{host=~"' + fixture + '-.*",source=')
        url = base + "/loki/api/v1/query?" + urlencode({"query": expression})
        with urlopen(url, timeout=15) as response:
            results = json.load(response)["data"]["result"]
        actual = {result["metric"]["host"]: int(result["value"][1]) for result in results}
        expected = {f"{fixture}-a": 5, f"{fixture}-b": 3, f"{fixture}-c": 2}
        if actual != expected:
            raise SystemExit(f"{rule['title']}: expected {expected}, got {actual}")
        print(f"{rule['title']}: counts 5, 3, 2 by host; the threshold applies only to {fixture}-a")


if __name__ == "__main__":
    main()
