"""Check a saved Terraform plan for the approved CS2 deployment scope."""
import json
import sys

plan = json.load(sys.stdin)
for item in plan.get("resource_changes", []):
    address = item["address"]
    change = item["change"]
    if not address.startswith(("module.network.", "module.a1.")):
        raise SystemExit(f"Unexpected plan address: {address}")
    if "delete" in change["actions"]:
        raise SystemExit(f"Deletion or replacement requires a separately reviewed operation: {address}")
    after = change.get("after") or {}
    before = change.get("before") or {}
    if item["mode"] == "managed" and "tags_all" in before:
        if (before["tags_all"] or {}).get("Project") != "innovatech-cs2":
            raise SystemExit(f"Current resource is missing the CS2 tag: {address}")
    if item["mode"] == "managed" and "tags_all" in after:
        if (after["tags_all"] or {}).get("Project") != "innovatech-cs2":
            raise SystemExit(f"Missing CS2 tag: {address}")
print("Saved plan scope verified.")
