"""Single writer of the CS2 WAF IP set.

A stable, one-shot Scheduler entry acts as the lease for one /32. A duplicate
never extends it. All expiration callbacks go through this same writer.
"""
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
import random
import time
import uuid

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)
LEASE_SECONDS = 300
EVENT_AGE_SECONDS = 120
MAX_ADDRESSES = 100
RECONCILE_GRACE_SECONDS = 90


def audit(stage, **fields):
    LOG.info("CS2_AUDIT %s", json.dumps({"stage": stage, **fields}))


def ipv4(value):
    if not isinstance(value, str):
        raise ValueError("Expected a canonical IPv4 address")
    return str(ipaddress.IPv4Address(value))


class Responder:
    def __init__(self, waf, scheduler, config, clock=time.time):
        self.waf = waf
        self.scheduler = scheduler
        self.config = config
        self.clock = clock
        self.ipset = {"Name": config["IP_SET_NAME"], "Id": config["IP_SET_ID"],
                      "Scope": "REGIONAL"}

    def name(self, ip):
        return "ip-" + ip.replace(".", "-")

    def lease(self, ip):
        try:
            result = self.scheduler.get_schedule(
                GroupName=self.config["GROUP_NAME"], Name=self.name(ip))
        except self.scheduler.exceptions.ResourceNotFoundException:
            return None
        payload = json.loads(result["Target"]["Input"])
        if payload["ip"] != ip or payload["operation"] != "expire":
            raise ValueError("Unexpected schedule content")
        return payload

    def addresses(self):
        return set(self.waf.get_ip_set(**self.ipset)["IPSet"]["Addresses"])

    def confirmed_lease(self, ip):
        lease = self.lease(ip)
        if lease is None:
            time.sleep(0.2)
            lease = self.lease(ip)
        return lease

    def update(self, address, add):
        for attempt in range(5):
            response = self.waf.get_ip_set(**self.ipset)
            previous = set(response["IPSet"]["Addresses"])
            updated = previous | {address} if add else previous - {address}
            if updated == previous:
                return False
            try:
                params = {"Addresses": sorted(updated), "LockToken": response["LockToken"]}
                if description := response["IPSet"].get("Description"):
                    params["Description"] = description
                self.waf.update_ip_set(**self.ipset, **params)
                return True
            except self.waf.exceptions.WAFOptimisticLockException:
                if attempt == 4:
                    raise
                time.sleep(0.05 * 2**attempt + random.uniform(0, 0.05))

    def block(self, detail, event_id=None):
        ip = ipv4(detail["ip"])
        if detail["ip_version"] != 4 or type(detail["detected_at_ms"]) is not int:
            raise ValueError("Invalid IPv4 detection metadata")
        now = int(self.clock())
        age = now - detail["detected_at_ms"] / 1000
        if not -10 <= age <= EVENT_AGE_SECONDS:
            return "expired-event"

        addresses = self.addresses()
        if ip + "/32" in addresses:
            return "already-blocked"
        if len(addresses) >= MAX_ADDRESSES:
            LOG.warning("CS2 IP set capacity reached")
            return "capacity"

        lease = self.lease(ip)
        if lease is None:
            expires = now + LEASE_SECONDS
            payload = {"operation": "expire", "ip": ip, "expires_at": expires, "lease_id": str(uuid.uuid4()),
                       "waf_log_id": detail.get("log_id"), "event_id": event_id}
            utc = datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            try:
                self.scheduler.create_schedule(
                    GroupName=self.config["GROUP_NAME"], Name=self.name(ip),
                    ScheduleExpression=f"at({utc})", ScheduleExpressionTimezone="UTC",
                    FlexibleTimeWindow={"Mode": "OFF"}, ActionAfterCompletion="DELETE",
                    Target={"Arn": self.config["UNBLOCK_ARN"], "RoleArn": self.config["SCHEDULE_ROLE"],
                            "Input": json.dumps(payload),
                            "RetryPolicy": {"MaximumEventAgeInSeconds": 900, "MaximumRetryAttempts": 5}},
                )
            except self.scheduler.exceptions.ConflictException:
                LOG.info("A lease already exists for the requested address")
            lease = self.confirmed_lease(ip)
            if lease is None:
                raise RuntimeError("Scheduler lease is not readable yet")

        # A retry after a partial failure can complete the original lease only.
        if lease["expires_at"] <= self.clock():
            return "expired-lease"
        added = self.update(ip + "/32", add=True)
        if added:
            audit("ip-blocked", waf_log_id=detail.get("log_id"), event_id=event_id, lease_id=lease.get("lease_id"),
                  schedule_name=self.name(ip), expires_at=lease["expires_at"],
                  lease_event_id=lease.get("event_id"), lease_waf_log_id=lease.get("waf_log_id"))
        return "blocked"

    def expire(self, event):
        ip = ipv4(event["ip"])
        if event["expires_at"] > self.clock():
            raise ValueError("Schedule delivered before its expiry")
        lease = self.confirmed_lease(ip)
        if lease and lease["expires_at"] > self.clock():
            return "active-lease"
        if lease and lease.get("lease_id") != event.get("lease_id"):
            return "different-lease"
        removed = self.update(ip + "/32", add=False)
        audit("ip-expired", lease_id=event.get("lease_id"), waf_log_id=event.get("waf_log_id"),
              event_id=event.get("event_id"), schedule_name=self.name(ip), removed=removed,
              expires_at=event["expires_at"])
        return "unblocked"

    def reconcile(self):
        removed = 0
        for address in sorted(self.addresses()):
            ip, prefix = address.split("/")
            if prefix != "32":
                LOG.error("Unexpected entry in CS2 IP set")
                continue
            lease = self.confirmed_lease(ip)
            if lease is None or lease["expires_at"] + RECONCILE_GRACE_SECONDS <= self.clock():
                self.update(address, add=False)
                removed += 1
        return {"reconciled": removed}

    def dispatch(self, event):
        if event.get("source") == "innovatech.cs2.waf" and event.get("detail-type") == "SQLInjectionDetected":
            detail = event["detail"]
            result = self.block(detail, event.get("id"))
            audit("event-handled", waf_log_id=detail.get("log_id"), event_id=event.get("id"), outcome=result)
            return result
        if event.get("operation") == "expire":
            return self.expire(event)
        if event.get("operation") == "reconcile":
            return self.reconcile()
        raise ValueError("Unsupported CS2 response event")


def handler(event, context):
    import boto3

    result = Responder(boto3.client("wafv2"), boto3.client("scheduler"), os.environ).dispatch(event)
    LOG.info("CS2 response outcome=%s", result)
    return {"result": result}
