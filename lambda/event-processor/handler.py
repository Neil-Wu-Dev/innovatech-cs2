"""Convert trusted CloudWatch WAF log records into defensive response events."""
import base64
import gzip
import ipaddress
import json
import logging
import os

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)
SOURCE = "innovatech.cs2.waf"
DETAIL_TYPE = "SQLInjectionDetected"
RULE_GROUP = "AWS#AWSManagedRulesSQLiRuleSet"
LABEL_PREFIX = "awswaf:managed:aws:sql-database:"
RULES = {
    "SQLi_QUERYARGUMENTS": "SQLi_QueryArguments",
    "SQLi_BODY": "SQLi_Body",
    "SQLi_COOKIE": "SQLi_Cookie",
    "SQLi_URIPATH": "SQLi_URIPath",
    "SQLiExtendedPatterns_QUERYARGUMENTS": "SQLiExtendedPatterns_QueryArguments",
    "SQLiExtendedPatterns_BODY": "SQLiExtendedPatterns_Body",
    "SQLiExtendedPatterns_HEADER": "SQLiExtendedPatterns_Header",
    "SQLiExtendedPatterns_URIPATH": "SQLiExtendedPatterns_UriPath",
}


def detection(record, acl_arn):
    if record.get("webaclId") != acl_arn:
        return None
    matched = {
        item.get("ruleId")
        for group in record.get("ruleGroupList") or []
        if group.get("ruleGroupId") == RULE_GROUP
        for item in group.get("nonTerminatingMatchingRules") or []
        if item.get("action") == "COUNT"
    }
    matched.update(
        item.get("ruleId")
        for group in record.get("ruleGroupList") or []
        if group.get("ruleGroupId") == RULE_GROUP
        for item in group.get("excludedRules") or []
        if item.get("exclusionType") == "EXCLUDED_AS_COUNT"
    )
    labels = {item.get("name") for item in record.get("labels") or []}
    matched = sorted(rule for rule, label in RULES.items()
                     if rule in matched or LABEL_PREFIX + label in labels)
    if not matched:
        return None

    request = record.get("httpRequest") or {}
    address = request.get("clientIp")
    if not isinstance(address, str):
        return None
    try:
        address = str(ipaddress.IPv4Address(address))
    except ValueError:
        return None
    timestamp = record.get("timestamp")
    if type(timestamp) is not int or timestamp <= 0:
        return None
    return {"ip": address, "ip_version": 4, "detected_at_ms": timestamp,
            "rules": matched}


def publish(envelope, events, config):
    if envelope.get("messageType") != "DATA_MESSAGE":
        return 0
    if envelope.get("logGroup") != config["WAF_LOG_GROUP"]:
        raise ValueError("Unexpected CloudWatch log group")

    entries = []
    for row in envelope.get("logEvents", []):
        try:
            log_id = row["id"]
            detail = detection(json.loads(row["message"]), config["WEB_ACL_ARN"])
        except (AttributeError, TypeError, ValueError, KeyError):
            LOG.warning("Skipping malformed WAF log record")
            continue
        if detail:
            detail["log_id"] = log_id
            entries.append({"EventBusName": config["BUS_NAME"], "Source": SOURCE,
                            "DetailType": DETAIL_TYPE, "Detail": json.dumps(detail)})

    for start in range(0, len(entries), 10):
        batch = entries[start:start + 10]
        result = events.put_events(Entries=batch)
        published = result.get("Entries", [])
        if len(published) != len(batch):
            raise RuntimeError("EventBridge did not return one result per entry")
        for entry, response in zip(batch, published):
            event_id = response.get("EventId")
            if event_id and not response.get("ErrorCode"):
                LOG.info("CS2_AUDIT %s", json.dumps({
                    "stage": "event-published", "waf_log_id": json.loads(entry["Detail"])["log_id"],
                    "event_id": event_id,
                }))
        if result["FailedEntryCount"] or any(not row.get("EventId") or row.get("ErrorCode") for row in published):
            raise RuntimeError("EventBridge rejected one or more SQLi events")
    return len(entries)


def handler(event, context):
    import boto3

    envelope = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    count = publish(envelope, boto3.client("events"), os.environ)
    LOG.info("Published %s SQLi detections", count)
    return {"published": count}
