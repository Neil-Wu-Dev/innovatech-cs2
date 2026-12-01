"""Forward Scheduler callbacks to the serialized WAF writer."""
import json
import logging
import os

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)


def forward(event, client, function_name):
    if event.get("operation") not in {"expire", "reconcile"}:
        raise ValueError("Unsupported Scheduler callback")
    response = client.invoke(FunctionName=function_name, InvocationType="Event",
                             Payload=json.dumps(event).encode())
    if response.get("StatusCode") != 202:
        raise RuntimeError("WAF writer did not accept the callback")
    if event["operation"] == "expire":
        LOG.info("CS2_AUDIT %s", json.dumps({
            "stage": "expiry-forwarded", "lease_id": event.get("lease_id"),
            "waf_log_id": event.get("waf_log_id"), "event_id": event.get("event_id"),
            "expires_at": event.get("expires_at"),
        }))
    LOG.info("Queued scheduler operation=%s", event["operation"])
    return {"queued": True}


def handler(event, context):
    import boto3

    return forward(event, boto3.client("lambda"), os.environ["MUTATOR_NAME"])
