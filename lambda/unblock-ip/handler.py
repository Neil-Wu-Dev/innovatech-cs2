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
    LOG.info("Queued scheduler operation=%s", event["operation"])
    return {"queued": True}


def handler(event, context):
    import boto3

    return forward(event, boto3.client("lambda"), os.environ["MUTATOR_NAME"])
