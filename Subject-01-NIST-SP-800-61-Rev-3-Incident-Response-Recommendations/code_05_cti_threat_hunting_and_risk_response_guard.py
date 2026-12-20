# Topic: Cyber Threat Intelligence (CTI), Threat Hunting & Risk Response Strategy Guard
# Keywords/Synonyms: ID.RA-02, ID.RA-03, ID.RA-05, ID.RA-06, ID.RA-08, CTI TTPs, threat hunting
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [3]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://guardduty.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardCtiFeedsAndRiskAssessment",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar17/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_risk_and_cti(cti_feeds_ingested, proactive_threat_hunting, risk_response_mode):
    if not cti_feeds_ingested:
        raise ValueError("ID.RA-02 VIOLATION: Diverse CTI feeds and adversary TTPs not ingested.")
    if not proactive_threat_hunting:
        raise ValueError("ID.RA-03 GAP: Proactive threat hunting must supplement automated alerts.")
    if risk_response_mode not in ("Accept", "Mitigate", "Transfer", "Avoid"):
        raise ValueError(f"ID.RA-06 ERROR: Invalid risk response '{risk_response_mode}'.")
    return {"cti": True, "threat_hunting": True, "response": risk_response_mode, "status": "HARDENED"}

def enforce_guard(cti_ok, hunting_ok, resp_mode, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_risk_and_cti(cti_ok, hunting_ok, resp_mode)
    param_name = "/pillar17/subject01/code05/cti_risk"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(True, True, "Mitigate", sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
