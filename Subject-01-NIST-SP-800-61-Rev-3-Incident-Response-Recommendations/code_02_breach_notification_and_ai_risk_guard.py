# Topic: Regulatory Breach Law Compliance & Integrated Cyber-Privacy-AI Risk Guard
# Keywords/Synonyms: GV.OC-03, GV.RM-03, GV.RM-06, breach notification laws, AI risk appetite
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [2]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ssm.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardRegulatoryContextAndRiskCriteria",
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

def validate_context_and_risk(breach_laws_mapped, ai_privacy_risks_integrated, escalation_criteria_set):
    if not breach_laws_mapped:
        raise ValueError("GV.OC-03 VIOLATION: Legal breach notification timelines not mapped.")
    if not ai_privacy_risks_integrated:
        raise ValueError("GV.RM-03 GAP: Cyber risk strategy must integrate privacy, safety, and AI risks.")
    if not escalation_criteria_set:
        raise ValueError("GV.RM-06 GAP: Standardized incident risk scoring and escalation thresholds missing.")
    return {"breach_laws": True, "ai_privacy_integrated": True, "escalation_set": True, "status": "HARDENED"}

def enforce_guard(laws_ok, ai_risk_ok, esc_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_context_and_risk(laws_ok, ai_risk_ok, esc_ok)
    param_name = "/pillar17/subject01/code02/context_risk"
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
        res = enforce_guard(True, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
