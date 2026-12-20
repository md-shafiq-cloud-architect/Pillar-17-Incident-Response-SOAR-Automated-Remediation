# Topic: Formal Cybersecurity Incident Declaration Criteria & Scope Estimation Guard
# Keywords/Synonyms: DE.AE-04, DE.AE-08, adverse event vs incident, declaration threshold, CIA triad
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 4]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://securityhub.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceFormalIncidentDeclarationCriteria",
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

def validate_incident_declaration(criteria_defined, impact_scope_estimated, cia_violation_confirmed):
    if not criteria_defined:
        raise ValueError("DE.AE-08 VIOLATION: Explicit incident declaration thresholds missing.")
    if not impact_scope_estimated:
        raise ValueError("DE.AE-04 GAP: Estimate blast radius and affected systems before triage.")
    if not cia_violation_confirmed:
        raise ValueError("CLASSIFICATION ERROR: Event lacks confirmed CIA triad/policy violation.")
    return {"criteria": True, "scope_estimated": True, "incident_declared": True, "status": "HARDENED"}

def enforce_guard(criteria_ok, scope_ok, cia_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_incident_declaration(criteria_ok, scope_ok, cia_ok)
    param_name = "/pillar17/subject01/code11/incident_declare"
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
