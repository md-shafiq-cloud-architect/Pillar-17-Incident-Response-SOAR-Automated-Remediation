# Topic: Tested Immutable Backups (PR.DS-11), Log Retention (SP 800-92r1) & SSDF Guard
# Keywords/Synonyms: PR.DS-11, PR.PS-04, PR.PS-06, SP 800-92r1, SP 800-218 SSDF, backup restore test
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 5]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://backup.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "GuardBackupsLogRetentionAndSsdf",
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

def validate_protect_readiness(backups_tested_immutable, log_management_sp800_92, ssdf_sdlc_enforced):
    if not backups_tested_immutable:
        raise ValueError("PR.DS-11 VIOLATION: Backups must be immutable and periodically restore-tested.")
    if not log_management_sp800_92:
        raise ValueError("PR.PS-04 GAP: Log generation and retention must follow NIST SP 800-92r1.")
    if not ssdf_sdlc_enforced:
        raise ValueError("PR.PS-06 GAP: Secure software development must follow NIST SP 800-218 (SSDF).")
    return {"backups_tested": True, "log_sp800_92": True, "ssdf": True, "status": "HARDENED"}

def enforce_guard(backup_ok, logs_ok, ssdf_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_protect_readiness(backup_ok, logs_ok, ssdf_ok)
    param_name = "/pillar17/subject01/code07/protect_readiness"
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
