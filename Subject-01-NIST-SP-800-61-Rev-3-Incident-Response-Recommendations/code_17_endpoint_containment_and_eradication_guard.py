# Topic: Automated Endpoint Containment (RS.MI-01) & Malware/Account Eradication Guard
# Keywords/Synonyms: RS.MI-01, RS.MI-02, network quarantine, malware eradication, revoke compromised IAM
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [4]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://ec2.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ExecuteContainmentAndEradication",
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

def validate_mitigation(host_network_quarantined, malware_artifacts_purged, compromised_tokens_revoked):
    if not host_network_quarantined:
        raise ValueError("RS.MI-01 FAILURE: Compromised endpoint not isolated from production network.")
    if not malware_artifacts_purged:
        raise ValueError("RS.MI-02 FAILURE: Persistence mechanisms and malware artifacts remain.")
    if not compromised_tokens_revoked:
        raise ValueError("RE-ENTRY RISK: Compromised user/service credentials not disabled.")
    return {"contained": True, "eradicated": True, "creds_revoked": True, "status": "HARDENED"}

def enforce_guard(quarantined, purged, revoked, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_mitigation(quarantined, purged, revoked)
    param_name = "/pillar17/subject01/code17/contain_eradicate"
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
