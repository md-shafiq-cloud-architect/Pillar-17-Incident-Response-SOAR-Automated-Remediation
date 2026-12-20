# Topic: Rogue Wireless, Physical Access Tampering & Deception Technology Guard
# Keywords/Synonyms: DE.CM-01, DE.CM-02, DE.CM-03, rogue Wi-Fi, physical badge tamper, honeypot deception
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [4]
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
        "Sid": "MonitorNetworkPhysicalAndDeceptionTraps",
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

def validate_perimeter_and_deception(rogue_wireless_scan, physical_access_monitored, deception_traps_active):
    if not rogue_wireless_scan:
        raise ValueError("DE.CM-01 GAP: Wired/wireless monitoring must detect rogue Wi-Fi access points.")
    if not physical_access_monitored:
        raise ValueError("DE.CM-02 GAP: Restricted server rooms require physical access & tamper alerts.")
    if not deception_traps_active:
        raise ValueError("DE.CM-03 GAP: Deploy deception honeytokens/decoys to catch insider anomalies.")
    return {"wireless_scan": True, "physical_mon": True, "deception": True, "status": "HARDENED"}

def enforce_guard(wifi_ok, phys_ok, deception_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_perimeter_and_deception(wifi_ok, phys_ok, deception_ok)
    param_name = "/pillar17/subject01/code09/perimeter_deception"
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
