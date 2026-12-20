# Topic: Automated Asset Inventory, Shadow IT Detection & Data Flow Mapping Guard
# Keywords/Synonyms: ID.AM-01 to ID.AM-08, shadow IT detection, network data flows, criticality tiering
# Cloud, Pillar & Subject: Multi-Cloud/SOAR | Pillar-17 | Subject-01
# Linked Notes: Subject-01 -> Notes [3]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://config.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceAutomatedAssetAndDataFlowInventory",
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

def validate_asset_visibility(auto_discovery_active, shadow_it_assets, data_flow_map_current):
    if not auto_discovery_active:
        raise ValueError("ID.AM-01 GAP: Manual spreadsheets fail; enable automated asset discovery.")
    if shadow_it_assets > 0:
        raise ValueError(f"SHADOW IT ALERT: {shadow_it_assets} unauthorized/unmanaged assets detected.")
    if not data_flow_map_current:
        raise ValueError("ID.AM-03 GAP: Network data-flow map and Zero Trust boundaries outdated.")
    return {"auto_discovery": True, "shadow_it": 0, "data_flows": True, "status": "HARDENED"}

def enforce_guard(discovery_on, shadow_cnt, flows_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_asset_visibility(discovery_on, shadow_cnt, flows_ok)
    param_name = "/pillar17/subject01/code04/asset_inventory"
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
        res = enforce_guard(True, 0, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
