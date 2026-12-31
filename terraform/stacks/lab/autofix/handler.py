"""Undo risky changes in the lab account seconds after they happen (project 19).

EventBridge passes CloudTrail events for security group ingress and S3 bucket
Block Public Access changes. A security group loses every ingress rule open to
0.0.0.0/0 or ::/0, and a bucket whose Block Public Access was removed or
weakened gets all four settings back. Each run logs one JSON line, and the
fix's own API call lands in CloudTrail, where Wazuh rule 100544 alerts on it.
"""
import json
import logging

import boto3
from botocore.exceptions import ClientError

ROLE = "lab-autofix"
OPEN = {"0.0.0.0/0", "::/0"}
BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
GROUP_EVENTS = {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}
BUCKET_EVENTS = {"PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"}

log = logging.getLogger()
log.setLevel(logging.INFO)
ec2 = boto3.client("ec2")
s3 = boto3.client("s3")


def group_id(params, response):
    """The group's ID however the caller named it. A rule added by group name
    (allowed in the default VPC) carries no groupId in the request, but the
    response lists the new rules with theirs; failing that, look the name up."""
    gid = params.get("groupId") or (params.get("ModifySecurityGroupRulesRequest") or {}).get("GroupId")
    if gid:
        return gid
    for item in ((response.get("securityGroupRuleSet") or {}).get("items") or []):
        if item.get("groupId"):
            return item["groupId"]
    if params.get("groupName"):
        groups = ec2.describe_security_groups(GroupNames=[params["groupName"]])["SecurityGroups"]
        return groups[0]["GroupId"] if groups else None
    return None


def fix_group(gid):
    """Revoke every ingress rule in the group that is open to the internet."""
    open_ids = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [gid]}])
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"] and (rule.get("CidrIpv4") in OPEN or rule.get("CidrIpv6") in OPEN):
                open_ids.append(rule["SecurityGroupRuleId"])
    if open_ids:
        ec2.revoke_security_group_ingress(GroupId=gid, SecurityGroupRuleIds=open_ids)
    return open_ids


def fix_bucket(bucket):
    """Turn all four Block Public Access settings back on; True if it had to."""
    try:
        current = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        current = {}
    if all(current.get(k) for k in BLOCK_ALL):
        return False
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=BLOCK_ALL)
    return True


def handler(event, context):
    detail = event["detail"]
    name = detail.get("eventName")
    who = detail.get("userIdentity") or {}
    issuer = ((who.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")
    params = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}
    gid = group_id(params, response) if name in GROUP_EVENTS and not detail.get("errorCode") else None
    if detail.get("errorCode"):
        result = {"skipped": "the call failed"}
    elif issuer == ROLE:
        result = {"skipped": "our own fix"}
    elif gid:
        result = {"group": gid, "revoked": fix_group(gid)}
    elif name in BUCKET_EVENTS and params.get("bucketName"):
        result = {"bucket": params["bucketName"], "restored": fix_bucket(params["bucketName"])}
    else:
        result = {"skipped": "not a change this function fixes"}
    log.info(json.dumps({"event": name, "by": who.get("arn"), **result}))
    return result
