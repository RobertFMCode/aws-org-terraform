"""Tests for the auto-fix handler. boto3 and botocore are stubbed, so the tests
need nothing installed and make no AWS calls.
Run: python3 -m unittest discover -s terraform/stacks/lab/autofix"""
import sys
import types
import unittest
from unittest import mock


class ClientError(Exception):
    def __init__(self, response, operation):
        super().__init__(operation)
        self.response = response


sys.modules["boto3"] = mock.Mock()
sys.modules["botocore"] = types.ModuleType("botocore")
sys.modules["botocore.exceptions"] = types.SimpleNamespace(ClientError=ClientError)

import handler  # noqa: E402


def event(name, params, issuer="AWSReservedSSO_AdministratorAccess_x", error=None, response=None):
    detail = {
        "eventName": name,
        "requestParameters": params,
        "responseElements": response,
        "userIdentity": {"arn": "arn:aws:sts::111122223333:assumed-role/x/y",
                         "sessionContext": {"sessionIssuer": {"userName": issuer}}},
    }
    if error:
        detail["errorCode"] = error
    return {"detail": detail}


def rules(*items):
    paginator = mock.Mock()
    paginator.paginate.return_value = [{"SecurityGroupRules": list(items)}]
    return paginator


def rule(rid, egress=False, v4=None, v6=None):
    r = {"SecurityGroupRuleId": rid, "IsEgress": egress}
    if v4:
        r["CidrIpv4"] = v4
    if v6:
        r["CidrIpv6"] = v6
    return r


class GroupTests(unittest.TestCase):
    def setUp(self):
        self.ec2 = mock.patch.object(handler, "ec2").start()
        self.addCleanup(mock.patch.stopall)

    def test_revokes_only_open_ingress(self):
        self.ec2.get_paginator.return_value = rules(
            rule("sgr-open4", v4="0.0.0.0/0"), rule("sgr-open6", v6="::/0"),
            rule("sgr-lan", v4="10.0.0.0/8"), rule("sgr-out", egress=True, v4="0.0.0.0/0"))
        out = handler.handler(event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}), None)
        self.assertEqual(out["revoked"], ["sgr-open4", "sgr-open6"])
        self.ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-1", SecurityGroupRuleIds=["sgr-open4", "sgr-open6"])

    def test_modify_rules_event_names_the_group_differently(self):
        self.ec2.get_paginator.return_value = rules(rule("sgr-open4", v4="0.0.0.0/0"))
        params = {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-2"}}
        self.assertEqual(handler.handler(event("ModifySecurityGroupRules", params), None)["group"], "sg-2")

    def test_group_named_not_given_by_id_takes_id_from_response(self):
        self.ec2.get_paginator.return_value = rules(rule("sgr-open4", v4="0.0.0.0/0"))
        response = {"securityGroupRuleSet": {"items": [{"groupId": "sg-3", "securityGroupRuleId": "sgr-open4"}]}}
        out = handler.handler(event("AuthorizeSecurityGroupIngress", {"groupName": "default"}, response=response), None)
        self.assertEqual((out["group"], out["revoked"]), ("sg-3", ["sgr-open4"]))
        self.ec2.describe_security_groups.assert_not_called()

    def test_group_named_with_no_ids_in_response_is_looked_up(self):
        self.ec2.get_paginator.return_value = rules(rule("sgr-open4", v4="0.0.0.0/0"))
        self.ec2.describe_security_groups.return_value = {"SecurityGroups": [{"GroupId": "sg-4"}]}
        out = handler.handler(event("AuthorizeSecurityGroupIngress", {"groupName": "default"}), None)
        self.ec2.describe_security_groups.assert_called_once_with(GroupNames=["default"])
        self.assertEqual(out["revoked"], ["sgr-open4"])
        self.ec2.revoke_security_group_ingress.assert_called_once_with(GroupId="sg-4", SecurityGroupRuleIds=["sgr-open4"])

    def test_nothing_open_means_no_revoke(self):
        self.ec2.get_paginator.return_value = rules(rule("sgr-lan", v4="10.0.0.0/8"))
        handler.handler(event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}), None)
        self.ec2.revoke_security_group_ingress.assert_not_called()

    def test_failed_calls_and_own_fixes_are_skipped(self):
        handler.handler(event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}, error="AccessDenied"), None)
        handler.handler(event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}, issuer="lab-autofix"), None)
        self.ec2.get_paginator.assert_not_called()


class BucketTests(unittest.TestCase):
    def setUp(self):
        self.s3 = mock.patch.object(handler, "s3").start()
        self.addCleanup(mock.patch.stopall)

    def test_weakened_block_is_restored(self):
        self.s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": True}}
        out = handler.handler(event("PutBucketPublicAccessBlock", {"bucketName": "b"}), None)
        self.assertTrue(out["restored"])
        self.s3.put_public_access_block.assert_called_once_with(
            Bucket="b", PublicAccessBlockConfiguration=handler.BLOCK_ALL)

    def test_deleted_block_is_restored(self):
        self.s3.get_public_access_block.side_effect = ClientError(
            {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "GetPublicAccessBlock")
        self.assertTrue(handler.handler(event("DeleteBucketPublicAccessBlock", {"bucketName": "b"}), None)["restored"])

    def test_full_block_is_left_alone(self):
        self.s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": dict(handler.BLOCK_ALL)}
        self.assertFalse(handler.handler(event("PutBucketPublicAccessBlock", {"bucketName": "b"}), None)["restored"])
        self.s3.put_public_access_block.assert_not_called()

    def test_other_errors_are_raised(self):
        self.s3.get_public_access_block.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "Get")
        with self.assertRaises(ClientError):
            handler.handler(event("PutBucketPublicAccessBlock", {"bucketName": "b"}), None)


if __name__ == "__main__":
    unittest.main()
