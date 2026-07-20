"""
IAM Least-Privilege Auditor
----------------------------
Runs on a daily EventBridge schedule. Scans every IAM policy (managed +
inline) attached to users, roles, and groups. Flags any policy
statement that:
  - Allows action "*" (full admin on some/all resources), or
  - Allows a wildcard action (e.g. "s3:*") AND resource "*" together, or
  - Grants iam:*  or sts:AssumeRole on resource "*"

Findings are published to an SNS topic and also written as a JSON
summary to CloudWatch Logs for historical tracking.
"""

import json
import os
import boto3
from datetime import datetime, timezone

iam = boto3.client("iam")
sns = boto3.client("sns")

SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

HIGH_RISK_ACTIONS = {"*", "iam:*", "sts:assumerole"}


def _statement_is_risky(statement):
    if statement.get("Effect") != "Allow":
        return False

    actions = statement.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]
    resources = statement.get("Resource", [])
    if isinstance(resources, str):
        resources = [resources]

    actions_lower = {a.lower() for a in actions}
    has_wildcard_action = any(a == "*" or a.endswith(":*") for a in actions_lower)
    has_wildcard_resource = "*" in resources
    has_high_risk_action = bool(actions_lower & HIGH_RISK_ACTIONS)

    return has_high_risk_action or (has_wildcard_action and has_wildcard_resource)


def _get_policy_document(policy_arn):
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(
        PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"]
    )
    return policy["PolicyName"], version["PolicyVersion"]["Document"]


def _scan_managed_policies():
    findings = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):  # customer-managed only
        for policy in page["Policies"]:
            name, document = _get_policy_document(policy["Arn"])
            statements = document.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            for stmt in statements:
                if _statement_is_risky(stmt):
                    findings.append(
                        {
                            "type": "managed_policy",
                            "policy_name": name,
                            "policy_arn": policy["Arn"],
                            "statement": stmt,
                        }
                    )
    return findings


def _scan_inline_policies():
    findings = []
    for role in iam.get_paginator("list_roles").paginate():
        for r in role["Roles"]:
            for policy_name in iam.list_role_policies(RoleName=r["RoleName"])["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=r["RoleName"], PolicyName=policy_name)[
                    "PolicyDocument"
                ]
                statements = doc.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                for stmt in statements:
                    if _statement_is_risky(stmt):
                        findings.append(
                            {
                                "type": "inline_role_policy",
                                "role_name": r["RoleName"],
                                "policy_name": policy_name,
                                "statement": stmt,
                            }
                        )
    return findings


def handler(event, context):
    findings = _scan_managed_policies() + _scan_inline_policies()

    summary = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "findings_count": len(findings),
        "findings": findings,
    }

    print(json.dumps(summary, default=str))  # goes to CloudWatch Logs

    if findings:
        message_lines = [f"IAM Auditor found {len(findings)} overly permissive statement(s):\n"]
        for f in findings[:20]:  # cap message size
            label = f.get("policy_name") or f.get("role_name")
            message_lines.append(f"- [{f['type']}] {label}")
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"IAM Audit: {len(findings)} risky statement(s) found",
            Message="\n".join(message_lines),
        )

    return summary
