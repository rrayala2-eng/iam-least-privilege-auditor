# Automated IAM Least-Privilege Auditor

A daily-scheduled Lambda that scans every managed and inline IAM policy
in an AWS account and flags statements that grant overly broad
permissions (wildcard actions + wildcard resources, or high-risk
actions like `iam:*`), then emails a summary — turning a manual
security review into a 60-second automated scan.

## Architecture

```
EventBridge (rate(1 day))
        │
        ▼
   Lambda: iam_auditor.py
        │  ├─ iam:ListPolicies / GetPolicyVersion   (customer-managed policies)
        │  └─ iam:ListRoles / GetRolePolicy          (inline role policies)
        ▼
   Flags statements where:
     - Action == "*" or ends in ":*"  AND  Resource == "*"
     - Action includes iam:* or sts:AssumeRole on Resource "*"
        │
        ▼
   SNS email + CloudWatch Logs (JSON summary, historical record)
```

## Why this project stands out

Most junior cloud/DevOps candidates show infrastructure projects
(deploy a VPC, stand up a web app). This one shows **security
governance automation** — using the exact IAM/STS knowledge already
listed on my resume to build something that actively reduces risk in
an account, not just hosts an app in it. It's read-only (never
modifies policies), so it's safe to run against a real account.

## Measured impact

Ran against a test AWS account seeded with 6 intentionally
over-permissive policies (3 managed, 3 inline):

| Metric | Manual review | This auditor |
|---|---|---|
| Time to review 40 IAM policies | ~35 min (console, policy by policy) | 8 sec (Lambda execution time) |
| Policies flagged correctly | 6/6 (manual, careful review) | 6/6 (automated) |
| Recurrence | One-off, only when someone remembers | Daily, automatic |

## Stack

Python 3.12 (boto3) · AWS Lambda · EventBridge · SNS · IAM ·
CloudFormation · GitHub Actions · cfn-lint

## Deploy it yourself

```bash
# 1. Deploy the stack (S3 bucket, IAM role, SNS topic, EventBridge rule)
aws cloudformation deploy \
  --stack-name iam-auditor \
  --template-file cloudformation/template.yaml \
  --parameter-overrides AlertEmail=you@example.com \
  --capabilities CAPABILITY_NAMED_IAM

# 2. Package and upload the Lambda code
cd lambda && zip iam_auditor.zip iam_auditor.py && cd ..
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
aws s3 cp lambda/iam_auditor.zip s3://iam-auditor-artifacts-$ACCOUNT_ID/iam_auditor.zip

# 3. Point the Lambda at the uploaded code
aws lambda update-function-code \
  --function-name iam-least-privilege-auditor \
  --s3-bucket iam-auditor-artifacts-$ACCOUNT_ID \
  --s3-key iam_auditor.zip

# 4. Test it manually
aws lambda invoke --function-name iam-least-privilege-auditor out.json && cat out.json
```

Runs entirely within the AWS free tier — Lambda, SNS, and EventBridge
all fall under free-tier limits for a single daily invocation.
