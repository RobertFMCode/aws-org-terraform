# AWS: account baseline and scans

Every AWS resource the lab uses is built in `terraform/` (project 19): a
three-account Organization (management, log-archive, lab) with service control
policies. See `terraform/README.md` for the stacks, how to plan and apply them,
and the outputs that go into `inventory/host_vars`.

The CloudFormation stacks that were here (`lab-cloudtrail`, `lab-roles-anywhere`,
`lab-backups`, `lab-heartbeat`, `lab-dns`) were deleted on Dec 28, 2026 once each
replacement was checked. Two buckets from them stay in the management account,
compliance-locked, until their last files unlock around Jan 27, 2027:
`lab-cloudtrail-<account>` and `lab-backups-<account>`. Delete them then.

## Account baseline

`account-baseline.sh` applies the free fixes from the first Prowler and
ScoutSuite scans (Dec 18) to the management account, and is safe to re-run: S3
Block Public Access for the account, a strong IAM password policy, and in every
region EBS encryption by default, an IAM Access Analyzer (external access, free)
and an empty default security group. `terraform/stacks/management` imports the
account-wide parts and keeps them as built.

```sh
aws sso login --profile lab-admin && aws/account-baseline.sh
```

`scan-accounts.sh` runs Prowler and ScoutSuite against each Organization
account with its read-only profile, into `~/aws-scans/<date-time>/`, and prints
each account's Prowler failure count. It pauses between steps because the
scanners' DNS lookups trip Pi-hole's per-client rate limit, and it exits
non-zero if any account produced no report.

```sh
aws sso login --profile lab && aws/scan-accounts.sh            # all three
OUT=~/aws-scans/<earlier run> aws/scan-accounts.sh lab          # add or redo one
```

It needs these profiles in `~/.aws/config` (the `SecurityAuditReadOnly`
permission set, assigned in `terraform/stacks/org/sso.tf`):

```ini
[profile lab]
sso_session = lab
sso_account_id = 111111111111
sso_role_name = SecurityAuditReadOnly
region = us-east-1
[profile lab-audit-logarchive]
sso_session = lab
sso_account_id = 222222222222
sso_role_name = SecurityAuditReadOnly
region = us-east-1
[profile lab-audit-member]
sso_session = lab
sso_account_id = 333333333333
sso_role_name = SecurityAuditReadOnly
region = us-east-1
```

Access Analyzer reports the Identity Center roles as external access: they
trust the account's own Identity Center SAML provider, which is how SSO works.
The script adds an archive rule, `identity-center-sso`, in every region that
archives exactly those (an `AWSReservedSSO_` role, a `saml-provider/AWSSSO_`
principal, not public) and applies it to existing findings. Anything else
stays active.

Keep the SNS topic `MonitoringTeam`: the CloudWatch alarm `AWSBillingAlert`
emails through it (alongside the $10 budget). People sign in only through
Identity Center, with root (MFA) as the way back in; until Dec 18 Wazuh used an
IAM user with an access key, deleted once Roles Anywhere worked.

## Restoring a backup

Download the file from the lab account's backup bucket with the admin login,
then `age -d -i ~/.config/lab-backup/age.key file.age > file`.
