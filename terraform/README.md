# AWS in Terraform (project 19)

The lab's AWS setup as a small multi-account Organization. Service control
policies never apply to the management account, so it keeps only billing,
Identity Center and the Organization itself; everything the lab uses lives in
member accounts, where the SCPs do apply.

| Stack | Account | What it holds |
|---|---|---|
| `bootstrap` | management | The state bucket (`lab-tfstate-…`), versioned and locked down |
| `management` | management | The account baseline from `aws/account-baseline.sh`, imported |
| `org` | management | The Organization (imported), OUs Security and Workloads, the log-archive and lab accounts, the SCPs, SSO access |
| `log-archive` | log-archive (+ the trail in management) | The organization trail into a compliance-locked bucket; Wazuh's Roles Anywhere reader |
| `lab` | lab | The lab CA trust anchor; the DNS zone and Caddy's ACME role; backups and their per-host writers; the heartbeat; the auto-fix |
| `ci` | all three | GitHub OIDC and read-only plan roles (CI plans, never applies) |

Shared pieces are in `modules/`: `locked-bucket` (every bucket: Block Public
Access, owner-enforced, SSE-S3, versioning, TLS only, optional compliance lock)
and `rolesanywhere-role` (a role exactly one host certificate can assume).

## Guardrails

- **SCPs** (`stacks/org/scp.tf`) on both OUs. `lab-baseline`: no leaving the
  Organization, no root user, no IAM users, passwords or access keys, us-east-1
  only. `lab-protect`: trails keep running; the trail and backup buckets, the
  account baselines, the Terraform and CI roles and the auto-fix can be changed
  only through `OrganizationAccountAccessRole`, which only the management
  account's admins can assume.
- **OPA** (`policy/terraform/guardrails.rego`, run by conftest on a plan's
  JSON): no IAM users or keys, nothing open to `0.0.0.0/0` or `::/0`, every
  bucket with all four Block Public Access switches, no `*`-on-`*` or
  AdministratorAccess, GitHub OIDC trusts pinned to an exact repository and
  ref, trails complete and validated, Object Lock only in compliance mode and
  never removed. Tests: `conftest verify --policy policy/terraform`.
- **Auto-fix** (`stacks/lab/autofix.tf`): an EventBridge rule hands the lab
  account's CloudTrail events for security group ingress and bucket Block Public
  Access to a Lambda (`stacks/lab/autofix/handler.py`, tests beside it), which
  revokes any ingress rule open to `0.0.0.0/0` or `::/0` and turns a removed or
  weakened Block Public Access back on, within seconds and whoever made the
  change. `lab-protect` stops anyone but Terraform disabling it, and Wazuh rules
  100544 (a fix was made) and 100545 (Block Public Access removed, or set
  without all four settings on) alert.
- **Checkov and Trivy** scan this folder in `security.yml`. Accepted findings
  are skipped inline, on the resource, with the reason (mostly: no KMS key,
  which costs a monthly fee).

## Running it

Applies are local, with the SSO admin profile (one login covers every account;
member accounts are reached through `OrganizationAccountAccessRole`):

```sh
aws sso login --profile lab-admin
export AWS_PROFILE=lab-admin   # the S3 backend reads this, not the provider's profile
cd terraform/stacks/<stack>
terraform init -backend-config=../../backend.hcl
terraform plan -out=tfplan
terraform show -json tfplan > plan.json && conftest test --policy ../../../policy/terraform plan.json
terraform apply tfplan
```

Order: `bootstrap`, `management`, `org`, `log-archive`, `lab`, `ci`.

`bootstrap` makes the bucket its own state goes into, so the first time:
`mv backend.tf backend.tf.off && terraform init && terraform apply` (done Dec 28), then
`mv backend.tf.off backend.tf && terraform init -migrate-state -backend-config=../../backend.hcl`.

`lab` needs the heartbeat's email address, kept out of the repo:
`export TF_VAR_alert_email=…`.

## CI plans

Every pull request that touches `terraform/` or `policy/`, every push to main
and a weekly run (Mondays) plan all six stacks in GitHub Actions
(`.github/workflows/terraform.yml`, job `plan`) and check each plan with the
OPA guardrails; the job summary lists each stack's result. There are no stored
keys: GitHub's OIDC token is traded for an hour in `lab-terraform-plan`, which
only this repository's pull requests and main branch can assume. That role, and
the one it assumes in each member account, can read configuration and the
Terraform state but no stored files, secrets, parameters, decryption or log
contents. Plans run with `-lock=false`, so CI never writes state. On a pull
request, changes are expected; on the weekly run they mean drift, and the job
fails. The plan JSON can hold sensitive values, so it is checked and deleted,
never printed or uploaded.

CI needs one secret, `ALERT_EMAIL` (the heartbeat address), so the lab plan
matches what was applied: `gh secret set ALERT_EMAIL`.

## Moving off CloudFormation

Done Dec 28. Each CloudFormation stack went only after its replacement was
checked: the organization trail before `lab-cloudtrail`; then backups, the
heartbeat and the DNS zone (once the registrar's four NS records for `lab` pointed at
the new zone) before `lab-backups`, `lab-heartbeat`, `lab-dns` and
`lab-roles-anywhere` were deleted, after a night's backups showed none of the old
roles in use. The old trail and backup buckets in the management account stay,
compliance-locked, until their last files unlock (around Jan 27, 2027).
