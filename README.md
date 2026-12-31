# aws-org-terraform

> **Public copy.** A sanitized copy of the AWS half of my private home lab repository. Account
> IDs, the Organization ID, email addresses, zone names and the CA certificate are placeholders.
> Write-up: [rfmcybersecure.com/projects](https://rfmcybersecure.com/projects.html#homelab-iac/aws).

Three AWS accounts built with Terraform: service control policies, an organization trail into a
locked bucket, IAM Roles Anywhere instead of access keys, OPA checks on every plan, keyless
read-only plans in CI, and a Lambda that undoes risky changes. Start with
[`terraform/README.md`](terraform/README.md).

| Folder | What it holds |
|---|---|
| `terraform/` | The six stacks and two shared modules |
| `policy/terraform/` | OPA guardrails for plans, with tests |
| `aws/` | The account baseline script, and the Prowler and ScoutSuite scan script |
| `.github/` | CI: format, validate, guardrail and Lambda tests, scanners, read-only plans |

The hosts that use these roles are in
[homelab-iac-public](https://github.com/RobertFMCode/homelab-iac-public); comments that mention
`inventory/` or `roles/` point there.
