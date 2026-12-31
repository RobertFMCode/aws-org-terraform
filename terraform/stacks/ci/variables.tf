variable "profile" {
  description = "AWS CLI profile (SSO admin locally); empty in CI, which signs in through OIDC."
  type        = string
  default     = "lab-admin"
}

variable "member_role_name" {
  description = "Role assumed in the member account: OrganizationAccountAccessRole locally, lab-terraform-plan in CI."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "github_repo" {
  description = <<-EOT
    The only repository whose workflows may sign in, as GitHub's immutable OIDC
    subject names it: owner@owner-id/repo@repo-id. The IDs stop a deleted and
    re-created repository of the same name from matching.
    (gh api repos/OWNER/REPO/actions/oidc/customization/sub)
  EOT
  type        = string
  default     = "OWNER@OWNER-ID/REPO@REPO-ID"
}
