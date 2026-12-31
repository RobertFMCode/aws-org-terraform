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
