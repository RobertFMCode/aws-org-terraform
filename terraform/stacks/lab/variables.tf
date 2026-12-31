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

variable "alert_email" {
  description = "Where the heartbeat alarm emails (TF_VAR_alert_email; kept out of the repo)."
  type        = string
  sensitive   = true
}

variable "zone_name" {
  description = "The lab's own DNS zone, delegated from the registrar."
  type        = string
  default     = "lab.example.com"
}
