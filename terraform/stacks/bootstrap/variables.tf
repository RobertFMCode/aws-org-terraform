variable "profile" {
  description = "AWS CLI profile (SSO admin locally); empty in CI, which signs in through OIDC."
  type        = string
  default     = "lab-admin"
}
