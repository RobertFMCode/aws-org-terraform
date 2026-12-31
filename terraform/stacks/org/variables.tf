variable "profile" {
  description = "AWS CLI profile (SSO admin locally); empty in CI, which signs in through OIDC."
  type        = string
  default     = "lab-admin"
}

variable "account_emails" {
  description = "Root email of each member account (plus-addresses of the owner's mailbox)."
  type        = map(string)
  default = {
    log-archive = "aws-log@example.com"
    lab         = "aws-lab@example.com"
  }
}

variable "sso_user_name" {
  description = "The Identity Center user given access to the member accounts."
  type        = string
  default     = "admin"
}
