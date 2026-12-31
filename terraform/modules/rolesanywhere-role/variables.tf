variable "name" {
  description = "Role name."
  type        = string
}

variable "common_name" {
  description = "The only certificate subject CN that may assume the role."
  type        = string
}

variable "trust_anchor_arn" {
  description = "The Roles Anywhere trust anchor holding the lab CA."
  type        = string
}

variable "policy_name" {
  description = "Name of the inline policy."
  type        = string
}

variable "policy_statements" {
  description = "The role's permissions, as IAM policy statements."
  type        = any
}
