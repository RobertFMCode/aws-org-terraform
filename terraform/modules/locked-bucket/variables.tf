variable "name" {
  description = "Bucket name (globally unique)."
  type        = string
}

variable "lock_days" {
  description = "Days each new object is locked in compliance mode; null for no Object Lock."
  type        = number
  default     = null
}

variable "expire_days" {
  description = "Days before current objects expire; null to keep them."
  type        = number
  default     = null
}

variable "noncurrent_days" {
  description = "Days before an overwritten or deleted version is removed (once unlocked)."
  type        = number
  default     = 1
}

variable "policy_statements" {
  description = "Bucket policy statements added after the TLS-only deny."
  type        = any
  default     = []
}
