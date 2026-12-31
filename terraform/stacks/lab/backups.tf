# Off-host copies of the lab's backups (threat 13): each host may upload under
# its own prefix and nothing else (no read, list or delete); files are
# age-encrypted before upload and locked for 30 days in compliance mode.
locals {
  backup_hosts = ["services", "monitoring", "ca", "pve", "wazuh"]
}

module "backups" {
  source      = "../../modules/locked-bucket"
  name        = "lab-backups-${local.lab_account_id}"
  lock_days   = 30
  expire_days = 90
}

module "backup_writer" {
  source           = "../../modules/rolesanywhere-role"
  for_each         = toset(local.backup_hosts)
  name             = "lab-backup-writer-${each.key}"
  common_name      = "${each.key}.${var.zone_name}"
  trust_anchor_arn = aws_rolesanywhere_trust_anchor.lab_ca.arn
  policy_name      = "upload-only"
  policy_statements = [
    { Effect = "Allow", Action = "s3:PutObject", Resource = "${module.backups.arn}/${each.key}/*" },
  ]
}

resource "aws_rolesanywhere_profile" "backups" {
  name             = "lab-backup-writer"
  enabled          = true
  duration_seconds = 3600
  role_arns        = [for h in local.backup_hosts : module.backup_writer[h].arn]
}
