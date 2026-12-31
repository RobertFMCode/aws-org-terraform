output "trust_anchor_arn" {
  value = aws_rolesanywhere_trust_anchor.lab_ca.arn
}

output "zone_id" {
  value = aws_route53_zone.lab.zone_id
}

output "name_servers" {
  description = "The NS records for \"lab\" at the registrar."
  value       = aws_route53_zone.lab.name_servers
}

output "dns_profile_arn" {
  value = aws_rolesanywhere_profile.dns.arn
}

output "dns_role_arn" {
  value = module.dns_acme.arn
}

output "backup_bucket" {
  value = module.backups.id
}

output "backup_profile_arn" {
  value = aws_rolesanywhere_profile.backups.arn
}

output "backup_role_arns" {
  value = { for h, m in module.backup_writer : h => m.arn }
}

output "heartbeat_profile_arn" {
  value = aws_rolesanywhere_profile.heartbeat.arn
}

output "heartbeat_role_arn" {
  value = module.heartbeat_writer.arn
}
