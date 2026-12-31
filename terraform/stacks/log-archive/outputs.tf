output "bucket" {
  value = module.trail_bucket.id
}

output "trust_anchor_arn" {
  value = aws_rolesanywhere_trust_anchor.lab_ca.arn
}

output "trail_reader_profile_arn" {
  value = aws_rolesanywhere_profile.trail_reader.arn
}

output "trail_reader_role_arn" {
  value = module.trail_reader.arn
}
