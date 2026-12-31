# The lab's own zone (fix 13): only ACME challenge records, so the credential
# Caddy uses for Let's Encrypt can't touch the main domain. Lab names resolve
# inside the house (Pi-hole); this zone holds no address records.
resource "aws_route53_zone" "lab" {
  #checkov:skip=CKV2_AWS_38:no DNSSEC: signing needs a KMS key (a monthly fee) and the zone holds only short-lived ACME TXT records
  #checkov:skip=CKV2_AWS_39:no query logging: only Let's Encrypt queries this zone, and its records are public by nature
  name    = var.zone_name
  comment = "The lab's own zone (fix 13); only ACME challenge records"
}

module "dns_acme" {
  source           = "../../modules/rolesanywhere-role"
  name             = "lab-dns-acme"
  common_name      = "services.${var.zone_name}"
  trust_anchor_arn = aws_rolesanywhere_trust_anchor.lab_ca.arn
  policy_name      = "acme-challenge-only"
  policy_statements = [
    {
      Sid      = "ChallengeRecordsOnly"
      Effect   = "Allow"
      Action   = "route53:ChangeResourceRecordSets"
      Resource = aws_route53_zone.lab.arn
      Condition = {
        "ForAllValues:StringEquals" = { "route53:ChangeResourceRecordSetsRecordTypes" = ["TXT"] }
        "ForAllValues:StringLike" = {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames" = [
            "_acme-challenge.${var.zone_name}",
            "_acme-challenge.*.${var.zone_name}",
          ]
        }
      }
    },
    { Sid = "ReadTheZone", Effect = "Allow", Action = "route53:ListResourceRecordSets", Resource = aws_route53_zone.lab.arn },
    { Sid = "WatchChanges", Effect = "Allow", Action = "route53:GetChange", Resource = "arn:aws:route53:::change/*" },
    # ListHostedZonesByName takes no resource; it reads zone names only.
    { Sid = "FindTheZone", Effect = "Allow", Action = "route53:ListHostedZonesByName", Resource = "*" },
  ]
}

resource "aws_rolesanywhere_profile" "dns" {
  name             = "lab-dns"
  enabled          = true
  duration_seconds = 3600
  role_arns        = [module.dns_acme.arn]
}
