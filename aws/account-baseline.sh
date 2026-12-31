#!/usr/bin/env bash
# Account-wide hardening that costs nothing (Prowler and ScoutSuite findings,
# Dec 18) in the management account. Safe to re-run: every step sets a state
# rather than adding to it. terraform/stacks/management imports and keeps the
# account-wide parts; the per-region EBS and security group steps stay here.
#   aws sso login --profile lab-admin && aws/account-baseline.sh
set -euo pipefail
P=${PROFILE:-lab-admin}
ACCOUNT=$(aws sts get-caller-identity --profile "$P" --query Account --output text)
REGIONS=$(aws ec2 describe-regions --profile "$P" --query 'Regions[].RegionName' --output text)
SSO_FILTER='{"resource":{"contains":["role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_"]},"principal.Federated":{"contains":[":saml-provider/AWSSSO_"]},"isPublic":{"eq":["false"]}}'

echo "S3 Block Public Access for the whole account"
aws s3control put-public-access-block --profile "$P" --account-id "$ACCOUNT" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

echo "IAM password policy (only IAM users have passwords; people sign in through Identity Center)"
aws iam update-account-password-policy --profile "$P" --minimum-password-length 14 \
  --require-symbols --require-numbers --require-uppercase-characters \
  --require-lowercase-characters --password-reuse-prevention 24 --allow-users-to-change-password

for r in $REGIONS; do
  echo "$r: EBS encryption by default, Access Analyzer and its SSO archive rule, empty default security group"
  aws ec2 enable-ebs-encryption-by-default --profile "$P" --region "$r" >/dev/null
  if [ -z "$(aws accessanalyzer list-analyzers --profile "$P" --region "$r" --type ACCOUNT --query 'analyzers[].name' --output text)" ]; then
    aws accessanalyzer create-analyzer --profile "$P" --region "$r" \
      --analyzer-name lab-external-access --type ACCOUNT >/dev/null   # external access: free
  fi
  # The Identity Center roles trust the account's own SAML provider: that's how
  # SSO sign-in works, not outside access. Archive those findings now and later;
  # anything public, or any other principal, still shows up.
  if aws accessanalyzer get-archive-rule --profile "$P" --region "$r" --analyzer-name lab-external-access \
       --rule-name identity-center-sso >/dev/null 2>&1; then verb=update; else verb=create; fi
  aws accessanalyzer "$verb-archive-rule" --profile "$P" --region "$r" --analyzer-name lab-external-access \
    --rule-name identity-center-sso --filter "$SSO_FILTER"
  aws accessanalyzer apply-archive-rule --profile "$P" --region "$r" \
    --analyzer-arn "arn:aws:access-analyzer:$r:$ACCOUNT:analyzer/lab-external-access" --rule-name identity-center-sso
  # The default group can't be deleted; with no rules, anything put in it by
  # mistake gets no traffic. Nothing used it in any region on Dec 18.
  for g in $(aws ec2 describe-security-groups --profile "$P" --region "$r" \
               --filters Name=group-name,Values=default --query 'SecurityGroups[].GroupId' --output text); do
    in=$(aws ec2 describe-security-groups --profile "$P" --region "$r" --group-ids "$g" --query 'SecurityGroups[0].IpPermissions')
    out=$(aws ec2 describe-security-groups --profile "$P" --region "$r" --group-ids "$g" --query 'SecurityGroups[0].IpPermissionsEgress')
    [ "$in" != "[]" ] && aws ec2 revoke-security-group-ingress --profile "$P" --region "$r" --group-id "$g" --ip-permissions "$in" >/dev/null
    [ "$out" != "[]" ] && aws ec2 revoke-security-group-egress --profile "$P" --region "$r" --group-id "$g" --ip-permissions "$out" >/dev/null
  done
done
echo done
