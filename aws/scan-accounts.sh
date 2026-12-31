#!/usr/bin/env bash
# Prowler and ScoutSuite scans of the three Organization accounts, each with
# its read-only SecurityAuditReadOnly profile (see README for the profiles).
#   aws sso login --profile lab && aws/scan-accounts.sh [management|log-archive|lab ...]
# OUT=<earlier run folder> adds accounts to an earlier run.
set -euo pipefail
OUT=${OUT:-$HOME/aws-scans/$(date +%Y%m%d-%H%M)}
declare -A PROFILE=([management]=lab [log-archive]=lab-audit-logarchive [lab]=lab-audit-member)
NAMES=("$@")
[ ${#NAMES[@]} -gt 0 ] || NAMES=(management log-archive lab)
for name in "${NAMES[@]}"; do
  [ -n "${PROFILE[$name]:-}" ] || { echo "unknown account: $name (management, log-archive or lab)" >&2; exit 2; }
done
mkdir -p "$OUT"

# The scanners make thousands of DNS lookups (every region's endpoints), and
# Pi-hole rate-limits a client past 1000 a minute: on Dec 28 that blocked the
# laptop's DNS mid-scan and the later scans failed to sign in. Pause between
# steps and wait until DNS answers again.
dns_ok() {
  sleep "${PAUSE:-75}"
  for _ in $(seq 1 30); do
    getent hosts sts.us-east-1.amazonaws.com >/dev/null && return 0
    sleep 10
  done
  echo "DNS still not answering; stopping" >&2
  exit 1
}

missing=()
for name in "${NAMES[@]}"; do
  p=${PROFILE[$name]}
  echo "== $name ($p)"
  dns_ok
  # Both tools exit non-zero when they find issues, so judge each run by its report.
  prowler aws --profile "$p" -M csv html json-ocsf -o "$OUT/prowler" -F "prowler-$name" \
    >"$OUT/prowler-$name.log" 2>&1 || true
  [ -s "$OUT/prowler/prowler-$name.csv" ] || missing+=("prowler-$name")
  dns_ok
  scout aws --profile "$p" --no-browser --report-dir "$OUT/scout-$name" \
    >"$OUT/scout-$name.log" 2>&1 || true
  ls "$OUT/scout-$name"/*.html >/dev/null 2>&1 || missing+=("scout-$name")
done

echo "== Prowler FAIL counts"
for f in "$OUT"/prowler/prowler-*.csv; do
  [ -e "$f" ] && printf '%s: %s\n' "$(basename "$f" .csv)" "$(grep -c ';FAIL;' "$f" || true)"
done
echo "Reports in $OUT"
if [ ${#missing[@]} -gt 0 ]; then
  echo "No report from: ${missing[*]} (see its .log)" >&2
  exit 1
fi
