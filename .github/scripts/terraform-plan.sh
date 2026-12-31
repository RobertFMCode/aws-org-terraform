#!/usr/bin/env bash
# Plans every stack with the read-only CI roles and checks each plan with the
# OPA guardrails. Never locks or writes state. Exit 2 from a plan means changes:
# expected on a pull request, drift on the weekly run (which then fails).
# The plan JSON can hold sensitive values, so it is checked and deleted, never
# printed or uploaded.
set -euo pipefail
drift=0 failed=0
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
printf '| Stack | Plan | Guardrails |\n| --- | --- | --- |\n' >> "$summary"
for d in terraform/stacks/bootstrap terraform/stacks/management terraform/stacks/org \
         terraform/stacks/log-archive terraform/stacks/lab terraform/stacks/ci; do
  s=${d##*/}
  echo "::group::$s"
  terraform -chdir="$d" init -input=false -lockfile=readonly -backend-config=../../backend.hcl >/dev/null
  rc=0
  terraform -chdir="$d" plan -input=false -lock=false -no-color -detailed-exitcode -out=tfplan | tee "$RUNNER_TEMP/$s.txt" || rc=$?
  if [ "$rc" = 1 ]; then
    failed=1; echo "| $s | error | not run |" >> "$summary"; echo "::endgroup::"; continue
  fi
  [ "$rc" = 2 ] && drift=1
  result=$(grep -E '^(Plan:|No changes\.)' "$RUNNER_TEMP/$s.txt" | head -1 | sed 's/ Your infrastructure matches the configuration\.//')
  terraform -chdir="$d" show -json tfplan > "$RUNNER_TEMP/plan.json"
  if conftest test --no-color --policy policy/terraform "$RUNNER_TEMP/plan.json"; then g=pass; else g=FAIL; failed=1; fi
  rm -f "$RUNNER_TEMP/plan.json" "$d/tfplan"
  echo "| $s | ${result:-?} | $g |" >> "$summary"
  echo "::endgroup::"
done
if [ "$failed" = 1 ]; then echo "::error::A plan failed or broke a guardrail"; exit 1; fi
if [ "$drift" = 1 ] && [ "${GITHUB_EVENT_NAME:-}" = schedule ]; then
  echo "::error::Drift: AWS differs from main (see the summary)"; exit 1
fi
