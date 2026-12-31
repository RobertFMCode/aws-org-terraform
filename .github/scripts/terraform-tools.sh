#!/usr/bin/env bash
# Installs the pinned Terraform and conftest into $RUNNER_TEMP/bin and puts it
# on the PATH. Versions and checksums come from the workflow's env (verified
# against HashiCorp's signed SHA256SUMS and the conftest release checksums when
# updated).
set -euo pipefail
cd "$RUNNER_TEMP"
curl -sfLo tf.zip "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip"
echo "${TERRAFORM_SHA256}  tf.zip" | sha256sum -c -
base="https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}"
curl -sfLo cf.tgz "$base/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz"
echo "${CONFTEST_SHA256}  cf.tgz" | sha256sum -c -
mkdir -p bin && unzip -q tf.zip terraform -d bin && tar -xzf cf.tgz -C bin conftest
echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
