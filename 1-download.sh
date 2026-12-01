#!/usr/bin/env bash
# 1-download.sh — Download SBOMs, VEX, and the Helm chart from the OCM component.
#
# production:
#   ocm download resource  ... --identity name=podinfo-chart --output work/chart/
#   ocm download attestation ... --all-resources --type sbom
#   ocm download attestation ... --all-resources --type vex
#
# mocked: SBOMs and VEX are pre-authored in attestations/; chart pulled via ocm.
set -euo pipefail

mkdir -p work/attestations work/chart

# Download the Helm chart for scanning (helm pull is simpler than pulling the OCI image)
if [[ ! -d work/chart/podinfo ]]; then
  helm repo add stefanprodan https://stefanprodan.github.io/podinfo 2>/dev/null || true
  helm pull stefanprodan/podinfo --version 6.7.0 --untar --untardir work/chart
fi

# Mock: copy pre-authored SBOMs and VEX (stand-in for ocm download attestation)
cp attestations/* work/attestations/
