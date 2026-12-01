#!/usr/bin/env bash
# 2-scan.sh — Run Trivy and Kubescape, normalise output to NormalizedFinding JSON.
set -euo pipefail

mkdir -p work/scan

# Trivy: scan nginx image for CVEs
trivy image \
  --format sarif --no-progress \
  --output work/scan/nginx-image.sarif.json \
  nginx:1.14.2 2>/dev/null

# Trivy: scan kubectl SBOM; VEX suppresses not-affected findings
trivy sbom \
  --format sarif --no-progress \
  --vex work/attestations/kubectl-vex.json \
  --output work/scan/kubectl.sarif.json \
  work/attestations/kubectl-sbom.cdx.json 2>/dev/null || true

# Kubescape: scan podinfo Helm chart (appends .sarif to the output path)
kubescape scan \
  --format sarif \
  --output work/scan/podinfo-chart \
  work/chart/podinfo/ 2>/dev/null || true

# Normalise all SARIF → NormalizedFinding JSON
python3 normalize.py \
  --sarif work/scan/nginx-image.sarif.json  --resource nginx-image   \
  --sarif work/scan/kubectl.sarif.json      --resource kubectl        \
  --sarif work/scan/podinfo-chart.sarif     --resource podinfo-chart  \
  --vex   work/attestations/kubectl-vex.json --vex-resource kubectl   \
  --out   work/scan/findings.json
