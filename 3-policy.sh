#!/usr/bin/env bash
# 3-policy.sh — Evaluate Rego policies against normalised findings with conftest.
set -euo pipefail

mkdir -p work/policy

conftest test \
  --policy policies/ \
  --all-namespaces \
  --output json \
  work/scan/findings.json > work/policy/results.json 2>/dev/null || true
