#!/usr/bin/env bash
# 4-attest.sh — Build SVR predicate, sign with cosign, attach to component.
set -euo pipefail

COMPONENT_DESC_REF="localhost:5002/component-descriptors/hackathon.ocm.software/example:1.0.0"

[[ -f cosign.key ]] || COSIGN_PASSWORD="" cosign generate-key-pair 2>/dev/null

# Build SVR predicate from policy results
python3 build_verdict.py

# Sign and attach as OCI referrer on the component descriptor
COSIGN_PASSWORD="" cosign attest \
  --predicate work/verdict.json \
  --type "https://in-toto.io/attestation/svr/v0.2" \
  --key cosign.key \
  --allow-insecure-registry \
  --yes \
  "${COMPONENT_DESC_REF}"
