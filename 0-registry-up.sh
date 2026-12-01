#!/usr/bin/env bash
# 0-registry-up.sh — Start a local OCI registry and push the sample component.
set -euo pipefail

REGISTRY="localhost:5002"
COMPONENT_REF="oci::http://${REGISTRY}//hackathon.ocm.software/example:1.0.0"

if ! curl -sf "http://${REGISTRY}/v2/" >/dev/null 2>&1; then
  docker run -d --name ocm-demo-registry -p 5002:5000 registry:2
fi

rm -rf work/ctf
ocm add componentversions \
  --repository work/ctf \
  --constructor component-constructor.yaml \
  --component-version-conflict-policy replace \
  --skip-reference-digest-processing

ocm transfer componentversion \
  "work/ctf//hackathon.ocm.software/example:1.0.0" \
  "oci::http://${REGISTRY}"

echo "Component: ${COMPONENT_REF}"
