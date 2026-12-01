#!/usr/bin/env bash
# 9-registry-down.sh — Stop and remove the local OCI registry container.
#
# Usage:  ./9-registry-down.sh

set -euo pipefail

docker rm -f ocm-demo-registry 2>/dev/null && echo "Registry stopped." || echo "Registry container not found."
