#!/usr/bin/env python3
"""Build an in-toto SVR predicate from conftest + scan results."""
import json, hashlib, datetime
from pathlib import Path

results  = json.loads(Path("work/policy/results.json").read_text())
findings = json.loads(Path("work/scan/findings.json").read_text())

def _failures(r):
    v = r.get("failures", 0)
    return v if isinstance(v, int) else len(v or [])

passed = []
if all(_failures(r) == 0 for r in results if r.get("namespace") in ("scan.build", "")):
    passed.append("OCM_SCAN_NO_CRITICAL_OPEN")
if not any("privileged" in (f.get("title") or "").lower() for f in findings if f["resource"] == "podinfo-chart"):
    passed.append("OCM_SCAN_HELM_NO_PRIVILEGED")

predicate = {
    "verifier": {
        "id": "https://ocm.software/example-policies/v1",
        "policies": [{"uri": "policies/", "digest": {"sha256": hashlib.sha256(Path("policies/no-critical-open.rego").read_bytes()).hexdigest()}}],
    },
    "timeCreated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "properties": passed,
}
Path("work/verdict.json").write_text(json.dumps(predicate, indent=2))
print("properties:", passed)
