#!/usr/bin/env python3
"""normalize.py — SARIF → NormalizedFinding JSON, with optional VEX triage.

NormalizedFinding schema:
  id:        str    — CVE-..., KSV..., C-..., etc.
  category:  str    — vuln | misconfig
  severity:  str    — CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
  title:     str
  resource:  str    — OCM resource name
  location:  str    — package@version or file path
  triage:    str|None — null | not_affected | fixed | affected
"""

from __future__ import annotations
import argparse, json
from pathlib import Path

SARIF_LEVEL_TO_SEV = {"error": "CRITICAL", "warning": "HIGH", "note": "LOW", "none": "UNKNOWN"}


def _category(rule_id: str) -> str:
    if rule_id.startswith(("CVE-", "GHSA-", "DLA-", "DSA-")):
        return "vuln"
    return "misconfig"


def _severity(rule: dict, result: dict) -> str:
    # Kubescape puts severity in result properties
    for src in (result.get("properties") or {}, rule.get("properties") or {}):
        for key in ("priority-severity", "severity"):
            v = src.get(key, "")
            if v.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                return v.upper()
    # Trivy uses rule properties security-severity (CVSS numeric) → map to level
    level = result.get("level", "note")
    return SARIF_LEVEL_TO_SEV.get(level, "UNKNOWN")


def sarif_to_findings(sarif_path: str, resource: str) -> list[dict]:
    sarif = json.loads(Path(sarif_path).read_text())
    findings = []
    for run in sarif.get("runs", []):
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for ext in run["tool"].get("extensions", []):
            for r in ext.get("rules", []):
                rules[r["id"]] = r
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            rule = rules.get(rule_id, {})
            locs = result.get("locations", [])
            location = ""
            if locs:
                phys = locs[0].get("physicalLocation", {})
                location = phys.get("artifactLocation", {}).get("uri", "")
                if not location:
                    logi = locs[0].get("logicalLocations", [{}])
                    location = logi[0].get("fullyQualifiedName", "") if logi else ""
            title = (
                rule.get("shortDescription", {}).get("text")
                or rule.get("fullDescription", {}).get("text")
                or (result.get("message", {}) or {}).get("text", "")
            )
            findings.append({
                "id":       rule_id,
                "category": _category(rule_id),
                "severity": _severity(rule, result),
                "title":    (title or "")[:200],
                "resource": resource,
                "location": location,
                "triage":   None,
            })
    return findings


def apply_vex(findings: list[dict], vex_path: str, resource: str) -> None:
    vex = json.loads(Path(vex_path).read_text())
    statuses: dict[str, str] = {}
    for stmt in vex.get("statements", []):
        vuln = stmt.get("vulnerability", {})
        vid = vuln.get("name") or vuln.get("@id") or vuln.get("id", "")
        if vid:
            statuses[vid] = stmt.get("status", "")
    for f in findings:
        if f["resource"] == resource and f["triage"] is None:
            status = statuses.get(f["id"])
            if status:
                f["triage"] = status


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sarif",        action="append", default=[], metavar="FILE")
    parser.add_argument("--resource",     action="append", default=[], metavar="NAME")
    parser.add_argument("--vex",          action="append", default=[], metavar="FILE")
    parser.add_argument("--vex-resource", action="append", default=[], metavar="NAME")
    parser.add_argument("--out", default="-")
    args = parser.parse_args()

    if len(args.sarif) != len(args.resource):
        parser.error("each --sarif needs a matching --resource")

    all_findings: list[dict] = []
    for sarif_path, resource in zip(args.sarif, args.resource):
        if Path(sarif_path).exists():
            all_findings.extend(sarif_to_findings(sarif_path, resource))

    for vex_path, resource in zip(args.vex, args.vex_resource):
        if Path(vex_path).exists():
            apply_vex(all_findings, vex_path, resource)

    result = json.dumps(all_findings, indent=2)
    if args.out == "-":
        print(result)
    else:
        Path(args.out).write_text(result)


if __name__ == "__main__":
    main()
