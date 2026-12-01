# policies/no-critical-open.rego
package scan.build
import rego.v1

_open(f) if f.triage == null       # no VEX statement
_open(f) if f.triage == "affected" # VEX confirms exploitable

deny contains msg if {
    input.category == "vuln"
    input.severity == "CRITICAL"
    _open(input)
    msg := sprintf("no-critical-open: CRITICAL vuln %v in %v (triage: %v)", [input.id, input.resource, input.triage])
}

warn contains msg if {
    input.category == "vuln"
    input.severity == "HIGH"
    _open(input)
    msg := sprintf("no-high-open: HIGH vuln %v in %v (triage: %v)", [input.id, input.resource, input.triage])
}
