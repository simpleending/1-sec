package exposure

import (
	"fmt"
	"strings"
)

// Remediation is deterministic, offline next-step guidance for one finding.
// It never fetches external data, changes a host, or enables automatic isolation.
type Remediation struct {
	Action                 string `json:"action"`
	Summary                string `json:"summary"`
	IsolationAllowed       bool   `json:"isolation_allowed"`
	IsolationRefusedReason string `json:"isolation_refused_reason,omitempty"`
	DryRunOnly             bool   `json:"dry_run_only"`
}

var excludedClassWords = []struct {
	category string
	words    map[string]bool
}{
	{
		category: "plant/industrial control",
		words: map[string]bool{
			"plant": true, "ot": true, "ics": true, "scada": true, "plc": true,
			"safety": true, "sis": true, "esd": true, "substation": true,
			"switchgear": true, "breaker": true, "industrial": true, "hmi": true,
			"rtu": true, "dcs": true, "controller": true,
		},
	},
	{
		category: "medical/clinical",
		words: map[string]bool{
			"medical": true, "clinical": true, "patient": true, "hospital": true,
			"infusion": true, "ventilator": true, "healthcare": true, "mri": true,
			"telemetry": true, "defibrillator": true, "pacemaker": true,
		},
	},
	{
		category: "uplink/connection-carrying",
		words: map[string]bool{
			"uplink": true, "gateway": true, "router": true, "modem": true,
			"wan": true, "backhaul": true, "isp": true, "firewall": true,
			"core": true, "border": true,
		},
	},
}

// ExcludedDeviceClass reports whether automatic network isolation must be
// refused for a device based on its class, group, or name. Plant/OT equipment,
// medical devices, and the uplink carrying the owner's own connection are
// never isolated automatically.
func ExcludedDeviceClass(values ...string) (bool, string) {
	for _, raw := range values {
		lower := strings.ToLower(strings.TrimSpace(raw))
		if lower == "" {
			continue
		}
		tokens := strings.FieldsFunc(lower, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
		})
		for _, group := range excludedClassWords {
			for _, tok := range tokens {
				if group.words[tok] {
					return true, fmt.Sprintf("automatic network isolation is refused for %s devices (%s)", group.category, tok)
				}
			}
		}
	}
	return false, ""
}

// RemediationFor produces offline next-step advice for a finding.
// Unknown versions are never reported as safe.
func RemediationFor(f Finding, deviceClass string) Remediation {
	excluded, refusedReason := ExcludedDeviceClass(deviceClass, f.Group, f.AssetName, f.Asset)
	rem := Remediation{
		DryRunOnly: true,
	}

	switch f.Status {
	case StatusAffected:
		if f.FixedVersion != "" {
			restart := ""
			if f.RestartRequired != nil && *f.RestartRequired {
				restart = " A restart is required."
			}
			rem.Action = "install_update"
			rem.Summary = fmt.Sprintf("Install version %s for %s on %s.%s", f.FixedVersion, f.Component.Name, f.Asset, restart)
			if f.Mitigation != "" {
				rem.Summary += " Until updated, apply vendor mitigation: " + f.Mitigation
			}
			return rem
		}
		if f.Mitigation != "" || f.FixState == FixMitigation {
			rem.Action = "apply_mitigation"
			rem.Summary = fmt.Sprintf("Apply vendor mitigation or disable the affected feature on %s: %s", f.Asset, orDefault(f.Mitigation, "see vendor advisory"))
			return rem
		}
		return isolationAdvice(f, excluded, refusedReason, "Affected with no fixed version published.")

	case StatusNoFix:
		if f.Mitigation != "" {
			rem.Action = "apply_mitigation"
			rem.Summary = fmt.Sprintf("No vendor fix is available. Apply vendor mitigation or disable the affected feature on %s: %s", f.Asset, f.Mitigation)
			if excluded {
				rem.IsolationRefusedReason = refusedReason
			} else {
				rem.IsolationAllowed = true
				rem.Summary += " If mitigation is insufficient, consider moving it off the network via an approved response preset."
			}
			return rem
		}
		return isolationAdvice(f, excluded, refusedReason, "No vendor fix is available.")

	case StatusUnsupported:
		return isolationAdvice(f, excluded, refusedReason, "Vendor support has ended.")

	case StatusUnknown:
		rem.Action = "verify_version"
		rem.Summary = fmt.Sprintf("Installed version of %s on %s is unknown and must not be treated as safe. Verify the version and refresh the inventory.", f.Component.Name, f.Asset)
		return rem

	case StatusStale:
		rem.Action = "refresh_evidence"
		rem.Summary = fmt.Sprintf("Inventory evidence for %s is stale and cannot confirm safety. Refresh the inventory before taking action.", f.Asset)
		return rem

	case StatusReview:
		rem.Action = "review_evidence"
		rem.Summary = fmt.Sprintf("Conflicting or incomplete advisory evidence for %s on %s requires operator review before taking action.", f.Component.Name, f.Asset)
		return rem

	default:
		rem.Action = "none"
		rem.Summary = "No immediate remediation action required for this finding state."
		return rem
	}
}

func isolationAdvice(f Finding, excluded bool, refusedReason, lead string) Remediation {
	if excluded {
		return Remediation{
			Action:                 "manual_containment",
			Summary:                fmt.Sprintf("%s %s Plan a supervised maintenance window to segment or replace %s.", lead, capitalizeSentence(refusedReason)+".", f.Asset),
			IsolationAllowed:       false,
			IsolationRefusedReason: refusedReason,
			DryRunOnly:             true,
		}
	}
	return Remediation{
		Action:           "consider_isolation",
		Summary:          fmt.Sprintf("%s Move %s off the network or restrict access using an approved response preset (dry-run by default).", lead, f.Asset),
		IsolationAllowed: true,
		DryRunOnly:       true,
	}
}

func orDefault(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func capitalizeSentence(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
