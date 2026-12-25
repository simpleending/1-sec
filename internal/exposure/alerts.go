package exposure

import (
	"fmt"
	"strings"
)

// AlertNotice is a deduplicated, state-change alert emitted for an open
// exposure finding. One notice is emitted per asset/component/advisory and
// repeated only when the finding's material state changes.
type AlertNotice struct {
	Key            string
	Fingerprint    string
	Kind           string // update_available, known_exploited, no_fix, support_ended, version_unknown, evidence_stale, review_required
	Severity       string
	Title          string
	Description    string
	AssetID        string
	AssetName      string
	AssetKind      string
	AssetGroup     string
	DeviceClass    string
	Component      string
	Version        string
	Advisory       string
	Status         string
	FixState       string
	FixedVersion   string
	KnownExploited bool
	Advice         Remediation
}

// EmitAlerts inspects the current exposure state and delivers deduplicated
// AlertNotices through Options.OnAlert for every new or materially changed
// open finding. Returns the number of alerts emitted.
func (m *Manager) EmitAlerts() int {
	if m == nil || m.opts.OnAlert == nil {
		return 0
	}
	s := m.current.Load()
	if s == nil {
		return 0
	}
	now := m.opts.Now().UTC()

	var pending []AlertNotice
	activeKeys := make(map[string]bool, len(s.rows))

	m.alertMu.Lock()
	if m.alerted == nil {
		m.alerted = make(map[string]string)
	}
	for _, w := range s.rows {
		f := m.finding(s, w, now)
		if !open(f.Status) {
			delete(m.alerted, w.key)
			continue
		}
		if f.Decision != nil {
			// Active acknowledged/snoozed review suppresses repeated alerting
			// until the decision expires or is superseded by new evidence.
			activeKeys[w.key] = true
			continue
		}
		activeKeys[w.key] = true

		notice := buildAlertNotice(f, w.key, w.asset.DeviceClass)
		if m.alerted[w.key] == notice.Fingerprint {
			continue
		}
		if len(m.alerted) < maxFindings {
			m.alerted[w.key] = notice.Fingerprint
		}
		pending = append(pending, notice)
	}
	for k := range m.alerted {
		if !activeKeys[k] {
			delete(m.alerted, k)
		}
	}
	m.alertMu.Unlock()

	for _, n := range pending {
		m.opts.OnAlert(n)
	}
	return len(pending)
}

func buildAlertNotice(f Finding, key, deviceClass string) AlertNotice {
	advice := RemediationFor(f, deviceClass)
	kind, title, severity := classifyExposureAlert(f)

	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s %s) matched %s with status %s.",
		f.Asset, f.Component.Name, orDefault(f.Component.Version, "version unknown"), f.Advisory, strings.ReplaceAll(f.Status, "_", " "))
	if f.KnownExploited {
		b.WriteString(" Marked as known exploited in imported advisory catalog.")
	}
	if f.AdvisoryStale {
		b.WriteString(" Advisory data is stale.")
	}
	b.WriteString(" Next step: ")
	b.WriteString(advice.Summary)

	fp := fmt.Sprintf("%s|%s|%s|%t|%s|%s|%s|%t",
		f.Status, kind, severity, f.KnownExploited, f.FixState, f.FixedVersion, f.Mitigation, f.AdvisoryStale)

	return AlertNotice{
		Key:            key,
		Fingerprint:    fp,
		Kind:           kind,
		Severity:       severity,
		Title:          title,
		Description:    b.String(),
		AssetID:        f.Asset,
		AssetName:      f.AssetName,
		AssetKind:      f.AssetKind,
		AssetGroup:     f.Group,
		DeviceClass:    deviceClass,
		Component:      f.Component.Name,
		Version:        f.Component.Version,
		Advisory:       f.Advisory,
		Status:         f.Status,
		FixState:       f.FixState,
		FixedVersion:   f.FixedVersion,
		KnownExploited: f.KnownExploited,
		Advice:         advice,
	}
}

func classifyExposureAlert(f Finding) (kind, title, severity string) {
	sev := f.Severity
	if sev == "" || sev == "unknown" || sev == "none" {
		sev = "medium"
	}
	if f.KnownExploited && (f.Status == StatusAffected || f.Status == StatusNoFix || f.Status == StatusUnsupported) {
		if severityRank[sev] < severityRank["high"] {
			sev = "high"
		}
		return "known_exploited", fmt.Sprintf("Known Exploited Exposure: %s on %s", f.Advisory, f.Asset), sev
	}
	switch f.Status {
	case StatusAffected:
		if f.FixedVersion != "" || f.FixState == FixVersion {
			return "update_available", fmt.Sprintf("Update Available: %s on %s", f.Component.Name, f.Asset), sev
		}
		if f.FixState == FixNone {
			return "no_fix", fmt.Sprintf("Exposed With No Fix: %s on %s", f.Component.Name, f.Asset), sev
		}
		return "update_available", fmt.Sprintf("Exposure Affected: %s on %s", f.Component.Name, f.Asset), sev
	case StatusNoFix:
		return "no_fix", fmt.Sprintf("Exposed With No Fix: %s on %s", f.Component.Name, f.Asset), sev
	case StatusUnsupported:
		return "support_ended", fmt.Sprintf("Support Ended: %s on %s", f.Component.Name, f.Asset), sev
	case StatusUnknown:
		return "version_unknown", fmt.Sprintf("Version Unknown (Not Safe): %s on %s", f.Component.Name, f.Asset), "medium"
	case StatusStale:
		return "evidence_stale", fmt.Sprintf("Stale Exposure Inventory: %s", f.Asset), "low"
	default:
		return "review_required", fmt.Sprintf("Exposure Review Required: %s on %s", f.Advisory, f.Asset), sev
	}
}
