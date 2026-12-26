package exposure

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHardwareWatch32SyntheticDevices verifies offline exposure matching,
// deduplicated state-change alerting, remediation advice, excluded-class
// isolation refusal, near-miss non-matching, and last-good feed preservation
// across 32 synthetic devices without any network access.
func TestHardwareWatch32SyntheticDevices(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clock := now

	type devSpec struct {
		id          string
		name        string
		group       string
		deviceClass string
		vendor      string
		model       string
		version     string
		observed    time.Time
		category    string
	}

	specs := []devSpec{
		// 5 affected with published fix
		{id: "dev-aff-01", name: "Lobby Cam 1", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.2.0", observed: now.Add(-1 * time.Hour), category: "affected_fix"},
		{id: "dev-aff-02", name: "Lobby Cam 2", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.2.5", observed: now.Add(-1 * time.Hour), category: "affected_fix"},
		{id: "dev-aff-03", name: "Office AP 1", group: "wifi", deviceClass: "access_point", vendor: "acme", model: "routerx", version: "2.0.1", observed: now.Add(-2 * time.Hour), category: "affected_fix"},
		{id: "dev-aff-04", name: "Warehouse Sensor 1", group: "sensors", deviceClass: "sensor", vendor: "acme", model: "sensora", version: "3.1.0", observed: now.Add(-2 * time.Hour), category: "affected_fix"},
		{id: "dev-aff-05", name: "Branch Switch 1", group: "switching", deviceClass: "switch", vendor: "acme", model: "switchpro", version: "4.0.0", observed: now.Add(-2 * time.Hour), category: "affected_fix"},

		// 3 known exploited (including excluded device classes to verify refusal)
		{id: "dev-kev-01", name: "Main WAN Uplink", group: "edge", deviceClass: "uplink", vendor: "acme", model: "routerx", version: "2.0.0", observed: now.Add(-30 * time.Minute), category: "known_exploited"},
		{id: "dev-kev-02", name: "Turbine PLC 1", group: "plant", deviceClass: "plc", vendor: "acme", model: "plc5", version: "1.0.0", observed: now.Add(-30 * time.Minute), category: "known_exploited"},
		{id: "dev-kev-03", name: "Garage Cam 3", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.1.0", observed: now.Add(-30 * time.Minute), category: "known_exploited"},

		// 5 fixed / patched (must not alert)
		{id: "dev-fix-01", name: "Patched Cam 1", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.3.0", observed: now.Add(-1 * time.Hour), category: "fixed"},
		{id: "dev-fix-02", name: "Patched Cam 2", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.4.0", observed: now.Add(-1 * time.Hour), category: "fixed"},
		{id: "dev-fix-03", name: "Patched AP 1", group: "wifi", deviceClass: "access_point", vendor: "acme", model: "routerx", version: "2.1.0", observed: now.Add(-1 * time.Hour), category: "fixed"},
		{id: "dev-fix-04", name: "Patched Sensor 1", group: "sensors", deviceClass: "sensor", vendor: "acme", model: "sensora", version: "3.2.0", observed: now.Add(-1 * time.Hour), category: "fixed"},
		{id: "dev-fix-05", name: "Patched Switch 1", group: "switching", deviceClass: "switch", vendor: "acme", model: "switchpro", version: "4.1.0", observed: now.Add(-1 * time.Hour), category: "fixed"},

		// 4 affected with no fix (including medical & plant excluded classes + normal camera)
		{id: "dev-nofix-01", name: "Infusion Pump 1", group: "ward-a", deviceClass: "medical", vendor: "acme", model: "pump1", version: "1.0.0", observed: now.Add(-1 * time.Hour), category: "no_fix"},
		{id: "dev-nofix-02", name: "Boiler PLC 2", group: "ot", deviceClass: "plc", vendor: "acme", model: "plc5", version: "1.0.1", observed: now.Add(-1 * time.Hour), category: "no_fix"},
		{id: "dev-nofix-03", name: "Dock Cam 4", group: "cameras", deviceClass: "camera", vendor: "acme", model: "legacycam", version: "1.0.0", observed: now.Add(-1 * time.Hour), category: "no_fix"},
		{id: "dev-nofix-04", name: "Lobby Printer", group: "office", deviceClass: "printer", vendor: "acme", model: "legacycam", version: "1.0.2", observed: now.Add(-1 * time.Hour), category: "no_fix_mitigated"},

		// 3 support ended (unsupported)
		{id: "dev-eol-01", name: "Old Badge Reader", group: "access", deviceClass: "badge_reader", vendor: "acme", model: "oldbox", version: "0.9.0", observed: now.Add(-1 * time.Hour), category: "unsupported"},
		{id: "dev-eol-02", name: "Old Plant RTU", group: "plant", deviceClass: "rtu", vendor: "acme", model: "oldbox", version: "0.9.1", observed: now.Add(-1 * time.Hour), category: "unsupported"},
		{id: "dev-eol-03", name: "Old WAN Modem", group: "edge", deviceClass: "modem", vendor: "acme", model: "oldbox", version: "0.9.2", observed: now.Add(-1 * time.Hour), category: "unsupported"},

		// 3 stale inventory (older than 72h stale limit)
		{id: "dev-stale-01", name: "Stale Cam 1", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "1.2.0", observed: now.Add(-10 * 24 * time.Hour), category: "stale"},
		{id: "dev-stale-02", name: "Stale AP 1", group: "wifi", deviceClass: "access_point", vendor: "acme", model: "routerx", version: "2.0.1", observed: now.Add(-12 * 24 * time.Hour), category: "stale"},
		{id: "dev-stale-03", name: "Stale Sensor 1", group: "sensors", deviceClass: "sensor", vendor: "acme", model: "sensora", version: "3.1.0", observed: now.Add(-15 * 24 * time.Hour), category: "stale"},

		// 3 unknown version (must NEVER be shown as safe)
		{id: "dev-unk-01", name: "Unknown Cam 1", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam100", version: "", observed: now.Add(-1 * time.Hour), category: "unknown"},
		{id: "dev-unk-02", name: "Unknown AP 1", group: "wifi", deviceClass: "access_point", vendor: "acme", model: "routerx", version: "", observed: now.Add(-1 * time.Hour), category: "unknown"},
		{id: "dev-unk-03", name: "Unknown PLC 1", group: "plant", deviceClass: "plc", vendor: "acme", model: "plc5", version: "", observed: now.Add(-1 * time.Hour), category: "unknown"},

		// 6 near-miss similar vendor/product names (must NEVER false-match)
		{id: "dev-near-01", name: "Near Vendor", group: "cameras", deviceClass: "camera", vendor: "acmecorp", model: "cam100", version: "1.2.0", observed: now.Add(-1 * time.Hour), category: "near_miss"},
		{id: "dev-near-02", name: "Near Cam1000", group: "cameras", deviceClass: "camera", vendor: "acme", model: "cam1000", version: "1.2.0", observed: now.Add(-1 * time.Hour), category: "near_miss"},
		{id: "dev-near-03", name: "Near RouterX-Pro", group: "wifi", deviceClass: "access_point", vendor: "acme", model: "routerx-pro", version: "2.0.1", observed: now.Add(-1 * time.Hour), category: "near_miss"},
		{id: "dev-near-04", name: "Near PLC-50", group: "plant", deviceClass: "plc", vendor: "acme", model: "plc50", version: "1.0.0", observed: now.Add(-1 * time.Hour), category: "near_miss"},
		{id: "dev-near-05", name: "Near SwitchPro2", group: "switching", deviceClass: "switch", vendor: "acme", model: "switchpro2", version: "4.0.0", observed: now.Add(-1 * time.Hour), category: "near_miss"},
		{id: "dev-near-06", name: "Near SensorB", group: "sensors", deviceClass: "sensor", vendor: "acme", model: "sensorb", version: "3.1.0", observed: now.Add(-1 * time.Hour), category: "near_miss"},
	}

	if len(specs) != 32 {
		t.Fatalf("expected 32 synthetic devices, got %d", len(specs))
	}

	var assets []AssetConfig
	for _, s := range specs {
		assets = append(assets, AssetConfig{
			ID:          s.id,
			Name:        s.name,
			Group:       s.group,
			Kind:        "device",
			DeviceClass: s.deviceClass,
		})
	}

	cfg := Config{
		Enabled:            true,
		Tenant:             "lab-tenant",
		StaleAfterHours:    72,
		AdvisoryStaleHours: 72,
		Assets:             assets,
		Feeds: []FeedConfig{
			{Name: "acme-vendor", Authority: AuthorityVendor, Ecosystems: []string{"firmware:acme"}},
			{Name: "kev-local", Authority: AuthorityExploited},
		},
	}

	var mu sync.Mutex
	var alerts []AlertNotice
	mgr, err := Open(cfg, t.TempDir(), Options{
		Now: func() time.Time { return clock },
		OnAlert: func(n AlertNotice) {
			mu.Lock()
			alerts = append(alerts, n)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer mgr.Close()

	// Import local offline advisory snapshot covering all test product lines.
	vendorSnapshot := map[string]any{
		"format":       SnapshotFormat,
		"feed":         "acme-vendor",
		"generated_at": now.Add(-2 * time.Hour).Format(time.RFC3339),
		"complete":     true,
		"advisories": []map[string]any{
			{
				"id": "CVE-2026-1001", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Auth bypass in Acme Cam100 firmware",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "cam100"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "1.0.0"}, {"fixed": "1.3.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1002", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Remote command execution in Acme RouterX",
				"database_specific": map[string]any{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "routerx"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "2.0.0"}, {"fixed": "2.1.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1003", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Buffer overflow in Acme SensorA",
				"database_specific": map[string]any{"severity": "MEDIUM"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "sensora"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "3.0.0"}, {"fixed": "3.2.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1004", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Privilege escalation in Acme SwitchPro",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "switchpro"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "4.0.0"}, {"fixed": "4.1.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1005", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Unpatched Modbus flaw in Acme PLC5",
				"database_specific": map[string]any{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "plc5"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "1.0.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1006", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Unpatched network flaw in Acme Pump1",
				"database_specific": map[string]any{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "pump1"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "1.0.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1007", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "Unpatched RTSP flaw in Acme LegacyCam",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "legacycam"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "1.0.0"}}}},
				}},
			},
			{
				"id": "CVE-2026-1008", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
				"summary":           "End-of-life product Acme OldBox",
				"database_specific": map[string]any{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]any{"ecosystem": "firmware:acme", "name": "oldbox"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0.1.0"}}}},
				}},
			},
		},
		"statements": []map[string]any{
			{
				"id": "CVE-2026-1005", "ecosystem": "firmware:acme", "package": "plc5",
				"status": "affected_no_fix", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
			{
				"id": "CVE-2026-1006", "ecosystem": "firmware:acme", "package": "pump1",
				"status": "affected_no_fix", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
			{
				"id": "CVE-2026-1007", "ecosystem": "firmware:acme", "package": "legacycam",
				"status": "affected_no_fix", "mitigation": "Disable RTSP port 554 in device web settings",
				"modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
			{
				"id": "CVE-2026-1008", "ecosystem": "firmware:acme", "package": "oldbox",
				"status": "unsupported", "modified": now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
		},
	}
	rawVendor, _ := json.Marshal(vendorSnapshot)
	if _, err := mgr.ImportAdvisories("acme-vendor", rawVendor); err != nil {
		t.Fatalf("ImportAdvisories(acme-vendor) failed: %v", err)
	}

	// Import local KEV snapshot marking CVE-2026-1002 (RouterX) and CVE-2026-1005 (PLC5) as known exploited.
	kevSnapshot := map[string]any{
		"dateReleased": now.Add(-1 * time.Hour).Format(time.RFC3339),
		"count":        2,
		"vulnerabilities": []map[string]any{
			{"cveID": "CVE-2026-1002"},
			{"cveID": "CVE-2026-1005"},
		},
	}
	rawKEV, _ := json.Marshal(kevSnapshot)
	if _, err := mgr.ImportAdvisories("kev-local", rawKEV); err != nil {
		t.Fatalf("ImportAdvisories(kev-local) failed: %v", err)
	}

	// Import all 32 synthetic device firmware reports.
	for _, s := range specs {
		doc, _ := json.Marshal(map[string]any{
			"device_id":        s.id,
			"vendor":           s.vendor,
			"model":            s.model,
			"firmware_version": s.version,
			"observed_at":      s.observed.Format(time.RFC3339),
		})
		if _, err := mgr.ImportInventory(Import{
			Tenant:     "lab-tenant",
			Asset:      s.id,
			Format:     FormatFirmware,
			Label:      "inventory",
			ObservedAt: s.observed,
			Complete:   true,
			Document:   doc,
		}); err != nil {
			t.Fatalf("ImportInventory(%s) failed: %v", s.id, err)
		}
	}

	// 1. Verify summary counts and that unknown versions are NEVER counted as safe/covered.
	sum := mgr.Summary()
	if sum.Coverage.Enrolled != 32 {
		t.Fatalf("enrolled = %d, want 32", sum.Coverage.Enrolled)
	}
	if sum.Coverage.VersionUnknown != 3 {
		t.Fatalf("version_unknown = %d, want 3 (unknown must never be hidden)", sum.Coverage.VersionUnknown)
	}
	if sum.Coverage.Stale != 3 {
		t.Fatalf("stale assets = %d, want 3", sum.Coverage.Stale)
	}

	// 2. Verify near-miss similar names produced ZERO findings and ZERO alerts.
	page, err := mgr.Findings(Query{Limit: 200})
	if err != nil {
		t.Fatalf("Findings failed: %v", err)
	}
	byAsset := map[string]Finding{}
	for _, f := range page.Items {
		byAsset[f.Asset] = f
		if strings.HasPrefix(f.Asset, "dev-near-") {
			t.Errorf("near-miss device %s false-matched advisory %s (status=%s)", f.Asset, f.Advisory, f.Status)
		}
		if strings.HasPrefix(f.Asset, "dev-fix-") && open(f.Status) {
			t.Errorf("fixed device %s should not be open, got status=%s", f.Asset, f.Status)
		}
	}

	// 3. Verify unknown version devices are explicitly status=unknown (NEVER safe) and alerted.
	for _, id := range []string{"dev-unk-01", "dev-unk-02", "dev-unk-03"} {
		f, ok := byAsset[id]
		if !ok {
			t.Fatalf("expected finding for unknown-version device %s", id)
		}
		if f.Status != StatusUnknown {
			t.Errorf("%s status = %s, want %s", id, f.Status, StatusUnknown)
		}
		rem := RemediationFor(f, "")
		if rem.Action != "verify_version" || !strings.Contains(strings.ToLower(rem.Summary), "not be treated as safe") {
			t.Errorf("%s remediation = %+v, want explicit unknown-not-safe guidance", id, rem)
		}
	}

	// 4. Verify excluded device classes ALWAYS refuse automatic isolation.
	for _, tc := range []struct {
		id    string
		class string
	}{
		{"dev-kev-01", "uplink"},
		{"dev-kev-02", "plc"},
		{"dev-nofix-01", "medical"},
		{"dev-nofix-02", "plc"},
		{"dev-eol-02", "rtu"},
		{"dev-eol-03", "modem"},
	} {
		f, ok := byAsset[tc.id]
		if !ok {
			t.Fatalf("missing finding for %s", tc.id)
		}
		rem := RemediationFor(f, tc.class)
		if rem.IsolationAllowed {
			t.Errorf("excluded device %s (%s) must never allow automatic isolation", tc.id, tc.class)
		}
		if f.Status == StatusNoFix || f.Status == StatusUnsupported {
			if rem.IsolationRefusedReason == "" {
				t.Errorf("excluded device %s (%s) missing IsolationRefusedReason", tc.id, tc.class)
			}
		}
	}

	// Ordinary non-excluded EOL device allows opt-in dry-run isolation advice.
	if rem := RemediationFor(byAsset["dev-eol-01"], "badge_reader"); !rem.IsolationAllowed || !rem.DryRunOnly {
		t.Errorf("ordinary EOL device advice = %+v, want IsolationAllowed=true DryRunOnly=true", rem)
	}

	// 5. Verify deduplicated alerts: 1 per open device+advisory, 0 repeats when unchanged.
	mu.Lock()
	initialAlertCount := len(alerts)
	seenAlerts := slices.Clone(alerts)
	mu.Unlock()
	if initialAlertCount != 21 {
		// 5 affected_fix + 3 kev + 4 no_fix + 3 eol + 3 stale + 3 unknown = 21 open devices
		t.Errorf("initial alerts = %d, want 21", initialAlertCount)
	}
	for _, a := range seenAlerts {
		if strings.HasPrefix(a.AssetID, "dev-near-") || strings.HasPrefix(a.AssetID, "dev-fix-") {
			t.Errorf("unexpected alert for %s (%s)", a.AssetID, a.Kind)
		}
	}
	if repeated := mgr.EmitAlerts(); repeated != 0 {
		t.Errorf("unchanged EmitAlerts() emitted %d duplicate alerts, want 0", repeated)
	}

	// 6. State change triggers a new alert ONLY for the changed findings (mark CVE-2026-1001 as KEV).
	kevUpdate := map[string]any{
		"dateReleased": now.Format(time.RFC3339),
		"count":        3,
		"vulnerabilities": []map[string]any{
			{"cveID": "CVE-2026-1001"},
			{"cveID": "CVE-2026-1002"},
			{"cveID": "CVE-2026-1005"},
		},
	}
	rawKEVUpdate, _ := json.Marshal(kevUpdate)
	mu.Lock()
	alerts = nil
	mu.Unlock()
	if _, err := mgr.ImportAdvisories("kev-local", rawKEVUpdate); err != nil {
		t.Fatalf("ImportAdvisories(kev-local update) failed: %v", err)
	}
	mu.Lock()
	changedAlerts := slices.Clone(alerts)
	mu.Unlock()
	if len(changedAlerts) == 0 {
		t.Fatalf("expected state-change alerts when CVE-2026-1001 became known_exploited")
	}
	for _, a := range changedAlerts {
		if a.Advisory != "CVE-2026-1001" {
			t.Errorf("unrelated advisory %s re-alerted on CVE-2026-1001 KEV change", a.Advisory)
		}
	}

	// 7. Cut-off, damaged, oversized, or older feeds keep the last-good copy and show its age.
	for _, bad := range []struct {
		name string
		data []byte
	}{
		{"truncated", rawVendor[:len(rawVendor)/2]},
		{"damaged", []byte(`{"format":"onesec.advisory-snapshot/1","feed":"acme-vendor",BROKEN}`)},
		{"oversized", make([]byte, MaxDocument+1)},
	} {
		if _, err := mgr.ImportAdvisories("acme-vendor", bad.data); err == nil {
			t.Errorf("expected %s feed import to fail", bad.name)
		}
	}
	// Advance clock past feed stale threshold and verify last-good copy stays and is marked stale with GeneratedAt preserved.
	clock = now.Add(96 * time.Hour)
	afterBad := mgr.Summary()
	var acmeFeed *FeedView
	for i := range afterBad.Feeds {
		if afterBad.Feeds[i].Name == "acme-vendor" {
			acmeFeed = &afterBad.Feeds[i]
			break
		}
	}
	if acmeFeed == nil || acmeFeed.Records == 0 || acmeFeed.GeneratedAt == nil || acmeFeed.State != "stale" {
		t.Fatalf("last-good feed copy lost or age missing after bad imports: %+v", acmeFeed)
	}
	if wantGen := now.Add(-2 * time.Hour); !acmeFeed.GeneratedAt.Equal(wantGen) {
		t.Errorf("GeneratedAt = %v, want %v", acmeFeed.GeneratedAt, wantGen)
	}
}

func TestExcludedDeviceClassMatchesProtectedCategories(t *testing.T) {
	cases := []struct {
		values   []string
		excluded bool
	}{
		{[]string{"plc", "", ""}, true},
		{[]string{"", "plant-floor", ""}, true},
		{[]string{"medical", "", ""}, true},
		{[]string{"", "", "infusion-pump-01"}, true},
		{[]string{"uplink", "", ""}, true},
		{[]string{"", "wan-edge", ""}, true},
		{[]string{"router", "", ""}, true},
		{[]string{"camera", "lobby", "cam-01"}, false},
		{[]string{"printer", "office", "prn-02"}, false},
		{[]string{"sensor", "warehouse", "temp-03"}, false},
	}
	for _, tc := range cases {
		got, reason := ExcludedDeviceClass(tc.values...)
		if got != tc.excluded {
			t.Errorf("ExcludedDeviceClass(%v) = %v (%q), want %v", tc.values, got, reason, tc.excluded)
		}
		if got && reason == "" {
			t.Errorf("ExcludedDeviceClass(%v) returned true without a reason", tc.values)
		}
		_ = fmt.Sprint(reason)
	}
}
