package core

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
	"github.com/rs/zerolog"
)

func TestExposureAlertsRouteToPipelineAndRefuseExcludedIsolation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cfg := DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	cfg.Alerts.EnableConsole = false
	cfg.Exposure = exposure.Config{
		Enabled:  true,
		Tenant:   "local-lab",
		StateDir: t.TempDir(),
		Assets: []exposure.AssetConfig{
			{ID: "plc-boiler-1", Name: "Boiler PLC", Group: "plant", Kind: "device", DeviceClass: "plc"},
			{ID: "pump-icu-1", Name: "ICU Infusion Pump", Group: "medical", Kind: "device", DeviceClass: "medical"},
			{ID: "wan-gw-1", Name: "Main Uplink Router", Group: "edge", Kind: "device", DeviceClass: "uplink"},
			{ID: "cam-dock-1", Name: "Dock Camera", Group: "cameras", Kind: "device", DeviceClass: "camera"},
		},
		Feeds: []exposure.FeedConfig{
			{Name: "vendor-local", Authority: exposure.AuthorityVendor, Ecosystems: []string{"firmware:acme"}},
		},
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer func() { _ = eng.Exposure.Close() }()

	snap, _ := json.Marshal(map[string]any{
		"format":       exposure.SnapshotFormat,
		"feed":         "vendor-local",
		"generated_at": now.Add(-10 * time.Minute).Format(time.RFC3339),
		"complete":     true,
		"advisories": []map[string]any{{
			"id":       "CVE-2026-9901",
			"modified": now.Add(-10 * time.Minute).Format(time.RFC3339),
			"summary":  "Unpatched firmware flaw",
			"database_specific": map[string]any{
				"severity": "CRITICAL",
			},
			"affected": []map[string]any{{
				"package": map[string]any{"ecosystem": "firmware:acme", "name": "box"},
				"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "1.0.0"}}}},
			}},
		}},
		"statements": []map[string]any{{
			"id":        "CVE-2026-9901",
			"ecosystem": "firmware:acme",
			"package":   "box",
			"status":    "affected_no_fix",
			"modified":  now.Add(-10 * time.Minute).Format(time.RFC3339),
		}},
	})
	if _, err := eng.Exposure.ImportAdvisories("vendor-local", snap); err != nil {
		t.Fatalf("ImportAdvisories failed: %v", err)
	}

	for _, id := range []string{"plc-boiler-1", "pump-icu-1", "wan-gw-1", "cam-dock-1"} {
		doc, _ := json.Marshal(map[string]any{
			"device_id":        id,
			"vendor":           "acme",
			"model":            "box",
			"firmware_version": "1.0.0",
			"observed_at":      now.Add(-5 * time.Minute).Format(time.RFC3339),
		})
		if _, err := eng.Exposure.ImportInventory(exposure.Import{
			Tenant:     "local-lab",
			Asset:      id,
			Format:     exposure.FormatFirmware,
			Label:      "test",
			ObservedAt: now.Add(-5 * time.Minute),
			Complete:   true,
			Document:   doc,
		}); err != nil {
			t.Fatalf("ImportInventory(%s) failed: %v", id, err)
		}
	}

	got := eng.Pipeline.GetAlerts(SeverityInfo, 20)
	if len(got) != 4 {
		t.Fatalf("pipeline alerts = %d, want 4", len(got))
	}
	for _, a := range got {
		if a.Module != "exposure" || !a.ObservationOnly {
			t.Errorf("unexpected alert module=%s observation_only=%v", a.Module, a.ObservationOnly)
		}
		if len(a.Mitigations) == 0 {
			t.Errorf("alert %s missing remediation mitigation advice", a.ID)
		}
	}

	// Re-emitting without state change must not duplicate alerts.
	if n := eng.Exposure.EmitAlerts(); n != 0 {
		t.Fatalf("EmitAlerts() emitted %d duplicate alerts", n)
	}
	if len(eng.Pipeline.GetAlerts(SeverityInfo, 20)) != 4 {
		t.Fatalf("pipeline alert count changed on unchanged re-evaluation")
	}

	// Verify isolation refusal guardrail on excluded device classes in BOTH live and dry-run modes.
	commandsRun := 0
	fakeRunner := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		commandsRun++
		return nil, nil
	}

	for _, dryRun := range []bool{true, false} {
		reCfg := DefaultConfig()
		reCfg.Bus.DataDir = t.TempDir()
		reCfg.Enforcement = &EnforcementConfig{
			Enabled: true,
			DryRun:  dryRun,
			Policies: map[string]ResponsePolicyYAML{
				"iot_shield": {
					Enabled:          true,
					MinSeverity:      "HIGH",
					CooldownSeconds:  0,
					MaxActionsPerMin: 20,
					DryRun:           dryRun,
					Actions: []ResponseRuleYAML{
						{Action: string(ActionBlockIP), MinSeverity: "HIGH", Params: map[string]string{"duration": "15m"}},
						{Action: string(ActionDropConnection), MinSeverity: "HIGH"},
					},
				},
			},
		}
		re := NewResponseEngine(zerolog.Nop(), nil, NewAlertPipeline(zerolog.Nop(), 100), reCfg)
		re.blocks.goos = "linux"
		re.blocks.run = fakeRunner
		re.started = true

		for _, excluded := range []struct {
			name, class, ip string
		}{
			{"plant-plc", "plc", "203.0.113.10"},
			{"medical-pump", "medical", "203.0.113.11"},
			{"uplink-router", "uplink", "203.0.113.12"},
		} {
			ev := NewSecurityEvent("iot_shield", "device_advisory_match", SeverityCritical, "no fix")
			ev.SourceIP = excluded.ip
			al := NewAlert(ev, "No fix on "+excluded.name, "desc")
			al.Metadata["device_class"] = excluded.class
			al.Metadata["asset_id"] = excluded.name
			re.handleAlert(al)
		}

		records := re.GetRecords(20, "")
		if len(records) != 6 {
			t.Fatalf("dryRun=%v: expected 6 response records (3 devices x 2 actions), got %d", dryRun, len(records))
		}
		for _, rec := range records {
			if rec.Status != ActionStatusSkipped {
				t.Errorf("dryRun=%v action=%s: status = %s, want SKIPPED (refused for excluded class); details=%q", dryRun, rec.Action, rec.Status, rec.Details)
			}
			if !strings.Contains(strings.ToLower(rec.Details), "refused") {
				t.Errorf("dryRun=%v action=%s: expected refusal explanation, got %q", dryRun, rec.Action, rec.Details)
			}
		}

		// In dry-run mode, an ordinary non-excluded camera records DRY_RUN and executes 0 host commands.
		if dryRun {
			ev := NewSecurityEvent("iot_shield", "device_advisory_match", SeverityCritical, "no fix")
			ev.SourceIP = "203.0.113.20"
			al := NewAlert(ev, "No fix on camera", "desc")
			al.Metadata["device_class"] = "camera"
			al.Metadata["asset_id"] = "cam-dock-1"
			re.handleAlert(al)

			allRecs := re.GetRecords(20, "")
			foundDryRun := false
			for _, rec := range allRecs {
				if rec.Action == ActionBlockIP && rec.Target == "203.0.113.20" && rec.Status == ActionStatusDryRun {
					foundDryRun = true
				}
			}
			if !foundDryRun {
				t.Errorf("expected DRY_RUN record for non-excluded camera in dry-run mode")
			}
		}
		re.Stop()
	}

	if commandsRun != 0 {
		t.Fatalf("expected 0 host firewall commands executed across excluded-class live tests and dry-run, got %d", commandsRun)
	}
}
