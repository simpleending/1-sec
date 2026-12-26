package main

import (
	"bytes"
	"encoding/json"
	"github.com/1sec-project/1sec/internal/core"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectPlanAndDraft(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "auth.log")
	dst := filepath.Join(dir, "plan.yaml")
	if err = os.WriteFile(log, []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--profile", "agent", "--json", "--auth-log", log, "--operator", "example", "--source", "192.0.2.8", "--target", "catalog", "--action", "read", "--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "--per-minute", "2"}
	var out bytes.Buffer
	if err = cmdProtect(args, &out); err != nil {
		t.Fatal(err)
	}
	var p protectionPlan
	if err = json.Unmarshal(out.Bytes(), &p); err != nil || p.Written || !p.Scoped || len(p.Selected) != 1 || strings.Contains(out.String(), "private fixture") {
		t.Fatal(out.String(), err)
	}
	args = append(args, "--config", dst)
	if err = cmdProtect(args, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = cmdProtect(args, io.Discard); err == nil {
		t.Fatal("overwrote draft")
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := decodeRulesOnlyConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enforcement.GetDryRun() || cfg.Cloud.Enabled || !cfg.Collectors.Enabled || cfg.Collectors.Sources[0].LogPath != log {
		t.Fatal("draft drift")
	}
	policy, err := core.NewManagementAccessPolicy(cfg.ManagementAccess)
	if err != nil {
		t.Fatal(err)
	}
	request := core.ManagementAccessRequest{Operator: "example", SourceIP: "192.0.2.8", Target: "catalog", Action: "read", IdentityVerified: true}
	if !policy.Admit(request).Allowed {
		t.Fatal("missing scoped grant")
	}
	request.Action = "write"
	if policy.Admit(request).Allowed {
		t.Fatal("grant mismatch")
	}
	for _, bad := range [][]string{{"--config", dst + ".missing"}, {"--operator", "example"}, {"--auth-log", dir}, {"--auth-log", log, "--web-log", log}, {"--profile", "unknown"}} {
		if cmdProtect(bad, io.Discard) == nil {
			t.Fatal(bad)
		}
	}
}
func TestProtectAgentReviewModes(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{{"", ""}, {"review", ""}, {"auto-critical", "CRITICAL"}, {"auto-high", "HIGH"}} {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "draft.yaml")
		log := filepath.Join(dir, "example.log")
		if err := os.WriteFile(log, nil, 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--config", path, "--profile", "agent", "--preset", "vps-agent", "--auth-log", log}
		if tc.mode != "" {
			args = append(args, "--quarantine", tc.mode)
		}
		if err := cmdProtect(args, io.Discard); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := decodeRulesOnlyConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		gate := cfg.Enforcement.ApprovalGate
		if !cfg.Enforcement.GetDryRun() || !gate.Enabled || gate.AutoApproveAbove != tc.want || len(gate.RequireApproval) != 1 || gate.RequireApproval[0] != "quarantine_file" {
			t.Fatal("draft gate drift", gate)
		}
	}
	if cmdProtect([]string{"--quarantine", "auto-critical"}, io.Discard) == nil {
		t.Fatal("safe preset has no file quarantine")
	}
}

func TestProtectHoldFlags(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "plan.yaml")
	flags := []string{"--profile", "agent", "--operator", "calendar", "--source", "192.0.2.8", "--target", "catalog", "--action", "read", "--expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "--per-minute", "2"}
	for _, args := range [][]string{{"--hold-name", "calendar"}, {"--hold-name", "calendar", "--hold-seconds", "301"}, {"--hold-name", "calendar", "--hold-seconds", "60", "--rate-denials", "1"}, {"--rate-denials", "3"}} {
		if err := cmdProtect(append(flags, args...), io.Discard); err == nil {
			t.Fatal(args)
		}
	}
	if cmdProtect([]string{"--hold-name", "calendar", "--hold-seconds", "30"}, io.Discard) == nil {
		t.Fatal("accepted without scoped grant")
	}
	if err := cmdProtect(append(flags, "--hold-name", "calendar", "--hold-seconds", "300", "--rate-denials", "3", "--config", dst), io.Discard); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := decodeRulesOnlyConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.ManagementAccess.Holds
	if len(r) != 1 || r[0] != (core.GatewayHoldRule{Name: "calendar", Operator: "calendar", Seconds: 300, RateDenials: 3}) || !cfg.Enforcement.GetDryRun() {
		t.Fatal("draft mismatch", r)
	}
}
func TestMonitorRelationshipDetails(t *testing.T) {
	var out bytes.Buffer
	items := []core.GatewayHoldState{{Name: "calendar", State: "paused", Denied: 2, Seconds: 60}}
	if !strings.Contains(holdOverview(items), "1 paused / 1 enrolled") {
		t.Fatal(holdOverview(items))
	}
	holdDetails(&out, items)
	renderRelationships(&out, []byte(`{"source_expired_on_arrival":7,"source_queue_drops":4,"activity":{"retained":2,"missing_scope":1,"evicted":0,"unlinked_alerts":0,"duplicate_ids":0,"total_groups":1,"groups":[{"samples":2,"relationship":"file","recent_sequences":[5,3],"kinds":["file"],"alert_ids":["local"]}],"files":{"observations":2,"with_process":0,"without_path":0,"paths":1,"uncertain_paths":0,"reappearances":1,"recent":[{"last_comparison":"unknown","source":"polling","sequence":5}]}}}`))
	for _, label := range []string{"2 denials", "4 IP queue drops", "outside the window on arrival  7", "Linked alert local", "1 return", "digest unknown"} {
		if !strings.Contains(out.String(), label) {
			t.Fatal(label, out.String())
		}
	}
	out.Reset()
	renderRelationships(&out, []byte(`{"activity":{"groups":[]}}`))
	if !strings.Contains(out.String(), "unknown") {
		t.Fatal(out.String())
	}
}

func TestMonitorHunter(t *testing.T) {
	for data, want := range map[string]string{
		`{"file_hunt":{"state":"unavailable"}}`:           "No current results",
		`{"file_hunt":{"state":"observed","matches":[]}}`: "index unknown",
		`{"file_hunt":{"state":"observed","indexed":2,"skipped":0,"through":4,"total":1,"as_of":"2026-01-01T00:00:00Z","matches":[{"relation":"same_content","paths":2,"samples":[4,1]}]}}`: "Same reported digest across 2 paths",
	} {
		var out bytes.Buffer
		renderRelationships(&out, []byte(data))
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
}
