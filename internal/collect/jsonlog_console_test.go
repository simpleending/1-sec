package collect

import (
	"encoding/json"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/auth"
	"github.com/rs/zerolog"
)

// These are made-up, single-record audit envelopes. No cloud session is needed.
func TestCloudTrailConsoleLoginEvidence(t *testing.T) {
	const source = "signin.amazonaws.com"
	const principal = "arn:aws:iam::111122223333:user/fixture-user"
	for _, tc := range []struct {
		name, source, response, diagnostic, want string
	}{
		{"reported success", source, `{"ConsoleLogin":"Success"}`, "", "auth_success"},
		{"reported failure without errorCode", source, `{"ConsoleLogin":"Failure"}`, `,"errorMessage":"Failed authentication"`, "auth_failure"},
		{"reported failure without diagnostic", source, `{"ConsoleLogin":"Failure"}`, "", "auth_failure"},
		{"China partition", "signin.amazonaws.com.cn", `{"ConsoleLogin":"Success"}`, "", "auth_success"},
		{"missing outcome", source, "null", "", "syslog_event"},
		{"unknown outcome", source, `{"ConsoleLogin":"Pending"}`, "", "syslog_event"},
		{"malformed outcome", source, `{"ConsoleLogin":true}`, "", "syslog_event"},
		{"contradictory error message", source, `{"ConsoleLogin":"Success"}`, `,"errorMessage":"Failed authentication"`, "syslog_event"},
		{"contradictory error code", source, `{"ConsoleLogin":"Success"}`, `,"errorCode":"AccessDenied"`, "syslog_event"},
		{"unrelated source", "fixture.example", `{"ConsoleLogin":"Failure"}`, "", "syslog_event"},
		{"missing source", "", `{"ConsoleLogin":"Success"}`, "", "syslog_event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := `{"eventName":"ConsoleLogin","eventSource":"` + tc.source +
				`","sourceIPAddress":"192.0.2.19","userIdentity":{"type":"IAMUser","arn":"` + principal +
				`"},"responseElements":` + tc.response + tc.diagnostic + `}`
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(line), &raw); err != nil {
				t.Fatal(err)
			}
			ev := NewJSONLogCollector("fixture", "fixture").classifyAndBuild(raw)
			if ev.Type != tc.want {
				t.Errorf("event type = %q, want %q", ev.Type, tc.want)
			}
			if !ev.ObservationOnly || core.EventMayAffectLocalResponse(ev) {
				t.Error("reported remote sign-in must not authorize local response")
			}
			if tc.want == "auth_failure" && ev.Severity != core.SeverityMedium {
				t.Error("confirmed failure lost severity")
			}
			if tc.want != "syslog_event" && (ev.Details["auth_scope"] != "aws_console" || ev.Details["username"] != principal || ev.SourceIP != "192.0.2.19") {
				t.Error("cloud-only scope, principal ARN or client address lost")
			}
			if tc.want == "syslog_event" && ev.Details["username"] != nil {
				t.Error("unconfirmed outcome attributed as an authentication")
			}
		})
	}
}

func TestCloudTrailConsoleLoginDoesNotInferIdentity(t *testing.T) {
	raw := map[string]interface{}{
		"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin",
		"responseElements": map[string]interface{}{"ConsoleLogin": "Failure"},
		"userIdentity":     map[string]interface{}{"userName": "HIDDEN_DUE_TO_SECURITY_REASONS"},
	}
	ev := NewJSONLogCollector("fixture", "fixture").classifyAndBuild(raw)
	if ev.Type != "auth_failure" || ev.Details["username"] != nil {
		t.Fatalf("masked login: type %q, username %v", ev.Type, ev.Details["username"])
	}
}

func TestCloudTrailSignInBoundaryLeavesOtherInputsAlone(t *testing.T) {
	c := NewJSONLogCollector("fixture", "fixture")
	cases := []struct {
		name, source, kind string
		observed           bool
	}{
		{"CreateUser", "iam.amazonaws.com", "role_change", false},
		{"ConsoleSessionLoginMetadata", "fixture.example", "syslog_event", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := c.classifyAndBuild(map[string]interface{}{"eventName": tc.name, "eventSource": tc.source})
			if ev.Type != tc.kind || ev.ObservationOnly != tc.observed {
				t.Fatalf("type = %q, observed = %v", ev.Type, ev.ObservationOnly)
			}
		})
	}
}

// Exercise the real Auth consumer and alert store, but not its bus or any host action.
func TestCloudTrailConsoleFailureIsVisibleWithoutLocalAuthority(t *testing.T) {
	c := NewJSONLogCollector("fixture", "fixture")
	cfg := core.DefaultConfig()
	cfg.Modules[auth.ModuleName].Settings["max_failures_per_minute"] = 1
	p := core.NewAlertPipeline(zerolog.Nop(), 8)
	f := auth.New()
	if err := f.Start(t.Context(), nil, p, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Stop() })

	ev := c.classifyAndBuild(map[string]interface{}{
		"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
		"sourceIPAddress": "192.0.2.19", "errorMessage": "Failed authentication",
		"responseElements": map[string]interface{}{"ConsoleLogin": "Failure"},
	})
	if err := f.HandleEvent(ev); err != nil {
		t.Fatal(err)
	}
	alerts := p.GetAlerts(core.SeverityInfo, 8)
	if len(alerts) != 1 || alerts[0].Type != "brute_force" || !alerts[0].ObservationOnly {
		t.Fatalf("expected a single observable, non-enforcing auth alert; got %+v", alerts)
	}

	local := core.NewSecurityEvent("fixture", "auth_success", core.SeverityInfo, "ordinary local sign-in")
	local.SourceIP = ev.SourceIP
	if err := f.HandleEvent(local); err != nil {
		t.Fatal(err)
	}
	if p.Count() != 1 {
		t.Error("reported cloud failure affected a local success from the same IP")
	}
}
