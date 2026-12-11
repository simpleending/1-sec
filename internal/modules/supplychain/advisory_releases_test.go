package supplychain

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestReportedMaliciousPackageReleases(t *testing.T) {
	const (
		scan   = "GHSA-2xc7-2gwg-3vc8"
		scoped = "GHSA-5vr5-g5c4-fjhx"
		python = "PYSEC-2026-4388"
	)
	for _, tc := range []struct {
		name                   string
		registry, pkg, version any
		want                   string
	}{
		{"first npm release", "npm", "skillguard-scan", "0.1.0", scan},
		{"second npm release", "https://registry.npmjs.org/", "skillguard-scan", "0.1.1", scan},
		{"first scoped release", "npm", "@qamarlynx/agent-skill-scanner", "0.1.0", scoped},
		{"second scoped release", "npm", "@qamarlynx/agent-skill-scanner", "0.1.1", scoped},
		{"first PyPI release", "pypi", "agent-framework", "1.26.1", python},
		{"ecosystem label from inventory", "PyPI", "agent-framework", "1.26.2", python},
		{"second PyPI release and normalized name", "https://pypi.org/simple/", "Agent_.-Framework", "1.26.2", python},
		{"oversize package label", "pypi", "agent" + strings.Repeat("-", 257) + "framework", "1.26.2", ""},
		{"unaffected Microsoft version", "pypi", "agent-framework", "1.26.0", ""},
		{"unlisted npm version", "npm", "skillguard-scan", "0.1.2", ""},
		{"unknown version", "npm", "skillguard-scan", nil, ""},
		{"version range", "npm", "skillguard-scan", "^0.1.0", ""},
		{"version array", "npm", "skillguard-scan", []any{"0.1.0"}, ""},
		{"name array", "npm", []any{"skillguard-scan"}, "0.1.0", ""},
		{"missing registry", nil, "skillguard-scan", "0.1.1", ""},
		{"registry array", []any{"npm"}, "skillguard-scan", "0.1.0", ""},
		{"ambiguous registry", "public", "skillguard-scan", "0.1.1", ""},
		{"other registry", "nuget", "agent-framework", "1.26.2", ""},
		{"different project scope", "npm", "@unrelated/agent-skill-scanner", "0.1.0", ""},
		{"sibling project", "pypi", "agent-framework-core", "1.26.1", ""},
		{"confusable package", "pypi", "agent-frameworK", "1.26.1", ""},
		{"unverified registry host", "https://registry.npmjs.org.example", "skillguard-scan", "0.1.1", ""},
		{"CI compromise not package evidence", "npm", "terraform", "0.1.0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newCapPipeline()
			s := startedSentinel(t, cp.pipeline)
			for _, typ := range []string{"package_install", "package_update", "dependency_add"} {
				ev := core.NewSecurityEvent("package-inventory", typ, core.SeverityInfo, "")
				ev.Details["registry"], ev.Details["package_name"], ev.Details["version"] = tc.registry, tc.pkg, tc.version
				before := cp.count()
				if err := s.HandleEvent(ev); err != nil {
					t.Fatal(err)
				}
				if ev.ObservationOnly {
					t.Fatal("source event's authority changed")
				}
				seen := 0
				for _, a := range cp.alerts[before:] {
					if a.Type != "malicious_package_release" {
						continue
					}
					seen++
					if tc.pkg == "Agent_.-Framework" && (!strings.Contains(a.Description, "agent-framework@1.26.2 (pypi)") || strings.Contains(a.Description, "Agent_.-Framework")) {
						t.Fatal("alert did not use the canonical bounded release coordinate")
					}
					if tc.want == "" || !strings.Contains(a.Description, tc.want) || !a.ObservationOnly {
						t.Fatalf("%s: advisory=%q observation-only=%v, want %q", typ, a.Description, a.ObservationOnly, tc.want)
					}
				}
				if (tc.want != "" && seen != 1) || (tc.want == "" && seen != 0) {
					t.Fatalf("%s: saw %d release observations; want advisory %q", typ, seen, tc.want)
				}
			}
		})
	}
}
