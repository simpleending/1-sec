package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

const namedEmptyLive = `{"timestamp":"fixture","modules":[],"parts":[],"alerts":[],"log":[]}`
const namedOneLive = `{"timestamp":"fixture","modules":[{"name":"Illustration","enabled":true,"state":"reported"}],"parts":[]}`

func assertDisplayLines(t *testing.T, s string, columns int) {
	t.Helper()
	if !utf8.ValidString(s) || strings.ContainsAny(s, "\x1b\r\x07") {
		t.Fatalf("unexpected controls or split text %q", s)
	}
	for _, line := range strings.Split(s, "\n") {
		n := 0
		for _, r := range line {
			n++
			if r > 126 {
				n++
			}
		}
		if n >= columns {
			t.Fatalf("line uses %d cells in %d columns: %q", n, columns, line)
		}
	}
}

func displayWords(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestNamedDisplayCatalog(t *testing.T) {
	expected := []string{
		"alerts", "approval-history", "approval-settings", "approvals", "archive", "audit", "config", "correlations",
		"dead-letters", "enforcement", "escalation", "history", "holds", "identity", "live", "logs",
		"metrics", "modules", "overview", "policies", "rust", "threats", "vault", "webhooks",
	}
	if len(operatorViews) != len(expected) {
		t.Fatalf("review %d view names", len(operatorViews))
	}
	for _, width := range []int{32, 48, 79, 120} {
		t.Run(fmt.Sprintf("%d", width), func(t *testing.T) {
			got := namedViewCatalog(operatorViews, width)
			assertDisplayLines(t, got, width)
			if got != namedViewCatalog(operatorViews, width) {
				t.Fatal("unstable catalog")
			}
			index := strings.SplitN(got, "\n\n", 2)[0]
			var want []string
			for _, key := range expected {
				view, ok := operatorViews[key]
				if !ok || view.title == "" {
					t.Fatalf("missing %q", key)
				}
				want = append(want, key, view.title)
			}
			normalized := displayWords(index)
			if normalized != "LOCAL DASHBOARD · available views "+strings.Join(want, " ") {
				t.Fatalf("unexpected catalog %s", normalized)
			}
			if !strings.Contains(got, "--exposure") || !strings.Contains(got, "help dashboard") {
				t.Fatal("help discovery lost")
			}
		})
	}
	if !strings.Contains(namedViewCatalog(nil, 32), "No local views listed.") {
		t.Error("missing empty catalog message")
	}
	extras := map[string]operatorView{"z-future": {title: "Future title"}, "a-first": {title: "First title"}}
	if !strings.Contains(displayWords(namedViewCatalog(extras, 32)), "a-first First title z-future Future title") {
		t.Error("future entry missing")
	}
	if !strings.Contains(namedViewCatalog(operatorViews, 0), fmt.Sprintf("  %-18s %s\n", "identity", "Current access and permissions")) {
		t.Error("redirected listing changed")
	}
}
func TestNamedDisplayByView(t *testing.T) {
	for name, v := range operatorViews {
		for _, width := range []int{32, 48, 79} {
			t.Run(fmt.Sprintf("%s/%d", name, width), func(t *testing.T) {
				render := func(input, filter string) (string, error) {
					if name == "live" {
						return liveSnapshot([]byte(input), filter)
					}
					return operatorSnapshot([]byte(input), filter, false)
				}
				none, full := "[]", "{\"sample\":\"Illustration\"}"
				if name == "live" {
					none, full = namedEmptyLive, namedOneLive
				}
				for _, filter := range []string{"", "not-in-example"} {
					empty, err := render(none, filter)
					if err != nil || !strings.Contains(empty, "No rows") || strings.Contains(empty, "match") || strings.Contains(empty, ": (") {
						t.Fatalf("empty %q %v", empty, err)
					}
					frame := namedViewFrame(v.title, empty, false, width)
					assertDisplayLines(t, frame, width)
					if !strings.HasPrefix(displayWords(frame), "1-SEC / "+v.title+" No rows") {
						t.Errorf("heading %q", frame)
					}
				}
				absent, err := render(full, "not-in-example")
				if err != nil || !strings.Contains(absent, "match") {
					t.Fatalf("filter %q %v", absent, err)
				}
				if _, err = render("!", ""); err == nil {
					t.Fatal("invalid input was displayed as empty")
				}
				if name != "live" {
					m, err := render("{}", "")
					if err != nil || strings.TrimSpace(m) != "No fields were reported." {
						t.Errorf("empty object %q", m)
					}
					nested, err := render("{\"a\":[],\"b\":{},\"c\":null,\"d\":0}", "")
					if err != nil || !strings.Contains(nested, "a: (none)") || !strings.Contains(nested, "b: (empty)") || !strings.Contains(nested, "c: not reported") || !strings.Contains(nested, "d: 0") {
						t.Fatalf("nested %q", nested)
					}
				} else if _, err := render("{}", ""); err == nil {
					t.Error("missing Live fields must stay incomplete")
				}
				present, err := render(full, "illustration")
				if err != nil || !strings.Contains(present, "Illustration") {
					t.Fatalf("valid example %q %v", present, err)
				}
				line := present + "\n" + strings.Repeat("title 界 ", 14) + strings.Repeat("x", 97)
				got := namedViewFrame(v.title, line, false, width)
				assertDisplayLines(t, got, width)
				if strings.Join(strings.Fields(got), "") != strings.Join(strings.Fields("1-SEC / "+v.title+" "+line), "") {
					t.Fatal("display lost text")
				}
				bad := namedViewUnavailable(v.title, "Example \x1b[32mreading unavailable\x1b[0m", width)
				assertDisplayLines(t, bad, width)
				if !strings.Contains(displayWords(bad), v.title+" unavailable") || !strings.Contains(displayWords(bad), "No cached results are shown.") || strings.Contains(bad, "Illustration") {
					t.Error(bad)
				}
				raw, err := operatorSnapshot([]byte(full), "", true)
				if err != nil || !json.Valid([]byte(raw)) || namedViewFrame(v.title, raw, true, width) != raw {
					t.Fatal("raw output changed")
				}
			})
		}
	}
}
func TestNamedDisplayClipping(t *testing.T) {
	many := "[" + strings.Repeat("\"illustration\",", 180) + "\"tail\"]"
	shown, err := operatorSnapshot([]byte(many), "", false)
	if err != nil || !strings.Contains(shown, "Display limited") || strings.Contains(shown, "tail") {
		t.Fatalf("clipping %v", err)
	}
	same, err := operatorSnapshot([]byte("{\"example\":\"a\"}"), "", false)
	if err != nil || namedViewFrame("Label", same, false, 0) != "1-SEC / Label\n\n  example: a" {
		t.Error("plain output changed")
	}
}
