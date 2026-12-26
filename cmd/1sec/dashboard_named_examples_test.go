package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestCatalogWidthSweep(t *testing.T) {
	for width := 24; width <= 132; width++ {
		text := namedViewCatalog(operatorViews, width)
		assertDisplayLines(t, text, width)
		idx := displayWords(strings.SplitN(text, "\n\n", 2)[0])
		for k, v := range operatorViews {
			if strings.Count(idx, k+" "+v.title) != 1 {
				t.Fatalf("width %d loses %s", width, k)
			}
		}
		for _, word := range []string{"--view", "--filter", "--raw", "--exposure", "--notify"} {
			if !strings.Contains(text, word) {
				t.Fatalf("%d missing %s", width, word)
			}
		}
	}
}

func TestViewSpecificDisplay(t *testing.T) {
	// Values deliberately use fictional text only. No domain-specific behavior.
	samples := map[string][2]string{
		"approval-history":  {"review-early", "review-late"},
		"approval-settings": {"absent", "supplied"},
		"approvals":         {"long-approval-label-for-the-illustration", "short-label"},
		"archive":           {"sample-first", "sample-last"},
		"audit":             {"absent-value", "reported-zero"},
		"config":            {"fictional-label-with-prefix-A", "fictional-label-with-prefix-B"},
		"correlations":      {"candidate-001", "candidate-002"},
		"dead-letters":      {"long-title-for-unavailable-example", "short-title"},
		"enforcement":       {"reported-only", "unknown"},
		"escalation":        {"time-supplied", "time-missing"},
		"history":           {"local-report", "independent-review"},
		"holds":             {"example-expired", "time-unavailable"},
		"identity":          {"fictional-role", "no-personal-details"},
		"logs":              {"word-one", "word-two"},
		"metrics":           {"value-with-units", "missing-quantity"},
		"overview":          {"first-example", "rate-unreported"},
		"policies":          {"illustrative-minutes", "no-duration"},
		"rust":              {"optional-component", "no-report"},
		"threats":           {"limited-sample", "review-pending"},
		"vault":             {"example-available", "example-unavailable"},
		"webhooks":          {"queued-example", "confirmed-example"},
	}
	if len(samples)+3 != len(operatorViews) {
		t.Fatal("missing presentation cases")
	}
	for key, view := range operatorViews {
		t.Run(key, func(t *testing.T) {
			var body string
			var err error
			switch key {
			case "live":
				body, err = liveSnapshot([]byte(`{"timestamp":"fictional","modules":[{"name":"Example01"}],"parts":[{"name":"Part01"}],"alerts":[{"title":"Sample01"}],"log":[{"message":"String01"}]}`), "")
				for _, h := range []string{"MODULES", "ENGINE PARTS", "NEWEST ALERTS", "LIVE LOG"} {
					if strings.Count(body, h) != 1 {
						t.Fatalf("section %q", h)
					}
				}
			case "alerts":
				body, err = operatorSnapshot([]byte(`[{"title":"Orchid\u001b[2J"},{"title":"Pine"}]`), "Orchid", false)
				if !strings.Contains(body, "Orchid") || strings.Contains(body, "Pine") || strings.ContainsAny(body, "\x1b") {
					t.Error("filtered row")
				}
			case "modules":
				var names []string
				for i := 1; i <= 16; i++ {
					names = append(names, fmt.Sprintf("Example-%02d", i))
				}
				data, e := json.Marshal(names)
				if e != nil {
					t.Fatal(e)
				}
				body, err = operatorSnapshot(data, "", false)
				for _, n := range names {
					if strings.Count(body, n) != 1 {
						t.Fatal("name lost", n)
					}
				}
			default:
				pair, ok := samples[key]
				if !ok {
					t.Fatal(key)
				}
				input, e := json.Marshal(map[string]any{"a": pair[0], "b": pair[1], "c": nil, "d": 0})
				if e != nil {
					t.Fatal(e)
				}
				body, err = operatorSnapshot(input, "", false)
				for _, want := range []string{pair[0], pair[1], "c: not reported", "d: 0"} {
					if !strings.Contains(body, want) {
						t.Fatalf("missing %s", want)
					}
				}
				hit, err := operatorSnapshot(input, pair[0], false)
				if err != nil || strings.Contains(hit, pair[1]) || !strings.Contains(hit, pair[0]) {
					t.Error("field selection")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range []int{32, 48, 79} {
				frame := namedViewFrame(view.title, body, false, w)
				assertDisplayLines(t, frame, w)
				if strings.Join(strings.Fields(frame), "") != strings.Join(strings.Fields("1-SEC / "+view.title+" "+body), "") {
					t.Error("text loss", w)
				}
				failure := namedViewUnavailable(view.title, "Example unavailable", w)
				if !strings.Contains(displayWords(failure), "No cached results are shown.") {
					t.Error("availability wording")
				}
				if strings.Contains(failure, body) {
					t.Error("previous example reused")
				}
			}
		})
	}
}

func TestEmptyAndBoundaryDisplay(t *testing.T) {
	for _, s := range []string{"[]", "{}"} {
		raw, err := operatorSnapshot([]byte(s), "", true)
		if err != nil || raw != s {
			t.Fatal("raw empty changed", raw, err)
		}
	}
	for _, s := range []string{"null", "123", `"sample"`, "[]]"} {
		if _, err := operatorSnapshot([]byte(s), "", false); err == nil {
			t.Error("unexpected empty success")
		}
	}
	data := strings.Repeat("[", 14) + "1" + strings.Repeat("]", 14)
	s, err := operatorSnapshot([]byte(data), "", false)
	if err != nil || !strings.Contains(s, "display limits") || !strings.Contains(s, "Display limited") || strings.Contains(s, "match") {
		t.Error(s)
	}
	missing, err := operatorSnapshot([]byte(`{"":0}`), "", false)
	if err != nil || !strings.Contains(missing, "(unnamed): 0") {
		t.Error("missing field title")
	}
}

// One pass per registered view, using the same values across all widths.
// This verifies text layout only. There is no terminal or dashboard connection.
func TestNamedDisplaySweep(t *testing.T) {
	for key, view := range operatorViews {
		t.Run(key, func(t *testing.T) {
			var input, empty, wantEmpty, field string
			render := func(data, filter string) (string, error) {
				if key == "live" {
					return liveSnapshot([]byte(data), filter)
				}
				return operatorSnapshot([]byte(data), filter, false)
			}
			input, empty, wantEmpty, field = "{\"sample\":\"Example 界 wide word\",\"other\":0}", "[]", "No rows were reported.", "sample"
			if key == "live" {
				input, empty, wantEmpty, field = namedOneLive, namedEmptyLive, "No rows in this report.", "Illustration"
			}
			full, err := render(input, "")
			if err != nil || !strings.Contains(full, field) {
				t.Fatalf("example %q, %v", full, err)
			}
			absent, err := render(input, "NotInThisExample")
			if err != nil || !strings.Contains(absent, "match.") {
				t.Fatal(absent, err)
			}
			raw, err := operatorSnapshot([]byte(input), "", true)
			if err != nil || !json.Valid([]byte(raw)) {
				t.Fatal("raw", err)
			}
			states := []string{full, absent}
			for _, filter := range []string{"", "NotInThisExample"} {
				blank, err := render(empty, filter)
				if err != nil || strings.TrimSpace(blank) != wantEmpty {
					t.Fatal(blank, err)
				}
				states = append(states, blank)
				if key != "live" {
					fields, err := render("{}", filter)
					if err != nil || strings.TrimSpace(fields) != "No fields were reported." {
						t.Fatal(fields, err)
					}
					states = append(states, fields)
				}
			}
			for width := 24; width <= 132; width++ {
				for _, value := range states {
					text := namedViewFrame(view.title, value, false, width)
					assertDisplayLines(t, text, width)
					if displayWords(text) != displayWords("1-SEC / "+view.title+" "+value) {
						t.Fatalf("width %d changed words %q", width, text)
					}
				}
				bad := namedViewUnavailable(view.title, "Example unavailable", width)
				assertDisplayLines(t, bad, width)
				if displayWords(bad) != view.title+" unavailable: Example unavailable. No cached results are shown." {
					t.Fatalf("width %d error label %q", width, bad)
				}
				if namedViewFrame(view.title, raw, true, width) != raw {
					t.Fatalf("width %d altered JSON", width)
				}
			}
		})
	}
}
