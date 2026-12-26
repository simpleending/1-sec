package main

import (
	"strings"
	"testing"
)

func TestFinderTopics(t *testing.T) {
	for topic, want := range map[string]string{"find": "", "find:": "", "find:two-words": "two-words"} {
		if got, ok := helpFinderTopic(topic); !ok || got != want {
			t.Fatalf("unexpected help topic %q", topic)
		}
	}
	for _, topic := range []string{"help", "modules", "dashboard", "finder", "find-more", ""} {
		if _, ok := helpFinderTopic(topic); ok {
			t.Fatalf("captured unrelated topic %q", topic)
		}
	}
}

func TestFinderHelp(t *testing.T) {
	views := map[string]string{"example-b": "A fictional long title for display", "example-a": "Sample"}
	ids := []string{"ai_analysis_engine", "demo"}
	check := func(query string, includes, excludes []string) {
		t.Helper()
		s := finderHelp(query, views, ids)
		for _, word := range includes {
			if !strings.Contains(s, word) {
				t.Fatalf("missing %q", word)
			}
		}
		for _, word := range excludes {
			if strings.Contains(s, word) {
				t.Fatalf("unexpected %q", word)
			}
		}
		for _, row := range strings.Split(s, "\n") {
			if len(row) > 23 {
				t.Fatalf("long row %q", row)
			}
		}
	}
	check("", []string{"4 matches", "example-a\n  Sample\nexample-b", "ai_analysis_engine\n  AI Analysis Engine\ndemo\n"}, nil)
	for _, q := range []string{"AI-ANALYSIS", "analysis ai", "ai_analysis_engine"} {
		check(q, []string{"1 match", "ai_analysis_engine"}, []string{"example-b", "Terminal views"})
	}
	check("fictional", []string{"example-b", "1 match"}, []string{"Built-in modules"})
	check("example", []string{"2 matches"}, []string{"Built-in modules"})
	check("unlisted", []string{"No matches."}, []string{"unlisted"})
	check("._[]", []string{"No matches."}, []string{"._[]"})
	check("\x1b[31m", []string{"No matches."}, []string{"\x1b"})
	check(" -- ", []string{"Enter a name"}, nil)
	check(strings.Repeat("a", 161), []string{"shorter search"}, nil)
	if !strings.Contains(finderHelp("", nil, nil), "No matches.") {
		t.Fatal("empty catalog must be explicit")
	}
}

func TestFinderUnicodeLabels(t *testing.T) {
	views := map[string]string{"north_gate": "North Gate"}
	for _, gap := range []string{" ", "\t", "\u0085", "\u00a0", "\u1680", "\u2003", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000", "\ufeff"} {
		if !strings.Contains(finderHelp("north"+gap+"gate", views, nil), "1 match") {
			t.Errorf("separator %q", gap)
		}
		if finderHelp(gap, views, nil) != finderHelp("", views, nil) {
			t.Errorf("blank query %q", gap)
		}
	}
	for _, unit := range []string{"a", "é", "🌱"} {
		for _, length := range []int{100, 159, 160, 161, 321} {
			s := finderHelp(strings.Repeat(unit, length), views, nil)
			if strings.Contains(s, "shorter search") != (length > 160) {
				t.Errorf("limit for %q at %d", unit, length)
			}
		}
	}
}

func TestFinderCoverageNotes(t *testing.T) {
	names := []string{"runtime_watcher", "llm_firewall", "ai_containment", "data_poisoning", "ai_analysis_engine"}
	views := map[string]string{"rust": "Rust runtime"}
	for _, tc := range []struct{ q, id, phrase string }{
		{"kernel", "runtime_watcher", "Process polling"},
		{"PROCESS-polling", "runtime_watcher", "miss brief activity"},
		{"linux_inotify", "runtime_watcher", "selected file changes"},
		{"prompt-injection", "llm_firewall", "application must act"},
		{"tool calls", "ai_containment", "No OS sandbox"},
		{"training_data", "data_poisoning", "training data accuracy"},
		{"gemini", "ai_analysis_engine", "with Google"},
		{"sidecar", "rust", "1sec help rust"},
	} {
		result := finderHelp(tc.q, views, names)
		compact := strings.Join(strings.Fields(result), " ")
		if !strings.Contains(result, "\n"+tc.id+"\n") || !strings.Contains(compact, tc.phrase) || !strings.Contains(result, "\n1 match\n") {
			t.Errorf("missing explanation for %q", tc.q)
		}
		for _, line := range strings.Split(result, "\n") {
			if len(line) > 23 {
				t.Errorf("long caption %q", line)
			}
		}
		if !strings.Contains(finderHelp(tc.q, nil, nil), "No matches.") {
			t.Error("absent topics must remain absent")
		}
	}
	for _, q := range []string{"deep", "kernel extra", "sidecar status", "kernel?", strings.Repeat(" ", 155) + "kernel"} {
		if strings.Contains(finderHelp(q, views, names), "\n1 match\n") {
			t.Errorf("unexpected match for %q", q)
		}
	}
}
