package main

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Only help topics enter here. A query is literal text and is never dispatched.
func helpFinderTopic(topic string) (string, bool) {
	if topic == "find" {
		return "", true
	}
	q, ok := strings.CutPrefix(topic, "find:")
	return q, ok
}

func finderSpace(r rune) bool {
	return unicode.IsSpace(r) || r == '\ufeff'
}

func finderWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == '_' || r == '-' || r == '&' || finderSpace(r)
	})
}

// Restrict extra matches to explicit help phrases. The caller still decides
// which public view and module names are present.
func finderScopeNotes(terms []string) (string, string) {
	if len(terms) == 0 {
		return "", ""
	}
	query := strings.Join(terms, " ")
	notes := map[string]struct{ labels, note string }{
		"runtime_watcher":    {"kernel|kernel level|kernel monitoring|kernel level monitoring|kernel tracing|linux inotify|inotify|process|processes|process polling|process list|process monitoring|polling", "Linux inotify covers selected file changes. Process polling can miss brief activity. No continuous kernel trace."},
		"llm_firewall":       {"prompt|prompts|prompt injection", "Prompt checks use supplied input. The application must act on the result."},
		"ai_containment":     {"tool|tools|tool calls|tool call|agent tool|sandbox", "Tool checks need an enforcing executor or gateway. No OS sandbox."},
		"data_poisoning":     {"training data|dataset|datasets", "Dataset checks cannot establish training data accuracy."},
		"ai_analysis_engine": {"gemini|google gemini|gemini analysis|deep analysis", "Optional Gemini analysis shares selected metadata with Google. No proof of prevention."},
		"rust":               {"sidecar|rust sidecar|sidecar runtime|rust runtime sidecar", "Optional Rust sidecar. A flag alone does not confirm health. See 1sec help rust."},
	}
	for id, entry := range notes {
		for _, label := range strings.Split(entry.labels, "|") {
			if query == label {
				return id, entry.note
			}
		}
	}
	return "", ""
}

// The arguments contain public display strings only.
func finderHelp(query string, views map[string]string, modules []string) string {
	if utf8.RuneCountInString(query) > 160 {
		return "Use a shorter search.\nTry 1sec help find\n"
	}
	terms := finderWords(query)
	if len(terms) == 0 && strings.TrimFunc(query, finderSpace) != "" {
		return "Enter a name or ID.\nTry 1sec help find\n"
	}
	titles := map[string]string{
		"network_guardian":   "Network Guardian",
		"api_fortress":       "API Fortress",
		"iot_shield":         "IoT & OT Shield",
		"injection_shield":   "Injection Shield",
		"supply_chain":       "Supply Chain Sentinel",
		"ransomware":         "Ransomware Interceptor",
		"auth_fortress":      "Auth Fortress",
		"deepfake_shield":    "Deepfake Shield",
		"identity_monitor":   "Identity Fabric Monitor",
		"llm_firewall":       "LLM Firewall",
		"ai_containment":     "AI Agent Containment",
		"data_poisoning":     "Data Poisoning Guard",
		"quantum_crypto":     "Quantum-Ready Crypto",
		"runtime_watcher":    "Runtime Watcher",
		"cloud_posture":      "Cloud Posture Manager",
		"ai_analysis_engine": "AI Analysis Engine",
	}
	liveSections := []string{"Newest alerts", "Live log", "Modules", "Engine parts"}
	noteID, note := finderScopeNotes(terms)
	var out strings.Builder
	out.WriteString("Find a feature\nHelp only. No status.\n")
	keys := make([]string, 0, len(views))
	for name := range views {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	count := 0
	writeGroup := func(heading string, ids []string, names map[string]string) {
		start := count
		for _, id := range ids {
			title := names[id]
			caption := id + " " + title
			if id == "live" {
				caption += " " + strings.Join(liveSections, " ")
			}
			text := strings.Join(finderWords(caption), " ")
			match := true
			for _, term := range terms {
				if !strings.Contains(text, term) {
					match = false
					break
				}
			}
			showNote := id == noteID && note != ""
			if !match && !showNote {
				continue
			}
			if count == start {
				fmt.Fprintf(&out, "\n%s\n", heading)
			}
			fmt.Fprintln(&out, id)
			writeCaption := func(s string) {
				line := " "
				for _, word := range strings.Fields(s) {
					if len(line)+1+len(word) > 23 {
						fmt.Fprintln(&out, line)
						line = " "
					}
					line += " " + word
				}
				fmt.Fprintln(&out, line)
			}
			if title != "" {
				writeCaption(title)
			}
			if showNote {
				writeCaption(note)
			}
			if id == "live" {
				for _, section := range liveSections {
					fmt.Fprintln(&out, "  - "+section)
				}
			}
			count++
		}
	}
	writeGroup("Terminal views", keys, views)
	writeGroup("Built-in modules", modules, titles)
	switch count {
	case 0:
		out.WriteString("\nNo matches.\nTry 1sec help find\n")
	case 1:
		out.WriteString("\n1 match\n")
	default:
		fmt.Fprintf(&out, "\n%d matches\n", count)
	}
	out.WriteString("1sec help find:ai\n1sec help find:kernel\n1sec help find:sidecar\n1sec help dashboard\n1sec help modules\n")
	return out.String()
}
