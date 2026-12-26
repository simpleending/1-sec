package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func liveClock(stamp string) string {
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return "time unknown       "
	}
	return at.Local().Format("2006-01-02 15:04:05")
}

// liveSnapshot shows every module, its optional checks, the other engine
// parts, and the newest alerts and log lines last, so they stay on screen.
func liveSnapshot(raw []byte, filter string) (string, error) {
	var view core.LiveView
	if json.Unmarshal(raw, &view) != nil || view.Timestamp == "" || view.Modules == nil || view.Parts == nil {
		return "", fmt.Errorf("incomplete engine response")
	}
	needle := strings.ToLower(filter)
	var lines []string
	section := func(title string) func(...string) {
		header := false
		return func(rows ...string) {
			if needle != "" && !strings.Contains(strings.ToLower(strings.Join(rows, "\n")), needle) {
				return
			}
			if !header {
				lines, header = append(lines, "", title), true
			}
			lines = append(lines, rows...)
		}
	}
	checks := func(rows []string, list []core.LiveCheck, clipped bool) []string {
		for _, check := range list {
			rows = append(rows, "      "+monitorFit(check.Label, 70)+": "+monitorFit(check.Value, 110))
		}
		if clipped {
			rows = append(rows, "      … more values; add --once --raw to --view modules, or open the part's own view")
		}
		return rows
	}

	add := section("MODULES")
	for _, m := range view.Modules {
		state := strings.ReplaceAll(m.State, "_", " ")
		if !m.Enabled {
			state = "off"
		}
		row := fmt.Sprintf("  %-20s %-12s %d events, %d failed", monitorFit(m.Name, 20), monitorFit(state, 12), m.Handled, m.Failed)
		add(checks([]string{row}, m.Checks, m.Clipped)...)
	}
	add = section("ENGINE PARTS")
	for _, p := range view.Parts {
		add(checks([]string{"  " + monitorFit(p.Name, 40)}, p.Checks, p.Clipped)...)
	}
	add = section("NEWEST ALERTS")
	for i := min(len(view.Alerts), 10) - 1; i >= 0; i-- {
		a := view.Alerts[i]
		add(fmt.Sprintf("  %s  %-8s %-14s %-18s %s", liveClock(a.Timestamp), monitorFit(a.Severity, 8), monitorFit(a.Status, 14), monitorFit(a.Module, 18), monitorFit(a.Title, 100)))
	}
	add = section("LIVE LOG")
	for _, l := range view.Log[max(0, len(view.Log)-20):] {
		add(fmt.Sprintf("  %s  %-5s %-18s %s", liveClock(l.Timestamp), monitorFit(l.Level, 5), monitorFit(l.Component, 18), monitorFit(l.Message, 120)))
	}
	if len(lines) == 0 {
		if len(view.Modules) == 0 && len(view.Parts) == 0 && len(view.Alerts) == 0 && len(view.Log) == 0 {
			return "  No rows in this report.", nil
		}
		return "  No displayed rows match.", nil
	}
	return strings.Join(lines[1:], "\n"), nil
}
