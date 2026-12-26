package main

import (
	"fmt"
	"sort"
	"strings"
)

// Leave the final cell free to avoid a terminal's automatic line feed.
// A zero width denotes redirected output or unknown dimensions.
func namedViewText(text string, columns int) string {
	if columns <= 0 {
		return text
	}
	return strings.Join(wrapExposureRows(strings.Split(text, "\n"), max(1, columns-1)), "\n")
}

func namedViewCatalog(views map[string]operatorView, columns int) string {
	names := make([]string, 0, len(views))
	for key := range views {
		names = append(names, key)
	}
	sort.Strings(names)
	lines := []string{"LOCAL DASHBOARD · available views"}
	if len(names) == 0 {
		lines = append(lines, "  No local views listed.")
	}
	for _, key := range names {
		title := views[key].title
		row := fmt.Sprintf("  %-18s %s", key, title)
		if columns > 0 && terminalCells(row) >= columns {
			// Keep the whole key on the first line and indent its title.
			lines = append(lines, "  "+key, "    "+title)
		} else {
			lines = append(lines, row)
		}
	}
	if columns > 0 && columns <= terminalCells("1sec dashboard --view alerts --once   •   --filter TEXT, --raw or --notify (alerts only)") {
		lines = append(lines, "", "View list: --views", "Choose a view: --view NAME", "Filter: --filter TEXT", "Raw: --once --raw", "Alerts only: --notify", "Inventory: --exposure", "Help: 1sec help dashboard")
	} else {
		lines = append(lines, "", "1sec dashboard --view alerts --once   •   --filter TEXT, --raw or --notify (alerts only)", "1sec dashboard --exposure            •   enrolled inventory and advisory coverage", "1sec help dashboard                  •   reviewed local changes and migration")
	}
	return namedViewText(strings.Join(lines, "\n"), columns)
}

// Only the human-readable view is wrapped. Machine output is byte-preserving.
func namedViewFrame(title, value string, raw bool, columns int) string {
	if raw {
		return value
	}
	return namedViewText("1-SEC / "+title+"\n\n"+value, columns)
}

func namedViewUnavailable(title, message string, columns int) string {
	return namedViewText(fmt.Sprintf("%s unavailable: %s. No cached results are shown.", title, monitorFit(message, 100)), columns)
}
