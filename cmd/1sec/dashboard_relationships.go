package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func renderRelationships(w io.Writer, data []byte) {
	var response struct {
		Hunt     json.RawMessage `json:"file_hunt"`
		Activity *struct {
			Retained          *uint64           `json:"retained"`
			Missing           *uint64           `json:"missing_scope"`
			Evicted           *uint64           `json:"evicted"`
			Duplicates        *uint64           `json:"duplicate_ids"`
			Late              *uint64           `json:"unlinked_alerts"`
			Total             *uint64           `json:"total_groups"`
			Conflicts         json.RawMessage   `json:"relationship_conflicts"`
			RetainedConflicts json.RawMessage   `json:"retained_relationship_conflicts"`
			Groups            []json.RawMessage `json:"groups"`
			Files             json.RawMessage   `json:"files"`
		} `json:"activity"`
		Expired *uint64 `json:"source_expired_on_arrival"`
		Drops   *uint64 `json:"source_queue_drops"`
	}
	if json.Unmarshal(data, &response) != nil {
		// Read each optional panel separately on malformed aggregate data.
		var partial struct {
			Hunt     json.RawMessage `json:"file_hunt"`
			Activity *struct {
				Files json.RawMessage `json:"files"`
			} `json:"activity"`
		}
		if json.Unmarshal(data, &partial) == nil {
			renderReportedIndex(w, partial.Hunt)
			fmt.Fprintln(w, "  Related activity unknown")
			if partial.Activity != nil && partial.Activity.Files != nil {
				renderFileReceipts(w, partial.Activity.Files)
			}
		} else {
			fmt.Fprintln(w, "  Related activity unknown")
		}
		return
	}
	renderReportedIndex(w, response.Hunt)
	a := response.Activity
	if a == nil {
		return
	}
	if response.Drops == nil || a.Retained == nil || a.Total == nil || a.Missing == nil || a.Evicted == nil || a.Late == nil || a.Duplicates == nil || a.Groups == nil || uint64(len(a.Groups)) > *a.Total {
		fmt.Fprintln(w, "  Related activity unknown")
		if a.Files != nil {
			renderFileReceipts(w, a.Files)
		}
		return
	}
	fmt.Fprintf(w, "  RELATED ACTIVITY  %d observations, %d overlapping groups in 15 min\n", *a.Retained, *a.Total)
	fmt.Fprintf(w, "  Since startup  %d missing scope / %d displaced / %d repeated IDs / %d unlinked alerts / %d IP queue drops\n", *a.Missing, *a.Evicted, *a.Duplicates, *a.Late, *response.Drops)
	if response.Expired != nil {
		fmt.Fprintf(w, "  IP alerts outside the window on arrival  %d since startup\n", *response.Expired)
	}
	conflicts := renderRelationshipConflicts(w, *a.Retained, *a.Duplicates, a.RetainedConflicts, a.Conflicts)
	shown := min(5, len(a.Groups))
	fmt.Fprintf(w, "  Candidate rows: %d shown / %d returned / %d reported; groups may overlap.\n", shown, len(a.Groups), *a.Total)
	fmt.Fprintln(w, "  Operator review: unknown; external verification: unknown.")
	fmt.Fprintln(w, "  Review owner/revision and reviewed denominator: not supplied.")
	fmt.Fprintln(w, "  Benign/false-positive assessment: unknown.")
	for _, row := range a.Groups[:shown] {
		renderRelationshipCandidate(w, row, *a.Retained, conflicts)
	}
	renderFileReceipts(w, a.Files)
	fmt.Fprintln(w, "  Shared context or a returning path alone does not establish an incident.")
}

func renderReportedIndex(w io.Writer, data json.RawMessage) {
	var index *hunterReport
	if len(data) > 0 {
		if json.Unmarshal(data, &index) != nil {
			fmt.Fprintln(w, "  File index unknown")
		} else {
			index.render(w)
		}
	}
}

// Local presentation only: fields outside this allowlist cannot grant a review
// status. Decode only the rows actually shown; a bad row does not erase the rest.
type relationshipCandidate struct {
	Sequences    []uint64        `json:"recent_sequences"`
	Relationship string          `json:"relationship"`
	Provenance   string          `json:"provenance"`
	Samples      int             `json:"samples"`
	Kinds        []string        `json:"kinds"`
	First        json.RawMessage `json:"first_receipt"`
	Last         json.RawMessage `json:"last_receipt"`
	Alerts       []string        `json:"alert_ids"`
}

func relationshipCount(raw json.RawMessage) *uint64 {
	var n *uint64
	if json.Unmarshal(raw, &n) != nil {
		return nil
	}
	return n
}

func renderRelationshipConflicts(w io.Writer, retained, duplicates uint64, rawRecent, rawAll json.RawMessage) *uint64 {
	recent, all := relationshipCount(rawRecent), relationshipCount(rawAll)
	if recent != nil && *recent > retained {
		recent = nil
	}
	if all != nil && *all > duplicates {
		all = nil
	}
	if recent != nil && all != nil && *recent > *all {
		recent, all = nil, nil
	}
	fmt.Fprint(w, "  Conflicting relationship claims: ")
	if recent == nil {
		fmt.Fprint(w, "retained count unknown")
	} else {
		fmt.Fprintf(w, "%d/%d retained observations withheld from grouping", *recent, retained)
	}
	if all == nil {
		fmt.Fprintln(w, "; since-startup count unknown")
	} else {
		fmt.Fprintf(w, "; %d since startup\n", *all)
	}
	return recent
}

func relationshipTransport(s string) string {
	switch s {
	case "reported":
		return "reported"
	case "authenticated_sensor_transport":
		return "authenticated sensor transport"
	case "local_polling":
		return "local polling"
	case "local_realtime":
		return "local realtime"
	default:
		return "unknown"
	}
}
func relationshipKinds(kinds []string) string {
	if len(kinds) == 0 || len(kinds) > 8 {
		return "unknown"
	}
	seen := make(map[string]bool, len(kinds))
	for _, s := range kinds {
		switch s {
		case "process", "file", "network", "agent", "identity", "request", "artifact", "startup":
		default:
			return "unknown"
		}
		if seen[s] {
			return "unknown"
		}
		seen[s] = true
	}
	return strings.Join(kinds, " / ")
}
func renderRelationshipCandidate(w io.Writer, data json.RawMessage, retained uint64, conflicts *uint64) {
	var g relationshipCandidate
	if json.Unmarshal(data, &g) != nil || len(g.Sequences) == 0 || len(g.Sequences) > 8 || g.Sequences[0] == 0 || g.Samples < 2 || len(g.Sequences) > g.Samples || uint64(g.Samples) > retained || (conflicts != nil && uint64(g.Samples) > retained-*conflicts) {
		fmt.Fprintln(w, "  Incomplete group")
		return
	}
	if !validReceiptReferences(g.Sequences) {
		fmt.Fprintln(w, "  Incomplete group. Observation references incomplete")
		return
	}
	relation := g.Relationship
	switch relation {
	case "process", "file", "request", "agent run", "session":
	default:
		relation = "unknown"
	}
	fmt.Fprintf(w, "  #%d  candidate: %s  %d samples  kinds: %s\n", g.Sequences[0], relation, g.Samples, relationshipKinds(g.Kinds))
	fmt.Fprintf(w, "    Transport: %s\n", relationshipTransport(g.Provenance))
	if relation == "file" || relation == "process" && relationshipKinds(g.Kinds) != "unknown" && slices.Contains(g.Kinds, "file") {
		renderReportedFileReferences(w, g.Sequences, g.Samples)
	}
	var first, last time.Time
	if json.Unmarshal(g.First, &first) == nil && json.Unmarshal(g.Last, &last) == nil && !first.IsZero() && !last.IsZero() && !last.Before(first) && last.Sub(first) < 15*time.Minute {
		fmt.Fprintf(w, "    Receipts (UTC): %s to %s\n", first.UTC().Format(time.RFC3339Nano), last.UTC().Format(time.RFC3339Nano))
	} else {
		fmt.Fprintln(w, "    Receipt window: unknown")
	}
	if len(g.Alerts) > 0 {
		fmt.Fprintf(w, "    Linked alert %s\n", monitorFit(g.Alerts[0], 40))
	}
}

func holdOverview(items []core.GatewayHoldState) string {
	paused := 0
	for _, h := range items {
		switch h.State {
		case "paused":
			paused++
		case "ready", "released", "expired":
		default:
			return "Gateway holds unknown"
		}
	}
	return fmt.Sprintf("Gateway holds   %d paused / %d enrolled", paused, len(items))
}
func holdDetails(w io.Writer, items []core.GatewayHoldState) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintln(w, "  GATEWAY HOLDS  admission only / resets on restart")
	for _, item := range items {
		fmt.Fprintf(w, "  %s  %s  %ds  %d denials during last hold", monitorFit(item.Name, 48), monitorFit(item.State, 16), item.Seconds, item.Denied)
		if item.State == "paused" && item.Until != nil {
			fmt.Fprintf(w, "  until %s UTC", item.Until.UTC().Format("01-02 15:04:05"))
		}
		fmt.Fprintln(w)
	}
}

type hunterReport struct {
	State   string            `json:"state"`
	At      *time.Time        `json:"as_of"`
	Through *uint64           `json:"through"`
	Indexed *uint64           `json:"indexed"`
	Skipped *uint64           `json:"skipped"`
	Total   *uint64           `json:"total"`
	Matches []json.RawMessage `json:"matches"`
}

func (h *hunterReport) render(w io.Writer) {
	if h == nil {
		return
	}
	switch h.State {
	case "disabled", "starting", "stale", "stopped", "unavailable":
		fmt.Fprintf(w, "  Rust file hunter %s. No current results.\n", h.State)
		return
	case "observed":
	default:
		fmt.Fprintln(w, "  File index unknown")
		return
	}
	if h.At == nil || h.At.IsZero() || h.Through == nil || h.Indexed == nil || h.Skipped == nil || h.Total == nil || h.Matches == nil || uint64(len(h.Matches)) != min(*h.Total, 16) {
		fmt.Fprintln(w, "  File index unknown")
		return
	}
	fmt.Fprintf(w, "  RUST FILE HUNTER  %d indexed, %d excluded, %d groups through #%d at %s\n", *h.Indexed, *h.Skipped, *h.Total, *h.Through, h.At.UTC().Format(time.RFC3339))
	shown := min(5, len(h.Matches))
	fmt.Fprintf(w, "  Index groups  %d shown / %d returned / %d reported\n", shown, len(h.Matches), *h.Total)
	for _, raw := range h.Matches[:shown] {
		var m core.FileHuntMatch
		if json.Unmarshal(raw, &m) != nil || !validReceiptReferences(m.Samples) || slices.ContainsFunc(m.Samples, func(n uint64) bool { return n > *h.Through }) {
			fmt.Fprintln(w, "  Incomplete evidence")
			continue
		}
		label := "Same reported digest"
		if m.Relation == "same_writer" {
			label = "Shared reported writer"
		} else if m.Relation != "same_content" {
			fmt.Fprintln(w, "  Unknown relationship")
			continue
		}
		if m.Paths < 2 || m.Relation == "same_writer" && m.Paths < 3 || uint64(m.Paths) > *h.Indexed || len(m.Samples) != min(8, m.Paths) {
			fmt.Fprintln(w, "  Incomplete evidence")
			continue
		}
		fmt.Fprintf(w, "  %s across %d paths, observations %v\n", label, m.Paths, m.Samples)
		if len(m.Alerts) > 0 {
			fmt.Fprintf(w, "    Linked alert %s\n", monitorFit(m.Alerts[0], 40))
		}
	}
	fmt.Fprintln(w, "  A shared writer or digest is not proof of file creation by another file.")
	fmt.Fprintln(w, "  Review only. Backups or deployments can match. Current file presence is unknown.")
}
