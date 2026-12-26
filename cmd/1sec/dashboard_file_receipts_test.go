package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func fileReceiptExample(seq int, when string) map[string]any {
	return map[string]any{"sequence": seq, "last_receipt": when, "source": "reported",
		"latest_change": "created", "observations": 2, "with_process": 1, "writer_changes": 0,
		"reappearances": 1, "order_or_loss_unknown": false, "last_comparison": "same"}
}

func fileReceiptReport(t *testing.T, rows []any, paths int, hunt any, compact bool) string {
	t.Helper()
	files := map[string]any{"observations": paths * 2, "with_process": paths, "paths": paths,
		"uncertain_paths": 0, "reappearances": paths, "without_path": 0}
	for _, row := range rows {
		if v, ok := row.(map[string]any); ok && v["order_or_loss_unknown"] == true {
			files["uncertain_paths"] = 1
		}
	}
	if rows != nil {
		files["recent"] = rows
	}
	data, err := json.Marshal(map[string]any{"status": "running", "active_sources": 0, "source_queue_drops": 0,
		"activity": map[string]any{"retained": paths*2 + 1, "missing_scope": 0, "evicted": 0, "duplicate_ids": 0,
			"unlinked_alerts": 0, "total_groups": 0, "groups": []any{}, "files": files}, "file_hunt": hunt})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	renderCorrelationReport(&b, data, compact)
	return b.String()
}

func TestFileReceiptTimeline(t *testing.T) {
	a := fileReceiptExample(87, "2026-01-02T09:00:03+07:00")
	b := fileReceiptExample(90, "2026-01-02T02:00:01Z")
	a["order_or_loss_unknown"] = true
	for _, compact := range []bool{true, false} {
		got := fileReceiptReport(t, []any{a, b}, 2, nil, compact)
		candidateHas(t, got, "2 shown / 2 returned / 2 paths", "#90  2026-01-02T02:00:01Z", "#87  2026-01-02T02:00:03Z",
			"order or loss uncertain", "1/2 with process", "writer changes 0", "receipt time", "current run")
		if strings.Index(got, "#90") > strings.Index(got, "#87") {
			t.Fatal("receipt sequence used as time")
		}
	}
}

func TestFileReceiptMalformedTimeDoesNotHideOtherEvidence(t *testing.T) {
	got := fileReceiptReport(t, []any{fileReceiptExample(4, "bad"), fileReceiptExample(5, "2026-01-01T00:00:00Z")}, 2,
		map[string]any{"state": "stale"}, false)
	candidateHas(t, got, "RELATED ACTIVITY", "Rust file hunter stale", "#5  2026-01-01T00:00:00Z", "#4  receipt unknown")
	if strings.Index(got, "#4") < strings.Index(got, "#5") {
		t.Fatal("undated receipt shown as earliest")
	}
}

func TestFileReceiptOmissionsAreUnknown(t *testing.T) {
	row := map[string]any{"sequence": 2, "source": "reported", "last_receipt": "0001-01-01T00:00:00Z"}
	got := fileReceiptReport(t, []any{row}, 1, nil, false)
	candidateHas(t, got, "#2  receipt unknown", "writer changes unknown", "returns unknown", "order and loss unknown", "digest unknown")
	if strings.Contains(got, "writer changes 0") || strings.Contains(got, "0001-01") {
		t.Fatal(got)
	}
}

func TestFileReceiptEmptyAndMissing(t *testing.T) {
	a := fileReceiptReport(t, []any{}, 0, nil, true)
	b := fileReceiptReport(t, nil, 2, nil, true)
	c := fileReceiptReport(t, []any{}, 2, nil, true)
	candidateHas(t, a, "No file paths reported")
	for _, v := range []string{b, c} {
		candidateHas(t, v, "File details unavailable")
		if strings.Contains(v, "No file paths reported") {
			t.Fatal(v)
		}
	}
}

func TestFileReceiptBadIndexIsIsolated(t *testing.T) {
	got := fileReceiptReport(t, []any{fileReceiptExample(4, "2026-01-02T00:00:00Z")}, 1,
		map[string]any{"state": "observed", "as_of": "bad"}, true)
	candidateHas(t, got, "File index unknown", "RELATED ACTIVITY", "#4  2026-01-02T00:00:00Z")
}

func TestFileReceiptBoundedAndPrivate(t *testing.T) {
	var rows []any
	for n := 16; n >= 1; n-- {
		row := fileReceiptExample(n, fmt.Sprintf("2026-01-02T00:00:%02dZ", n))
		row["path"] = "private-example"
		row["source"] = "private-example"
		row["latest_change"] = "private-example"
		row["last_comparison"] = "private-example"
		row["quarantine_confirmed"] = true
		rows = append(rows, row)
	}
	got := fileReceiptReport(t, rows, 21, nil, false)
	candidateHas(t, got, "16 shown / 16 returned / 21 paths", "#16  2026", "#1  2026", "digest unknown", "quarantine unconfirmed")
	if strings.Contains(got, "private-example") || strings.Contains(got, "quarantine confirmed") {
		t.Fatal(got)
	}
}

func TestFileReceiptPartialRows(t *testing.T) {
	a := fileReceiptExample(1, "2026-01-01T00:00:00Z")
	a["writer_changes"] = -1
	b := fileReceiptExample(2, "2026-01-01T00:00:00Z")
	b["with_process"] = 3
	got := fileReceiptReport(t, []any{nil, a, b, fileReceiptExample(3, "2026-01-02T00:00:00Z")}, 4, nil, false)
	candidateHas(t, got, "Incomplete file row", "#3  2026-01-02T00:00:00Z", "writer changes unknown", "process count unknown")
	if strings.Contains(got, "#0 ") || strings.Contains(got, "3/2 with process") {
		t.Fatal(got)
	}
}

func TestFileReceiptIndexSamplesAndLimits(t *testing.T) {
	var matches []any
	for n := 0; n < 6; n++ {
		matches = append(matches, map[string]any{"relation": "same_content", "paths": 2, "samples": []int{12 - 2*n, 11 - 2*n}})
	}
	h := map[string]any{"state": "observed", "indexed": 12, "skipped": 0, "through": 12, "total": 6, "as_of": "2026-01-01T00:00:00Z", "matches": matches}
	got := fileReceiptReport(t, []any{}, 0, h, true)
	candidateHas(t, got, "5 shown / 6 returned / 6 reported", "Same reported digest across 2 paths", "not proof of file creation")
}

func TestFileReceiptReferencesStayWithinReportedGroup(t *testing.T) {
	for _, relation := range []string{"file", "process"} {
		root, _, g := candidateReadbackWire()
		g["relationship"] = relation
		g["kinds"] = []string{"process", "file"}
		g["samples"] = 3
		g["recent_sequences"] = []int{8, 3}
		got := renderCandidateFixture(t, root)
		candidateHas(t, got, "Current run, 2 of 3 observations #8 #3")
		for _, bad := range [][]int{{8, 8}, {8, 0}} {
			g["recent_sequences"] = bad
			got = renderCandidateFixture(t, root)
			candidateHas(t, got, "Observation references incomplete")
			if strings.Contains(got, "#8 #") {
				t.Fatal(got)
			}
		}
	}
	root, _, _ := candidateReadbackWire()
	if strings.Contains(renderCandidateFixture(t, root), "Current run,") {
		t.Fatal("non-file group was relabeled")
	}
}
func TestFileReceiptDuplicateReferenceAndEqualTimes(t *testing.T) {
	var rows []any
	for _, id := range []int{9, 8, 7, 8} {
		rows = append(rows, fileReceiptExample(id, "2026-01-01T09:00:00Z"))
	}
	got := fileReceiptReport(t, rows, 4, nil, false)
	candidateHas(t, got, "2 shown / 4 returned / 4 paths", "2 omitted", "#7  2026", "#9  2026")
	if strings.Contains(got, "#8  ") || strings.Index(got, "#7") > strings.Index(got, "#9") {
		t.Fatal(got)
	}
}
func TestFileReceiptOverLimit(t *testing.T) {
	var rows []any
	for i := 1; i <= 17; i++ {
		rows = append(rows, fileReceiptExample(i, "2026-01-01T00:00:00Z"))
	}
	got := fileReceiptReport(t, rows, 17, nil, false)
	candidateHas(t, got, "File details unavailable", "RELATED ACTIVITY")
	if strings.Contains(got, "#17  ") {
		t.Fatal(got)
	}
}

func TestFileReceiptSummaryDoesNotEraseRows(t *testing.T) {
	for _, bad := range []any{nil, "bad", 7} {
		root, a, _ := candidateReadbackWire()
		a["files"] = map[string]any{"observations": 2, "with_process": 1, "reappearances": 1,
			"paths": 1, "without_path": 0, "uncertain_paths": bad,
			"recent": []any{fileReceiptExample(25, "2026-01-02T00:00:03Z")}}
		got := renderCandidateFixture(t, root)
		candidateHas(t, got, "File evidence unknown", "1 shown / 1 returned / paths unknown", "#25  2026-01-02T00:00:03Z", "candidate: request")
		if strings.Contains(got, "0 uncertain paths") {
			t.Fatal(got)
		}
	}
}

func TestFileReceiptUnreadableDuplicateStillConflicts(t *testing.T) {
	a := fileReceiptExample(13, "2026-01-01T00:00:00Z")
	bad := map[string]any{"source": 42, "sequence": 13}
	b := fileReceiptExample(18, "2026-01-01T00:00:01Z")
	got := fileReceiptReport(t, []any{a, bad, b}, 3, nil, true)
	candidateHas(t, got, "1 shown / 3 returned / 3 paths", "2 omitted", "#18  2026")
	if strings.Contains(got, "#13") {
		t.Fatal(got)
	}
}

func TestFileReceiptBadReferenceHasNoHeaderID(t *testing.T) {
	root, _, g := candidateReadbackWire()
	g["relationship"] = "file"
	for _, refs := range [][]int{{8, 8}, {8, 0}} {
		g["recent_sequences"] = refs
		got := renderCandidateFixture(t, root)
		candidateHas(t, got, "Observation references incomplete")
		if strings.Contains(got, "#8") {
			t.Fatal(got)
		}
	}
}
