package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func qualityHistory() map[string]any {
	return map[string]any{"paths": 1, "observations": 2, "with_process": 1, "without_path": 0,
		"reappearances": 1, "uncertain_paths": 0, "recent": []any{fileReceiptExample(25, "2026-10-05T04:03:02Z")}}
}

func TestReceiptQualityActivityIsolation(t *testing.T) {
	for _, bad := range []map[string]any{{"groups": nil}, {"groups": 42}, {"retained": "?"}, {"total_groups": 0}, {"duplicate_ids": nil}} {
		root, a, _ := candidateReadbackWire()
		a["files"] = qualityHistory()
		for k, v := range bad {
			a[k] = v
		}
		got := renderCandidateFixture(t, root)
		candidateHas(t, got, "Related activity unknown", "#25  2026-10-05T04:03:02Z")
		if strings.Contains(got, "candidate: request") {
			t.Fatal("displayed unverified group")
		}
	}
}

func TestReceiptQualitySourceCountIsolation(t *testing.T) {
	root, a, _ := candidateReadbackWire()
	a["files"] = qualityHistory()
	root["source_queue_drops"] = "?"
	got := renderCandidateFixture(t, root)
	candidateHas(t, got, "Related activity unknown", "#25  2026-10-05T04:03:02Z")
}

func TestReceiptQualityIndexBounds(t *testing.T) {
	for _, bad := range []any{[]int{0, 1}, []int{8, 8}, []int{9, 13}, []int{3, -1}, "invalid"} {
		matches := []any{map[string]any{"relation": "same_content", "paths": 2, "samples": bad, "alert_ids": []string{"unusable-link"}},
			map[string]any{"relation": "same_writer", "paths": 3, "samples": []int{12, 7, 1}}}
		h := map[string]any{"state": "observed", "indexed": 8, "skipped": 1, "through": 12, "total": 2, "as_of": "2026-01-02T00:00:00Z", "matches": matches}
		got := fileReceiptReport(t, []any{}, 0, h, true)
		candidateHas(t, got, "Incomplete evidence", "Shared reported writer across 3 paths")
		if strings.Contains(got, "Same reported digest across") || strings.Contains(got, "unusable-link") {
			t.Errorf("bad sample shown for %v", bad)
		}
	}
}

func TestReceiptQualitySummaryAgreement(t *testing.T) {
	for _, bad := range []map[string]any{{"uncertain_paths": 0}, {"with_process": 0}, {"reappearances": 0}} {
		root, a, _ := candidateReadbackWire()
		f := qualityHistory()
		f["uncertain_paths"] = 1
		f["recent"].([]any)[0].(map[string]any)["order_or_loss_unknown"] = true
		for k, v := range bad {
			f[k] = v
		}
		a["files"] = f
		got := renderCandidateFixture(t, root)
		candidateHas(t, got, "File evidence unknown", "#25  2026-10-05T04:03:02Z", "order or loss uncertain")
		if strings.Contains(got, "0 uncertain paths") {
			t.Fatal(got)
		}
	}
}

func TestReceiptQualityImpossibleCounts(t *testing.T) {
	row := fileReceiptExample(4, "2026-01-02T00:00:00Z")
	row["writer_changes"] = 1 // a single attributed observation cannot show a change
	row["reappearances"] = 2  // two returns require more than two observations
	got := fileReceiptReport(t, []any{row}, 1, nil, true)
	candidateHas(t, got, "writer changes unknown", "returns unknown", "#4  2026")
}

func TestReceiptQualityOverflow(t *testing.T) {
	f := qualityHistory()
	f["paths"] = 2
	f["observations"] = uint64(^uint64(0))
	a, b := fileReceiptExample(4, "2026-01-02T00:00:00Z"), fileReceiptExample(5, "2026-01-02T00:00:01Z")
	a["observations"] = uint64(^uint64(0))
	f["recent"] = []any{a, b}
	body, _ := json.Marshal(f)
	var out bytes.Buffer
	renderFileReceipts(&out, body)
	candidateHas(t, out.String(), "File evidence unknown", "#4  2026", "#5  2026")
}

type qualityWriter struct {
	buf   bytes.Buffer
	calls int
}

func (w *qualityWriter) Write(p []byte) (int, error) { w.calls++; return w.buf.Write(p) }

func TestReceiptQualitySingleWrite(t *testing.T) {
	f := qualityHistory()
	body, _ := json.Marshal(f)
	var w qualityWriter
	renderFileReceipts(&w, body)
	if w.calls != 1 {
		t.Errorf("one file panel should take one write, got %d", w.calls)
	}
	candidateHas(t, w.buf.String(), "1 shown / 1 returned / 1 path\n", "#25  2026-10-05T04:03:02Z")
}

func TestReceiptQualityCountLabels(t *testing.T) {
	for _, tc := range []struct {
		paths, returns, uncertain int
		want                      string
	}{
		{0, 0, 0, "0 returns, 0 paths, 0/0 with process, 0 without path, 0 uncertain paths"},
		{1, 1, 1, "1 return, 1 path, 0/2 with process, 0 without path, 1 uncertain path"},
		{2, 1, 0, "1 return, 2 paths, 0/4 with process, 0 without path, 0 uncertain paths"},
		{2, 2, 1, "2 returns, 2 paths, 0/4 with process, 0 without path, 1 uncertain path"},
	} {
		body, err := json.Marshal(map[string]any{
			"paths": tc.paths, "observations": tc.paths * 2, "reappearances": tc.returns,
			"uncertain_paths": tc.uncertain, "without_path": 0, "with_process": 0, "recent": []any{},
		})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		renderFileReceipts(&out, body)
		if !strings.HasPrefix(out.String(), "  FILE HISTORY  "+tc.want+"\n") {
			t.Errorf("wanted summary %q, got %q", tc.want, out.String())
		}
	}
}

func TestReceiptQualityReferenceOrder(t *testing.T) {
	f := qualityHistory()
	a := fileReceiptExample(10, "2026-01-01T01:00:00.000000002+01:00")
	b := fileReceiptExample(20, "2026-01-01T00:00:00.000000001Z")
	f["recent"] = []any{a, b}
	f["paths"] = 3
	f["observations"] = 6
	f["reappearances"] = 3
	f["with_process"] = 3
	body, _ := json.Marshal(f)
	var buf bytes.Buffer
	renderFileReceipts(&buf, body)
	got := buf.String()
	candidateHas(t, got, "2 shown / 2 returned / 3 paths", "#20  2026-01-01T00:00:00.000000001Z", "#10  2026-01-01T00:00:00.000000002Z")
	if strings.Index(got, "#20") >= strings.Index(got, "#10") {
		t.Error(fmt.Sprint("out of order: ", got))
	}
}
