package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sampleExposure = `{"state":"ready","as_of":"2026-12-22T17:00:00Z","open":1,"affected":{"assets":1,"components":1},"coverage":{"enrolled":2,"fresh":1,"partial":0,"stale":0,"not_reported":1,"components":3,"components_covered":2,"components_no_feed":1,"components_version_unknown":0,"skipped_rows":0},"feeds":[{"name":"vendor","state":"current"}]}`
const samplePage = `{"state":"ready","total":1,"offset":0,"limit":5,"items":[{"id":"11111111111111111111111111111111","revision":"22222222222222222222222222222222","asset":"node-1","component":{"name":"example-lib","version":"1.0"},"advisory":"EXAMPLE-1","severity":"high","status":"affected","fixed_version":"1.1","sources":[{"feed":"vendor","record":"EXAMPLE-1"}]}]}`

func TestExposureTerminalSnapshotAndBoundary(t *testing.T) {
	var paths []string
	read := func(_ context.Context, p string) ([]byte, error) {
		paths = append(paths, p)
		if p == "/api/v1/exposure" {
			return []byte(sampleExposure), nil
		}
		return []byte(samplePage), nil
	}
	var out bytes.Buffer
	err := watchExposure(context.Background(), &out, read, monitorOptions{once: true, full: true}, exposurePageOptions{limit: 5, sort: "priority"})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"EXPOSURE INVENTORY", "1 not reported", "2 of 3", "example-lib", "1.1", "EXAMPLE-1", "11111111111111111111111111111111"} {
		if !strings.Contains(out.String(), v) {
			t.Errorf("missing %q in %s", v, out.String())
		}
	}
	if len(paths) != 2 || !strings.Contains(paths[1], "limit=5") || strings.Contains(strings.Join(paths, ";"), "explain") {
		t.Fatalf("unexpected reads %v", paths)
	}
}
func TestExposureTerminalUnknownIsNotZero(t *testing.T) {
	for _, s := range []string{`{"state":"unavailable"}`, `{"state":"disabled"}`, `{"state":"ready","coverage":{}}`, `{"state":"ready","coverage":{"enrolled":2,"fresh":99}}`} {
		var out bytes.Buffer
		n := 0
		_ = watchExposure(context.Background(), &out, func(context.Context, string) ([]byte, error) { n++; return []byte(s), nil }, monitorOptions{once: true}, exposurePageOptions{limit: 5})
		if n != 1 || strings.Contains(out.String(), "0 affected") || !strings.Contains(strings.ToLower(out.String()), "unknown") {
			t.Errorf("bad unknown output {%s} reads=%d", out.String(), n)
		}
	}
}
func TestExposureTerminalExplanationRequiresNamedRouteAndExplicitConsent(t *testing.T) {
	const id = "11111111111111111111111111111111"
	const rev = "22222222222222222222222222222222"
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/exposure/explain" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Errorf("wrong call")
			return
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `{"available":true,"provider":"gemini","model":"fixture-model","epoch":"signed-route"}`)
			return
		}
		posts++
		if r.Header.Get("If-Match") != "\"signed-route\"" {
			t.Error("missing epoch")
		}
		b := new(bytes.Buffer)
		b.ReadFrom(r.Body)
		if b.String() != `{"id":"`+id+`","revision":"`+rev+`"}` {
			t.Errorf("unexpected local fields %s", b.String())
		}
		fmt.Fprint(w, `{"assisted":true,"focus":"check_vendor_fix","guidance":"DO NOT DISPLAY arbitrary response","citations":[]}`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := explainExposureCLI(ctx, &out, server.URL, "fixture", id, rev, "", "", false); err != nil || posts != 0 {
		t.Fatal(err, posts)
	}
	if err := explainExposureCLI(ctx, &out, server.URL, "fixture", id, rev, "openai", "fixture-model", true); err == nil || posts != 0 {
		t.Error("wrong provider permitted")
	}
	if err := explainExposureCLI(ctx, &out, server.URL, "fixture", id, rev, "gemini", "fixture-model", true); err != nil || posts != 1 {
		t.Fatal(err, posts)
	}
	if !strings.Contains(out.String(), "published fix") || strings.Contains(out.String(), "DO NOT DISPLAY") {
		t.Error(out.String())
	}
}

func TestExposureTerminalCoveragePartitionAndReviewEvidence(t *testing.T) {
	valid := strings.ReplaceAll(sampleExposure, `"components":3`, `"components":6`)
	valid = strings.ReplaceAll(valid, `"components_version_unknown":0,"skipped_rows":0`, `"components_version_unknown":3,"skipped_rows":4`)
	page := strings.ReplaceAll(samplePage, `"sources":[`, `"decision":{"state":"snoozed","reason":"Vendor is validating","expires_at":"2027-01-05T00:00:00Z"},"reasons":["Review this vendor build"],"sources":[`)
	for _, c := range []struct {
		s  string
		ok bool
	}{{valid, true}, {strings.ReplaceAll(valid, `"components":6`, `"components":1`), false}, {strings.ReplaceAll(valid, `"components_version_unknown":3`, `"unrelated":3`), false}} {
		lines, err := terminalInventory(context.Background(), func(_ context.Context, p string) ([]byte, error) {
			if p == "/api/v1/exposure" {
				return []byte(c.s), nil
			}
			return []byte(page), nil
		}, exposurePageOptions{limit: 5}, true)
		if c.ok != (err == nil) {
			t.Fatalf("inconsistent coverage: %v %s", err, lines)
		}
		if c.ok {
			all := strings.Join(lines, " ")
			for _, want := range []string{"3 components with unknown versions", "4 inventory rows skipped", "snoozed", "Vendor is validating", "Review this vendor build"} {
				if !strings.Contains(all, want) {
					t.Errorf("missing %s", want)
				}
			}
		}
	}
}

func TestExposureTerminalAdviceAndFeedAge(t *testing.T) {
	summary := `{"state":"ready","as_of":"2026-12-25T12:00:00Z","open":3,"affected":{"assets":2,"components":2},"coverage":{"enrolled":3,"fresh":3,"partial":0,"stale":0,"not_reported":0,"components":3,"components_covered":2,"components_no_feed":0,"components_version_unknown":1,"skipped_rows":0},"feeds":[{"name":"acme-vendor","state":"stale","generated_at":"2026-12-21T12:00:00Z","failures":2,"error":"snapshot file truncated"}]}`
	findings := `{"state":"ready","total":3,"offset":0,"limit":5,"items":[` +
		`{"id":"11111111111111111111111111111111","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","asset":"cam-1","component":{"name":"cam100","version":"1.2.0"},"advisory":"CVE-2026-1001","severity":"high","status":"affected","fixed_version":"1.3.0","sources":[{"feed":"acme-vendor","record":"CVE-2026-1001"}]},` +
		`{"id":"22222222222222222222222222222222","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","asset":"plc-boiler-1","group":"plant","component":{"name":"plc5","version":"1.0.0"},"advisory":"CVE-2026-1005","severity":"critical","status":"affected_no_fix","fix_state":"no_known_fix","sources":[{"feed":"acme-vendor","record":"CVE-2026-1005"}]},` +
		`{"id":"33333333333333333333333333333333","revision":"cccccccccccccccccccccccccccccccc","asset":"sensor-unk-1","component":{"name":"sensora","version":""},"advisory":"CVE-2026-1003","severity":"medium","status":"unknown","sources":[{"feed":"acme-vendor","record":"CVE-2026-1003"}]}` +
		`]}`

	lines, err := terminalInventory(context.Background(), func(_ context.Context, p string) ([]byte, error) {
		if p == "/api/v1/exposure" {
			return []byte(summary), nil
		}
		return []byte(findings), nil
	}, exposurePageOptions{limit: 5, sort: "priority"}, false)
	if err != nil {
		t.Fatalf("terminalInventory failed: %v", err)
	}
	out := strings.Join(lines, "\n")
	for _, want := range []string{
		"acme-vendor | stale | age 4d | last refresh failed: snapshot file truncated",
		"Next step: Install version 1.3.0 for cam100 on cam-1.",
		"Automatic network isolation is refused for plant/industrial control devices",
		"must not be treated as safe",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in terminal exposure output:\n%s", want, out)
		}
	}
}

func TestExposureTerminalReferenceIsInertHTTPS(t *testing.T) {
	for _, c := range []struct {
		s    string
		want bool
	}{{"https://vendor.example/advisories/3", true}, {"javascript:noop", false}, {"https://operator:secret@vendor.example/", false}, {"https://vendor.example/?secret=token", false}, {"http://vendor.example/", false}, {"https://vendor.example/\x1b[2J", false}} {
		if (terminalVendorLink(c.s) != "") != c.want {
			t.Fatal("invalid reference accepted or spared reference missing")
		}
	}
}

func TestExposureTerminalNarrowWrapPreservesCoverageAndRevision(t *testing.T) {
	lines := []string{"Coverage    2 enrolled | 1 fresh | 0 partial | 0 stale | 1 not reported", "  Revision: " + strings.Repeat("a", 32), "  Vendor: héllø 世界"}
	got := wrapExposureRows(lines, 32)
	compact := strings.Join(strings.Fields(strings.Join(got, " ")), " ")
	for _, s := range []string{"not reported", "0 stale", "1 fresh", "Revision:", strings.Repeat("a", 30), "héllø 世界"} {
		if !strings.Contains(compact, s) {
			t.Errorf("lost %q: %q", s, compact)
		}
	}
	for _, s := range got {
		if terminalCells(s) > 32 {
			t.Fatalf("overlong %q", s)
		}
	}
}

func TestExposureDisplayLabels(t *testing.T) {
	stamp := time.Date(2026, time.July, 1, 9, 0, 0, 0, time.UTC)
	before, ahead := stamp.Add(-96*time.Hour), stamp.Add(time.Second)
	var zero time.Time
	for _, tc := range []struct {
		asOf, generated *time.Time
		want            string
	}{
		{nil, &stamp, "age unknown"},
		{&stamp, nil, "age unknown"},
		{&stamp, &zero, "age unknown"},
		{&zero, &stamp, "age unknown"},
		{&stamp, &ahead, "age unknown (timestamp after snapshot)"},
		{&stamp, &before, "age 4d"},
		{&stamp, &stamp, "age <1m"},
	} {
		if got := exposureAgeLabel(tc.asOf, tc.generated); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	for n, want := range map[int]string{0: "Coverage may be incomplete", 1: "only finding", 3: "last of 3 findings"} {
		if got := exposureEmptyLabel(n); !strings.Contains(got, want) {
			t.Errorf("unexpected empty page %q", got)
		}
	}
	for raw, want := range map[string]string{"": "(version not reported)", "   ": "(version not reported)", "Example A": "Example A"} {
		if got := exposureVersionLabel(raw); got != want {
			t.Errorf("version label %q", got)
		}
	}
	for width := 1; width <= 100; width++ {
		s := exposureFooterLabel(width)
		if len(s) > width || width >= 6 && !strings.Contains(s, "Ctrl+C") || width >= 2 && width < 6 && s != "^C" || width >= 28 && !strings.Contains(s, "--full") {
			t.Errorf("bad footer at %d cells: %q", width, s)
		}
	}
}

func TestExposureInstantLabel(t *testing.T) {
	example := time.Date(2024, time.March, 1, 0, 0, 0, 123456789, time.FixedZone("Example", 5*3600+45*60))
	for _, tc := range []struct {
		stamp time.Time
		want  string
	}{
		{time.Time{}, "unknown"},
		{time.Unix(0, 0), "1970-01-01T00:00:00Z"},
		{time.Unix(-1, 999999999), "1969-12-31T23:59:59.999999999Z"},
		{example, "2024-02-29T18:15:00.123456789Z"},
		{example.Add(time.Nanosecond), "2024-02-29T18:15:00.12345679Z"},
	} {
		if got := exposureInstantLabel(tc.stamp); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
