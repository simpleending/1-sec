package apifortress

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// The built-in access collector reports the final status and request method on
// http_request for every completion. Its optional error response has no method.
func TestCompletedAccessErrorSpikeIsEndpointObservation(t *testing.T) {
	cp := newCapPipeline()
	f := startedFortress(t, cp.AlertPipeline)
	defer f.Stop()
	sequence := 0
	emit := func(source, kind string, status interface{}, observed bool) {
		t.Helper()
		sequence++
		ev := core.NewSecurityEvent("nginx", kind, core.SeverityInfo, "routine access fixture")
		ev.Source = source
		ev.SourceIP = fmt.Sprintf("192.0.2.%d", 1+sequence%100)
		ev.ObservationOnly = observed
		ev.Details["path"] = fmt.Sprintf("/availability?private-fixture=%d", sequence)
		ev.Details["status_code"] = status
		ev.Details["response_size"] = "256"
		if kind == "http_request" {
			ev.Details["method"] = "GET"
		}
		if err := f.HandleEvent(ev); err != nil {
			t.Fatal(err)
		}
		if ev.ObservationOnly != observed || ev.SourceIP == "" {
			t.Fatal("mutated original telemetry")
		}
	}
	closeWindow := func() {
		t.Helper()
		states := f.responseAnalyzer.endpoints.Values()
		if len(states) == 0 {
			t.Fatal("real access-log status was ignored")
		}
		for _, state := range states {
			state.windowStart = time.Now().Add(-6 * time.Minute)
		}
	}
	alerts := func() []*core.Alert {
		var out []*core.Alert
		for _, a := range cp.GetAlerts(core.SeverityInfo, 10000) {
			if a.Type == "error_rate_spike" {
				out = append(out, a)
			}
		}
		return out
	}
	const origin = "collector:site-a"
	for window := 0; window < 4; window++ {
		for i := 0; i < 20; i++ {
			emit(origin, "http_request", "200", false)
		}
		emit(origin, "http_response", "404", false)
		emit(origin, "http_request", "404", false)
		closeWindow()
	}
	for i := 0; i < 16; i++ {
		emit(origin, "http_request", "200", false)
	}
	for i := 0; i < 55; i++ {
		// Neither an unrelated collector nor a report-only source that uses the
		// same label should borrow this origin's baseline.
		emit("collector:site-b", "http_request", "503", false)
		emit(origin, "http_request", "503", true)
	}
	if len(alerts()) != 0 {
		t.Fatal("unrelated sources or an untrained route borrowed a baseline")
	}
	for i := 0; i < 14; i++ {
		emit(origin, "http_response", "503", false)
		emit(origin, "http_request", "503", false)
	}
	found := alerts()
	if len(found) != 1 {
		t.Fatalf("got %d error-spike observations for one window; want 1", len(found))
	}
	alert := found[0]
	if !alert.ObservationOnly || alert.Metadata["source_ip"] != nil || strings.Contains(alert.Description, "192.0.2.") || strings.Contains(alert.Description, "private-fixture") || !strings.Contains(alert.Description, "GET /availability") {
		t.Fatalf("wrong endpoint evidence: %+v", alert)
	}
	closeWindow()
	for i := 0; i < 55; i++ {
		emit(origin, "http_request", 503, false)
	}
	if len(alerts()) != 2 {
		t.Fatalf("expected exactly one new observation in a new window, got %d total", len(alerts()))
	}
}

func TestCompletedAccessStatusMustBeARealHTTPStatus(t *testing.T) {
	f := startedFortress(t, nil)
	defer f.Stop()
	for _, value := range []interface{}{100, float64(101), "103", 199, "200", 404, float64(503), "0200", "+200", "-200", "2e2", "5xx", 99, 600, float64(401.5), "600", nil} {
		ev := makeAPIRequest("/availability", "GET", "", "", "")
		ev.Details["status_code"] = value
		if err := f.HandleEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	states := f.responseAnalyzer.endpoints.Values()
	if len(states) != 1 {
		t.Fatalf("expected one route, got %d", len(states))
	}
	if states[0].totalRequests != 3 || states[0].errorCount != 2 {
		t.Fatalf("expected 3 final completions and 2 errors; got %d/%d", states[0].totalRequests, states[0].errorCount)
	}
}

// Exercise the actual configured file tailer and its serialized event contract.
// The embedded broker only listens on a random loopback port; all input is a
// disposable access log with ordinary responses, not requests to any service.
func TestCompletedAccessLocalNginxContract(t *testing.T) {
	t.Run("individual_appends", func(t *testing.T) { checkAccessWrites(t, false) })
	t.Run("single_batch", func(t *testing.T) { checkAccessWrites(t, true) })
}

func checkAccessWrites(t *testing.T, batch bool) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// The original ten seconds include setup. Report the failing phase rather
	// than attributing a late setup to lost events.
	checkTime := func(phase string) {
		t.Helper()
		if err := ctx.Err(); err != nil {
			t.Fatalf("%s after %s: %v", phase, time.Since(start), err)
		}
	}
	root := t.TempDir()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: filepath.Join(root, "bus")}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	checkTime("starting the embedded bus")
	events := make(chan *core.SecurityEvent, 4)
	if err := bus.SubscribeToAllEvents(func(event *core.SecurityEvent) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	}); err != nil {
		t.Fatal(err)
	}
	// Open the empty fixture once and keep the same file through startup.
	// Start the reader on the empty file before the first append in both cases.
	logFile := filepath.Join(root, "access.log")
	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	var rows []string
	expected := make(map[string]bool)
	for i, status := range []int{200, 503, 200} {
		rows = append(rows, fmt.Sprintf(`192.0.2.23 - - [12/Dec/2026:10:00:00 +0000] "GET /availability?sample=%d HTTP/1.1" %d 256 "-" "fixture"`+"\n", i, status))
		expected[fmt.Sprintf("http_request /availability?sample=%d %d", i, status)] = true
	}
	expected["http_response /availability?sample=1 503"] = true
	if batch {
		rows = []string{strings.Join(rows, "")}
	}
	tailer := collect.NewNginxCollector(logFile, "availability-fixture")
	if err := tailer.Start(ctx, bus, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = tailer.Stop()
		}
	}()
	checkTime("starting the fixture reader")
	for i, row := range rows {
		if _, err := file.WriteString(row); err != nil {
			t.Fatalf("fixture write %d: %v", i+1, err)
		}
	}
	err = file.Close()
	file = nil
	if err != nil {
		t.Fatal(err)
	}
	checkTime("writing the three fixture rows")
	t.Logf("fixture ready and closed after %s", time.Since(start))
	f := startedFortress(t, nil)
	defer f.Stop()
	requests, responses := 0, 0
	for i := 0; i < 4; i++ {
		select {
		case event := <-events:
			if event.Source != "collector:availability-fixture" {
				t.Fatalf("unexpected collector: %s", event.Source)
			}
			key := fmt.Sprintf("%s %v %v", event.Type, event.Details["path"], event.Details["status_code"])
			if !expected[key] {
				t.Fatalf("unexpected or repeated fixture observation %q", key)
			}
			delete(expected, key)
			switch event.Type {
			case "http_request":
				requests++
			case "http_response":
				responses++
			}
			if err := f.HandleEvent(event); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatalf("local file tail / transport did not deliver the ordinary observations: %v", ctx.Err())
		}
	}
	checkTime("receiving the four observations")
	// Join the reader before inspecting its publication counters.
	if err := tailer.Stop(); err != nil {
		t.Fatal(err)
	}
	stopped = true
	metrics := bus.GetMetrics()
	if len(expected) != 0 || metrics["events_published"] != 4 || metrics["events_failed"] != 0 {
		t.Fatalf("missing %d observations, published %d, failed %d", len(expected), metrics["events_published"], metrics["events_failed"])
	}
	states := f.responseAnalyzer.endpoints.Values()
	if requests != 3 || responses != 1 || len(states) != 1 {
		t.Fatalf("got %d requests, %d responses, %d endpoint histories", requests, responses, len(states))
	}
	if states[0].totalRequests != 3 || states[0].errorCount != 1 {
		t.Fatalf("double counted or lost a completion: %+v", states[0])
	}
	checkTime("checking completed requests")
	t.Logf("writes=%d requests=%d responses=%d histories=%d errors=%d elapsed=%s", len(rows), requests, responses, len(states), states[0].errorCount, time.Since(start))
}

// Structured response integrations still contribute response bytes. A response
// carries no second completion, even when it includes the request method.
func TestCompletedAccessKeepsStructuredResponseSizeSignal(t *testing.T) {
	cp := newCapPipeline()
	f := startedFortress(t, cp.AlertPipeline)
	defer f.Stop()
	send := func(kind, source string, size int) {
		ev := core.NewSecurityEvent("gateway", kind, core.SeverityInfo, "fixture")
		ev.Source = source
		ev.Details["method"] = "GET"
		ev.Details["path"] = "/summary"
		ev.Details["status_code"] = float64(200)
		ev.Details["response_size"] = float64(size)
		if err := f.HandleEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4; i++ {
		send("api_request", "gateway-A", 0)
		send("api_response", "gateway-A", 1024)
		states := f.responseAnalyzer.endpoints.Values()
		if len(states) != 1 {
			t.Fatalf("got %d learned routes", len(states))
		}
		states[0].windowStart = time.Now().Add(-6 * time.Minute)
	}
	send("api_request", "gateway-A", 0)
	send("api_response", "gateway-B", 20*1024)
	if cp.hasAlertType("response_size_anomaly") {
		t.Fatal("response borrowed another producer's baseline")
	}
	send("api_response", "gateway-A", 20*1024)
	if !cp.hasAlertType("response_size_anomaly") {
		t.Fatal("lost normal structured response-size detection")
	}
	if cp.hasAlertType("error_rate_spike") {
		t.Fatal("healthy structured responses counted as errors")
	}
	if got := f.responseAnalyzer.endpoints.Values()[0].totalRequests; got != 1 {
		t.Fatalf("companion responses double counted: %d", got)
	}
}

func BenchmarkCompletedHTTPAccessAccounting(b *testing.B) {
	analyzer := NewResponseAnomalyAnalyzer()
	event := core.NewSecurityEvent("nginx", "http_request", core.SeverityInfo, "fixture")
	event.Source = "collector:fixture"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		route, _ := responseRoute(event, "GET", "/availability?sample=placeholder")
		analyzer.RecordRequest(route, completedHTTPStatus("200"))
	}
}

func TestResponseRouteRetainsOnlyBoundedLabels(t *testing.T) {
	e := core.NewSecurityEvent("nginx", "http_request", core.SeverityInfo, "ordinary access log entry")
	e.Source = strings.Repeat("collector", 100)
	if _, ok := responseRoute(e, "GET", "/health"); ok {
		t.Fatal("oversize feed label retained in aggregate state")
	}
	e.Source = "edge-1"
	if _, ok := responseRoute(e, "GET", "/"+strings.Repeat("example", 400)); ok {
		t.Fatal("oversize path retained in aggregate state")
	}
	if route, ok := responseRoute(e, "GET", "/health?"+strings.Repeat("x", 3000)); !ok || route.path != "/health" {
		t.Fatal("irrelevant query changed the bounded route")
	}
}
