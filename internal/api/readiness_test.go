package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
)

func TestReadinessAndLivenessHaveDifferentFailureSemantics(t *testing.T) {
	engine := testEngine()
	engine.Config.Bus.Port = -1
	engine.Config.Bus.DataDir = t.TempDir()
	bus, err := core.NewEventBus(&engine.Config.Bus, engine.Logger)
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	engine.Bus = bus
	s := newTestServer(engine)
	check := func(path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body.String())
		}
	}
	check("/health", http.StatusOK)
	check("/live", http.StatusOK)
	engine.Config.Collectors = core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "github", LogPath: "private/repo"}}}
	check("/health", http.StatusOK) // a third-party source cannot take the service out of rotation
	w := httptest.NewRecorder()
	s.server.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
	var health struct {
		Polls struct{ Status string } `json:"github_workflow_polls"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil || health.Polls.Status != "unknown" {
		t.Fatalf("missing initial coverage evidence: %s", w.Body.String())
	}
	check("/live", http.StatusOK)
	engine.Config.Collectors.Enabled = false
	engine.Config.Archive.Enabled = true
	archiveCfg := core.DefaultArchiveConfig()
	archiveCfg.Enabled = true
	archiveCfg.Dir = t.TempDir()
	engine.Archiver, err = core.NewArchiver(archiveCfg, bus, engine.Logger)
	if err != nil {
		t.Fatal(err)
	}
	// A constructed archive without successful consumer startup is not ready.
	check("/health", http.StatusServiceUnavailable)
	check("/live", http.StatusOK)
	engine.Config.Archive.Enabled = false
	engine.Config.RustEngine.Enabled = true
	check("/health", http.StatusServiceUnavailable)
	check("/live", http.StatusOK)
	engine.Config.RustEngine.Enabled = false
	bus.Close()
	check("/health", http.StatusServiceUnavailable)
	check("/live", http.StatusOK)
}

type workflowHealthFixture func(*http.Request) (*http.Response, error)

func (f workflowHealthFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConfiguredGitHubPollsReachPublicReadiness(t *testing.T) {
	engine := testEngine()
	engine.Config.Bus.Port = -1
	engine.Config.Bus.DataDir = t.TempDir()
	bus, err := core.NewEventBus(&engine.Config.Bus, engine.Logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	engine.Bus = bus
	t.Setenv("GITHUB_TOKEN", "inert-unit-test-token")
	// The actual collector client uses DefaultTransport. Keep this test serial,
	// entirely in memory, and restore the transport after the workers stop.
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = workflowHealthFixture(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, `{"total_count":0,"workflow_runs":[]}`
		if r.Method != http.MethodGet || r.URL.Host != "api.github.com" {
			return nil, errors.New("fixture refused unexpected request")
		}
		switch r.URL.Path {
		case "/repos/private/quiet/actions/runs":
		case "/repos/private/unavailable/actions/runs":
			status, body = http.StatusServiceUnavailable, "private-provider-error"
		default:
			return nil, errors.New("fixture refused unexpected path")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	for _, unavailable := range []bool{false, true} {
		name := "quiet"
		if unavailable {
			name = "quiet-and-one-failed"
		}
		t.Run(name, func(t *testing.T) {
			cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "github", LogPath: "private/quiet"}}}
			if unavailable {
				cfg.Sources = append(cfg.Sources, core.CollectorConfig{Type: "github", LogPath: "private/unavailable"})
			}
			engine.Config.Collectors = cfg
			manager := collect.NewManager(engine.Logger)
			if err := manager.StartAll(t.Context(), cfg, bus); err != nil {
				t.Fatal(err)
			}
			defer manager.StopAll()
			s := NewServerWithCollectors(engine, manager)
			var found bool
			for deadline := time.Now().Add(4 * time.Second); !found && time.Now().Before(deadline); {
				rec := httptest.NewRecorder()
				s.server.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))
				var result struct {
					Polls struct {
						Configured int
						Status     string
						States     map[string]int
					} `json:"github_workflow_polls"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				for _, sensitive := range []string{"private/", "inert-unit-test-token", "private-provider-error"} {
					if strings.Contains(rec.Body.String(), sensitive) {
						t.Fatal("public health exposed private source details")
					}
				}
				wantCoverage := "current"
				if unavailable {
					wantCoverage = "degraded"
				}
				found = result.Polls.States["current"] == 1 && result.Polls.Configured == len(cfg.Sources) && (!unavailable || result.Polls.States["fetch_failed"] == 1)
				if found && (rec.Code != http.StatusOK || result.Polls.Status != wantCoverage) {
					t.Fatalf("HTTP %d, expected a ready service and %s poll coverage: %s", rec.Code, wantCoverage, rec.Body.String())
				}
				if !found {
					time.Sleep(25 * time.Millisecond)
				}
			}
			if !found {
				t.Fatalf("expected poll evidence, got %+v", manager.GitHubPollHealth(len(cfg.Sources)))
			}
			rec := httptest.NewRecorder()
			s.server.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/live", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("liveness changed: %d", rec.Code)
			}
		})
	}
}
