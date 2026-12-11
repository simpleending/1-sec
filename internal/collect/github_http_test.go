package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type githubResponseTransport func(*http.Request) (*http.Response, error)

func (f githubResponseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubResponseBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		valid      bool
	}{
		{"missing-array", `{}`, 200, false},
		{"null-array", `{"workflow_runs":null}`, 200, false},
		{"ordinary", `{"workflow_runs":[{"id":42}]}`, 200, true},
		{"padding", `{"workflow_runs":[]}` + strings.Repeat(" ", 4<<20), 200, false},
		{"trailing-json", `{"workflow_runs":[]}{}`, 200, false},
		{"error", "sensitive-reflected-provider-body", 500, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewGitHubCollector("owner/repo", "")
			c.token = "test-token"
			c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing credential")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), Request: req}, nil
			})
			runs, err := c.fetchWorkflowPage(t.Context(), 1)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.valid && len(runs.WorkflowRuns) != 1 {
				t.Fatal("workflow run missing")
			}
			if err != nil && strings.Contains(err.Error(), tc.body) {
				t.Fatal("untrusted response reflected in error")
			}
		})
	}
}

func TestGitHubRedirectBoundary(t *testing.T) {
	for _, target := range []string{"https://api.github.com/repos/new/runs", "https://api.github.com:444/leak", "https://other.example/leak"} {
		c := NewGitHubCollector("old/repo", "")
		calls := 0
		c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			status, body := 200, `{"workflow_runs":[]}`
			header := make(http.Header)
			if calls == 1 {
				status = 301
				header.Set("Location", target)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: header, Request: req}, nil
		})
		_, err := c.fetchWorkflowPage(t.Context(), 1)
		allowed := target == "https://api.github.com/repos/new/runs"
		if (err == nil) != allowed || (!allowed && calls != 1) {
			t.Fatalf("redirect %s: calls=%d err=%v", target, calls, err)
		}
	}
}

func TestGitHubPollTracksAttemptsStatesAndRestart(t *testing.T) {
	body := `{"workflow_runs":[{"id":43,"run_attempt":1,"status":"queued"},{"id":42,"run_attempt":1,"status":"completed","conclusion":"success"}]}`
	integration := githubResponseTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})
	dir := t.TempDir()
	makeCollector := func() *GitHubCollector {
		c := NewGitHubCollector("owner/repo", "")
		c.httpClient.Transport = integration
		c.useCheckpointDir(dir)
		if err := c.loadCheckpoint(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := makeCollector()
	var got []*core.SecurityEvent
	publish := func(e *core.SecurityEvent) error {
		got = append(got, e)
		return nil
	}
	logger := zerolog.Nop()
	c.poll(t.Context(), publish, logger)
	c.poll(t.Context(), publish, logger)
	if len(got) != 2 || got[0].Details["run_id"] != "42" || got[1].Details["run_id"] != "43" {
		t.Fatalf("first snapshots not published once in deterministic order: %+v", got)
	}

	body = `{"workflow_runs":[{"id":43,"run_attempt":1,"status":"completed","conclusion":"failure"}]}`
	c.poll(t.Context(), func(*core.SecurityEvent) error { return errors.New("ordinary temporary publisher failure") }, logger)
	c.poll(t.Context(), publish, logger)
	if len(got) != 3 || got[2].Details["action"] != "failure" || got[2].Severity != core.SeverityMedium {
		t.Fatal("same-run failure was not retried and emitted")
	}
	c = makeCollector()
	c.poll(t.Context(), publish, logger)
	if len(got) != 3 {
		t.Fatal("restart replayed a checkpointed state")
	}
	body = `{"workflow_runs":[{"id":43,"run_attempt":2,"status":"queued"}]}`
	c.poll(t.Context(), publish, logger)
	if len(got) != 4 || got[3].Details["run_attempt"] != 2 {
		t.Fatal("new attempt was not emitted")
	}
}

func TestGitHubPollReceiptsSeparateQuietFromUnavailable(t *testing.T) {
	c := NewGitHubCollector("fixture/repo", "")
	body := `{"workflow_runs":[]}`
	httpStatus := http.StatusOK
	c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: httpStatus, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	check := func(now time.Time, want string) {
		t.Helper()
		if state, limited := c.pollState(now); state != want || limited {
			t.Fatalf("got %q limited=%v, want %q without a limited window", state, limited, want)
		}
	}
	emitted := 0
	publish := func(*core.SecurityEvent) error { emitted++; return nil }
	poll := func() { c.poll(t.Context(), publish, zerolog.Nop()) }
	check(time.Now(), "unknown")
	poll()
	check(time.Now(), "current")
	if emitted != 0 {
		t.Fatal("empty successful poll published an event")
	}
	when := c.lastPoll.Load().at.Add(2 * c.interval)
	check(when, "current")
	check(when.Add(time.Nanosecond), "overdue")
	for _, malformed := range []string{`{}`, `{"workflow_runs":null}`} {
		body = malformed
		poll()
		check(time.Now(), "fetch_failed")
	}
	for _, partial := range []string{`{"total_count":1,"workflow_runs":[]}`, `{"workflow_runs":[{}]}`} {
		body = partial
		poll()
		check(time.Now(), "partial_response")
	}
	body = `{"workflow_runs":[]}`
	httpStatus = http.StatusForbidden
	poll()
	check(time.Now(), "fetch_failed")
	httpStatus = http.StatusOK
	body = `{"workflow_runs":[{"id":1,"status":"completed","conclusion":"success"}]}`
	publish = func(*core.SecurityEvent) error { return errors.New("test publisher unavailable") }
	poll()
	check(time.Now(), "publish_failed")
	if len(c.recent) != 0 || emitted != 0 {
		t.Fatal("failed publication was acknowledged")
	}
	publish = func(*core.SecurityEvent) error { emitted++; return nil }
	c.stateFile = filepath.Join(t.TempDir(), "missing", "checkpoint.json")
	poll()
	check(time.Now(), "checkpoint_failed")
	c.stateFile = filepath.Join(t.TempDir(), "checkpoint.json")
	poll()
	check(time.Now(), "current")
	if emitted != 1 {
		t.Fatalf("checkpoint retry re-emitted an event: %d", emitted)
	}
	if _, err := os.Stat(c.stateFile); err != nil {
		t.Fatalf("checkpoint was not repaired: %v", err)
	}
}

func TestGitHubPollLookbackEvidenceSurvivesNextGoodPoll(t *testing.T) {
	for _, total := range []int{githubRunPageSize * githubMaxPages, githubRunPageSize*githubMaxPages + 1} {
		t.Run(strconv.Itoa(total), func(t *testing.T) {
			c := NewGitHubCollector("fixture/repo", "")
			pages := 0
			c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
				page, err := strconv.Atoi(req.URL.Query().Get("page"))
				if err != nil || page < 1 || page > githubMaxPages {
					t.Fatalf("invalid page %q", req.URL.RawQuery)
				}
				pages++
				runs := make([]workflowRun, githubRunPageSize)
				for i := range runs {
					runs[i] = workflowRun{ID: int64(total - (page-1)*githubRunPageSize - i), Status: "completed", Conclusion: "success"}
				}
				data, err := json.Marshal(githubWorkflowPage{TotalCount: &total, WorkflowRuns: runs})
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Request: req}, nil
			})
			published := 0
			poll := func() {
				c.poll(t.Context(), func(*core.SecurityEvent) error { published++; return nil }, zerolog.Nop())
			}
			poll()
			limited := total > githubRunPageSize*githubMaxPages
			want := "current"
			if limited {
				want = "lookback_limited"
			}
			if state, history := c.pollState(time.Now()); state != want || history != limited {
				t.Fatalf("first poll %q limited=%v", state, history)
			}
			poll()
			if state, history := c.pollState(time.Now()); state != "current" || history != limited {
				t.Fatalf("overlap poll %q limited=%v", state, history)
			}
			if pages != 2*githubMaxPages || published != githubRunPageSize*githubMaxPages {
				t.Fatalf("unexpected work: %d requests, %d published", pages, published)
			}
		})
	}
}

func TestGitHubIncompletePageStillPublishesUsableRecords(t *testing.T) {
	c := NewGitHubCollector("fixture/repo", "")
	c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
		// The upstream count is inconsistent and the second row has no identity.
		body := `{"total_count":3,"workflow_runs":[{"id":42,"status":"completed"},{}]}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	var ids []string
	c.poll(t.Context(), func(e *core.SecurityEvent) error {
		ids = append(ids, fmt.Sprint(e.Details["run_id"]))
		return nil
	}, zerolog.Nop())
	if !slices.Equal(ids, []string{"42"}) {
		t.Fatalf("usable records lost: %v", ids)
	}
	if state, _ := c.pollState(time.Now()); state != "partial_response" {
		t.Fatalf("incomplete results reported %q", state)
	}
}

func TestGitHubWorkerStopsReportingCurrent(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "test-only")
	c := NewGitHubCollector("fixture/repo", "")
	c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"workflow_runs":[]}`)), Request: req}, nil
	})
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if state, _ := c.pollState(time.Now()); state != "stopped" {
		t.Fatalf("stopped poller reported %q", state)
	}
}

func TestGitHubPollReportsCrossPageDriftWithoutDroppingUsableRuns(t *testing.T) {
	for _, kind := range []string{"count changed on empty last page", "same run appeared on adjacent pages"} {
		t.Run(kind, func(t *testing.T) {
			c := NewGitHubCollector("fixture/repo", "")
			c.httpClient.Transport = githubResponseTransport(func(req *http.Request) (*http.Response, error) {
				total := githubRunPageSize + 1
				runs := make([]workflowRun, 0, githubRunPageSize)
				switch req.URL.Query().Get("page") {
				case "1":
					for n := 1; n <= githubRunPageSize; n++ {
						runs = append(runs, workflowRun{ID: int64(n), Status: "completed"})
					}
				case "2":
					if kind == "count changed on empty last page" {
						total = 0
					} else {
						runs = append(runs, workflowRun{ID: 1, Status: "completed"})
					}
				default:
					t.Fatal("unexpected pagination")
				}
				raw, err := json.Marshal(githubWorkflowPage{WorkflowRuns: runs, TotalCount: &total})
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
			})
			published := 0
			c.poll(t.Context(), func(*core.SecurityEvent) error { published++; return nil }, zerolog.Nop())
			if state, _ := c.pollState(time.Now()); state != "partial_response" || published != githubRunPageSize {
				t.Fatalf("state=%q published=%d, want degraded receipt with all usable runs", state, published)
			}
		})
	}
}
