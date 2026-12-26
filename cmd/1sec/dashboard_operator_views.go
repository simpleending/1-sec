// Terminal replacements for the historical local browser. Reads have a closed
// catalogue; explicit local actions reuse the existing engine authorization.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

type operatorView struct{ title, path string }

var operatorViews = map[string]operatorView{
	"overview": {"Engine overview", "status"}, "alerts": {"Alerts", "alerts?limit=100"}, "modules": {"Modules", "modules"},
	"enforcement": {"Enforcement status", "enforce/status"}, "policies": {"Response policies", "enforce/policies"}, "history": {"Action history", "enforce/history?limit=100"},
	"approvals": {"Pending approvals", "enforce/approvals/pending"}, "approval-history": {"Approval history", "enforce/approvals/history?limit=100"}, "approval-settings": {"Approval settings", "enforce/config"},
	"correlations": {"Correlations", "correlator"}, "holds": {"Workload holds", "access/holds"}, "threats": {"Threats", "threats"},
	"metrics": {"Collectors and metrics", "metrics"}, "rust": {"Rust runtime", "rust"}, "archive": {"Archive", "archive/status"}, "audit": {"Durable audit", "audit/status"},
	"escalation": {"Escalation", "escalation/status"}, "webhooks": {"Webhooks", "enforce/webhooks/stats"}, "dead-letters": {"Webhook dead letters", "enforce/webhooks/dead-letters"},
	"vault": {"Token vault status", "token-vault/status"}, "config": {"Configuration", "config"}, "logs": {"Logs", "logs?limit=100"}, "live": {"Live view", "live"}, "identity": {"Current access and permissions", "ui-access"},
}

func listOperatorViews(w io.Writer) {
	columns, _ := bannerPresentation(w)
	fmt.Fprintln(w, namedViewCatalog(operatorViews, columns))
}

type operatorNotice struct{ seen map[string]bool }

// A complete high-only snapshot establishes a baseline. Ambiguous reads never advance it.
func (s *operatorNotice) poll(raw []byte) (changed, gap, valid bool) {
	var p struct {
		Total  *int                            `json:"total"`
		Alerts []struct{ ID, Severity string } `json:"alerts"`
	}
	if json.Unmarshal(raw, &p) != nil || p.Total == nil || p.Alerts == nil || len(p.Alerts) > 100 || *p.Total != len(p.Alerts) {
		return false, false, false
	}
	next := make(map[string]bool, len(p.Alerts))
	overlap := false
	for _, a := range p.Alerts {
		if a.ID == "" || len(a.ID) > 256 || next[a.ID] || (a.Severity != "HIGH" && a.Severity != "CRITICAL") {
			return false, false, false
		}
		next[a.ID] = true
		if s.seen[a.ID] {
			overlap = true
		} else if s.seen != nil {
			changed = true
		}
	}
	gap = len(next) == 100 && s.seen != nil && !overlap
	s.seen = next
	return changed, gap, true
}
func safeDashboardBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return fmt.Errorf("invalid engine base address")
	}
	if u.Scheme == "https" {
		return nil
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("use HTTPS for a remote engine; no credential or request was sent")
}
func operatorSnapshot(raw []byte, filter string, rawOutput bool) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if !json.Valid(raw) || dec.Decode(&v) != nil {
		return "", fmt.Errorf("invalid engine response")
	}
	switch v.(type) {
	case map[string]any, []any:
	default:
		return "", fmt.Errorf("incomplete engine response")
	}
	if rawOutput {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return "", err
		}
		// JSON escapes C0 already; render C1 and directional format controls as JSON escapes too.
		var b strings.Builder
		for _, r := range string(data) {
			if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.In(r, unicode.Cf) {
				if r <= 0xffff {
					fmt.Fprintf(&b, "\\u%04x", r)
				} else {
					n := r - 0x10000
					fmt.Fprintf(&b, "\\u%04x\\u%04x", 0xd800+(n>>10), 0xdc00+(n&1023))
				}
			} else {
				b.WriteRune(r)
			}
		}
		return b.String(), nil
	}
	// A valid but empty response is empty even if a filter is active.
	// Do this after the raw branch so JSON output is unchanged.
	switch root := v.(type) {
	case map[string]any:
		if len(root) == 0 {
			return "  No fields were reported.", nil
		}
	case []any:
		if len(root) == 0 {
			return "  No rows were reported.", nil
		}
	}
	needle := strings.ToLower(filter)
	lines := make([]string, 0, 32)
	scanned := 0
	clipped := false
	var walk func(string, any, int)
	walk = func(path string, data any, depth int) {
		if len(lines) >= 180 || scanned >= 15000 {
			clipped = true
			return
		}
		scanned++
		if depth > 12 {
			clipped = true
			return
		}
		emit := func(value string) {
			label := monitorFit(strings.ReplaceAll(path, "_", " "), 130)
			if strings.TrimSpace(label) == "" {
				label = "(unnamed)"
			}
			v := monitorFit(value, 320)
			if needle == "" || strings.Contains(strings.ToLower(label+" "+v), needle) {
				lines = append(lines, fmt.Sprintf("  %s: %s", label, v))
			}
		}
		switch d := data.(type) {
		case map[string]any:
			if len(d) == 0 {
				emit("(empty)")
				return
			}
			ks := make([]string, 0, len(d))
			for k := range d {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				if len(lines) >= 180 || scanned >= 15000 {
					clipped = true
					break
				}
				n := k
				if path != "" {
					n = path + " / " + k
				}
				walk(n, d[k], depth+1)
			}
		case []any:
			if len(d) == 0 {
				emit("(none)")
				return
			}
			for i, x := range d {
				if len(lines) >= 180 || scanned >= 15000 {
					clipped = true
					break
				}
				walk(fmt.Sprintf("%s [%d]", path, i+1), x, depth+1)
			}
		case nil:
			emit("not reported")
		case string:
			emit(d)
		default:
			emit(fmt.Sprint(d))
		}
	}
	walk("", v, 0)
	if len(lines) == 0 {
		if needle == "" {
			lines = append(lines, "  No fields fit the display limits.")
		} else {
			lines = append(lines, "  No displayed fields match.")
		}
	}
	if clipped {
		lines = append(lines, "  … Display limited. Use --once --raw for the full authorized response.")
	}
	return strings.Join(lines, "\n"), nil
}
func watchOperatorView(ctx context.Context, out io.Writer, read monitorRead, opt monitorOptions, name, filter string, raw, notify bool) error {
	v, ok := operatorViews[name]
	if !ok {
		return fmt.Errorf("unknown dashboard view; use --views")
	}
	if len([]rune(filter)) > 120 || raw && (filter != "" || !opt.once) || notify && (name != "alerts" || opt.once || raw) {
		return fmt.Errorf("--raw requires --once without --filter; --notify requires the live alerts view; filter is limited to 120 characters")
	}
	notices := operatorNotice{}
	for ctx.Err() == nil {
		started := time.Now()
		q, cancel := context.WithTimeout(ctx, monitorBudget)
		data, err := read(q, "/api/v1/"+v.path)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		value := ""
		if err == nil {
			if name == "live" && !raw {
				value, err = liveSnapshot(data, filter)
			} else {
				value, err = operatorSnapshot(data, filter, raw)
			}
		}
		if opt.terminal {
			fmt.Fprint(out, "\x1b[H\x1b[2J")
		}
		if err != nil {
			columns, _ := bannerPresentation(out)
			fmt.Fprintln(out, namedViewUnavailable(v.title, err.Error(), columns))
			if opt.once {
				return fmt.Errorf("%s unavailable", v.title)
			}
			if err.Error() == "HTTP 401" || err.Error() == "HTTP 403" {
				notices.seen = nil
			}
		} else {
			columns := 0
			if !raw {
				columns, _ = bannerPresentation(out)
			}
			fmt.Fprintln(out, namedViewFrame(v.title, value, raw, columns))
			if notify {
				nctx, stop := context.WithTimeout(ctx, monitorBudget)
				page, nerr := read(nctx, "/api/v1/alerts?limit=100&min_severity=HIGH")
				stop()
				if ctx.Err() != nil {
					return nil
				}
				changed, gap, valid := false, false, false
				if nerr == nil {
					changed, gap, valid = notices.poll(page)
				}
				if !valid {
					fmt.Fprintln(out, "High-alert snapshot incomplete. Notice coverage is unknown.")
					if nerr != nil && (nerr.Error() == "HTTP 401" || nerr.Error() == "HTTP 403") {
						notices.seen = nil
					}
				}
				if gap {
					fmt.Fprintln(out, "Possible gap in the latest 100 high or critical alerts.")
				}
				if changed {
					if opt.terminal {
						fmt.Fprint(out, "\a")
					}
					fmt.Fprintln(out, "New high or critical alert. See the alerts view.")
				}
			}
		}
		if opt.once {
			return nil
		}
		wait := opt.interval - time.Since(started)
		if wait <= 0 {
			wait = opt.interval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

var dashboardToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var dashboardWorkload = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

func approvalDecisionPath(action, id string) (string, error) {
	if (action != "approve" && action != "reject") || !dashboardToken.MatchString(id) {
		return "", fmt.Errorf("invalid approval operation or ID")
	}
	return "/api/v1/enforce/" + action + "/" + id, nil
}

type dashboardActionOptions struct {
	action, target, revision, value, reason string
	days                                    int
	confirmed                               bool
}

func (o dashboardActionOptions) plan(now time.Time) (string, []byte, error) {
	if !o.confirmed {
		return "", nil, fmt.Errorf("no change made: explicitly pass --confirm to apply one local action")
	}
	bad := func() (string, []byte, error) {
		return "", nil, fmt.Errorf("invalid or unused action parameters; see 1sec help dashboard")
	}
	var path string
	var payload any
	switch o.action {
	case "pause-hold", "release-hold":
		if !dashboardWorkload.MatchString(o.target) || !dashboardToken.MatchString(o.revision) || o.value != "" || o.reason != "" || o.days != 0 {
			return bad()
		}
		path = "access/holds"
		payload = map[string]string{"name": o.target, "revision": o.revision, "operation": strings.TrimSuffix(o.action, "-hold")}
	case "approval-threshold":
		if o.target != "" || o.revision != "" || o.reason != "" || o.days != 0 {
			return bad()
		}
		value := strings.ToUpper(o.value)
		if value == "DISABLED" {
			value = ""
		} else if !slices.Contains([]string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}, value) {
			return bad()
		}
		path = "enforce/config"
		payload = map[string]string{"auto_approve_above": value}
	case "reload-config":
		if o.target != "" || o.revision != "" || o.value != "" || o.reason != "" || o.days != 0 {
			return bad()
		}
		path = "config/reload"
	case "review-finding":
		if !localEvidenceID.MatchString(o.target) || !localEvidenceID.MatchString(o.revision) {
			return bad()
		}
		if o.value == "open" {
			if o.reason != "" || o.days != 0 {
				return bad()
			}
			payload = map[string]string{"id": o.target, "revision": o.revision, "state": "open"}
		} else {
			r := []rune(o.reason)
			if !slices.Contains([]string{"acknowledged", "snoozed"}, o.value) || o.days < 1 || o.days > 365 || len(r) < 3 || len(r) > 500 || strings.TrimSpace(o.reason) != o.reason || strings.ContainsFunc(o.reason, func(r rune) bool { return !unicode.IsPrint(r) }) {
				return bad()
			}
			payload = map[string]any{"id": o.target, "revision": o.revision, "state": o.value, "reason": o.reason, "expires_at": now.UTC().Add(time.Duration(o.days) * 24 * time.Hour)}
		}
		path = "exposure/decisions"
	default:
		return bad()
	}
	var data []byte
	if payload != nil {
		var err error
		data, err = json.Marshal(payload)
		if err != nil {
			return "", nil, err
		}
	}
	return "/api/v1/" + path, data, nil
}
func runDashboardAction(ctx context.Context, out io.Writer, base, key string, o dashboardActionOptions) error {
	p, body, err := o.plan(time.Now())
	if err != nil {
		return err
	}
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid local engine address")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("dashboard changes run only against the local engine; no request sent")
	}
	if key == "" {
		return fmt.Errorf("an authorized local engine credential is required; no request sent")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+p, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("invalid local request")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	client := core.NewAuthenticatedHTTPClient(8 * time.Second)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("local engine did not confirm the request; inspect the current state before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("engine returned HTTP %d; check your role and the current record before retrying", resp.StatusCode)
	}
	fmt.Fprintln(out, "The local engine accepted this request. Refresh its view to verify the resulting state.")
	return nil
}
