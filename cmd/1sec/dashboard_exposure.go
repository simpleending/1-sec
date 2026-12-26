// The terminal renders the engine's existing local read models. Polling never
// looks up providers or writes decisions. The website receives only fleet counts.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	x "github.com/1sec-project/1sec/internal/exposure"
)

type exposurePageOptions struct {
	asset, status, query, sort string
	offset, limit              int
}

func (o exposurePageOptions) path() (string, error) {
	if o.sort == "" {
		o.sort = "priority"
	}
	if o.offset < 0 || o.offset > 400000 || o.limit < 1 || o.limit > 100 || len(o.asset) > 128 || len(o.query) > 200 || len(o.status) > 40 || !slices.Contains(x.Sorts, o.sort) {
		return "", fmt.Errorf("invalid exposure filters; see 1sec help dashboard")
	}
	q := url.Values{"limit": {strconv.Itoa(o.limit)}, "offset": {strconv.Itoa(o.offset)}, "sort": {o.sort}}
	for k, v := range map[string]string{"asset": o.asset, "status": o.status, "q": o.query} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return "/api/v1/exposure/findings?" + q.Encode(), nil
}

type termCoverage struct {
	VersionUnknown                              *int `json:"components_version_unknown"`
	Skipped                                     *int `json:"skipped_rows"`
	Enrolled, Fresh, Partial, Stale, Components *int
	NotReported                                 *int `json:"not_reported"`
	Covered                                     *int `json:"components_covered"`
	NoFeed                                      *int `json:"components_no_feed"`
}
type termInventory struct {
	State    string
	AsOf     *time.Time `json:"as_of"`
	Open     *int
	Coverage termCoverage
	Affected struct{ Assets, Components *int }
	Severity map[string]int `json:"open_severity"`
	Feeds    []struct {
		Name        string
		State       string
		GeneratedAt *time.Time `json:"generated_at"`
		Failures    int
		Error       string
	}
}

func (s termInventory) valid() bool {
	c := s.Coverage
	for _, v := range []*int{s.Open, s.Affected.Assets, s.Affected.Components, c.Enrolled, c.Fresh, c.Partial, c.Stale, c.NotReported, c.Components, c.Covered, c.NoFeed, c.VersionUnknown, c.Skipped} {
		if v == nil || *v < 0 || *v > 1<<29 {
			return false
		}
	}
	return s.AsOf != nil && *c.Fresh+*c.Partial+*c.Stale+*c.NotReported == *c.Enrolled && *c.Covered+*c.NoFeed+*c.VersionUnknown == *c.Components && *s.Affected.Assets <= *c.Enrolled
}

// Display vetted references as inert local text; never fetch a source or enable terminal hyperlinks.
func terminalVendorLink(s string) string {
	if len(s) > 1024 || strings.ContainsAny(s, "\r\n\t\x1b") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return ""
	}
	return monitorFit(u.String(), 540)
}
func terminalInventory(ctx context.Context, read monitorRead, o exposurePageOptions, full bool) ([]string, error) {
	lines := []string{"1-SEC / EXPOSURE INVENTORY"}
	unavailable := func(reason string) ([]string, error) { return append(lines, reason), fmt.Errorf("%s", reason) }
	path, err := o.path()
	if err != nil {
		return lines, err
	}
	raw, err := read(ctx, "/api/v1/exposure")
	var s termInventory
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return unavailable("Inventory unavailable. Coverage unknown. Check the engine connection and key.")
	}
	if s.State == "disabled" {
		return append(lines, "Inventory is off. Coverage unknown. No findings were requested."), nil
	}
	if (s.State != "ready" && s.State != "empty") || !s.valid() {
		return unavailable("Inventory unavailable or incomplete. Coverage unknown.")
	}
	c := s.Coverage
	lines = append(lines, "", fmt.Sprintf("Coverage    %d enrolled | %d fresh | %d partial | %d stale | %d not reported", *c.Enrolled, *c.Fresh, *c.Partial, *c.Stale, *c.NotReported),
		fmt.Sprintf("Advisories  %d of %d reported components covered; %d without a matching feed", *c.Covered, *c.Components, *c.NoFeed),
		fmt.Sprintf("Unknown     %d components with unknown versions; %d inventory rows skipped", *c.VersionUnknown, *c.Skipped),
		fmt.Sprintf("Findings    Open: %d | Affected assets: %d | Affected components: %d", *s.Open, *s.Affected.Assets, *s.Affected.Components),
		"As of       "+exposureInstantLabel(*s.AsOf), "Only enrolled assets and imported advisories are covered. Missing evidence is not an all-clear.")
	for _, f := range s.Feeds {
		if !full && f.State != "stale" && f.Error == "" {
			continue
		}
		line := "Feed        " + monitorFit(f.Name, 100) + " | " + monitorFit(f.State, 30)
		line += " | " + exposureAgeLabel(s.AsOf, f.GeneratedAt)
		if f.Error != "" {
			line += " | last refresh failed: " + monitorFit(f.Error, 160)
		}
		lines = append(lines, line)
	}
	raw, err = read(ctx, path)
	var p struct {
		State                string
		Total, Limit, Offset *int
		Items                []x.Finding
	}
	if err != nil || json.Unmarshal(raw, &p) != nil || (p.State != "ready" && p.State != "empty") || p.Total == nil || p.Offset == nil || p.Limit == nil || *p.Total < 0 || *p.Total > 400000 || *p.Offset != o.offset || *p.Limit != o.limit || p.Items == nil || len(p.Items) > o.limit || len(p.Items) != min(o.limit, max(0, *p.Total-o.offset)) {
		return unavailable("Finding details unavailable. The coverage snapshot above is not a finding list.")
	}
	if len(p.Items) == 0 {
		return append(lines, "", exposureEmptyLabel(*p.Total)), nil
	}
	lines = append(lines, "", fmt.Sprintf("Findings %d–%d of %d", o.offset+1, o.offset+len(p.Items), *p.Total))
	for _, f := range p.Items {
		if f.Component.Name == "" || f.Asset == "" || f.Status == "" {
			return unavailable("Incomplete finding evidence. Refresh before taking action.")
		}
		lines = append(lines, "", fmt.Sprintf("%s  %s  |  %s", strings.ToUpper(monitorFit(f.Severity, 20)), monitorFit(f.Advisory, 100), monitorFit(strings.ReplaceAll(f.Status, "_", " "), 48)), fmt.Sprintf("  %s %s on %s", monitorFit(f.Component.Name, 100), exposureVersionLabel(monitorFit(f.Component.Version, 80)), monitorFit(f.Asset, 100)))
		if f.FixedVersion != "" {
			lines = append(lines, "  Vendor fixed version (installation unconfirmed): "+monitorFit(f.FixedVersion, 128))
		} else if f.FixState == "no_known_fix" {
			lines = append(lines, "  No published fix is recorded in this snapshot. Review the latest vendor notice and set a follow-up date.")
		}
		if f.AdvisoryStale {
			lines = append(lines, "  Advisory data is stale.")
		}
		if rem := x.RemediationFor(f, ""); rem.Action != "none" && rem.Summary != "" {
			lines = append(lines, "  Next step: "+monitorFit(rem.Summary, 360))
		}
		if full {
			if f.KnownExploited {
				lines = append(lines, "  The imported advisory marks this as known exploited; this is not evidence of compromise here.")
			}
			if f.OwnerReview {
				lines = append(lines, "  Owner review requested.")
			}
			if f.RestartRequired != nil {
				if *f.RestartRequired {
					lines = append(lines, "  Vendor reports that a restart is required.")
				} else {
					lines = append(lines, "  Vendor reports that no restart is required.")
				}
			}
			if link := terminalVendorLink(f.URL); link != "" {
				lines = append(lines, "  Advisory reference: "+link)
			}
			if f.Decision != nil {
				lines = append(lines, "  Local review: "+monitorFit(f.Decision.State, 48)+" | review expiry "+exposureInstantLabel(f.Decision.ExpiresAt.UTC()))
				if f.Decision.Reason != "" {
					lines = append(lines, "  Review reason: "+monitorFit(f.Decision.Reason, 500))
				}
			}
			if f.ExpiredDecision {
				lines = append(lines, "  The previous review expired; use current evidence.")
			}
			if f.ReplacedDecision {
				lines = append(lines, "  The evidence changed; the previous review no longer applies.")
			}
			if f.Conflict || f.Disputed {
				lines = append(lines, "  Vendor evidence is conflicting or disputed; verify applicability.")
			}
			for _, reason := range f.Reasons[:min(len(f.Reasons), 8)] {
				lines = append(lines, "  Applicability: "+monitorFit(reason, 320))
			}
			if f.Summary != "" {
				lines = append(lines, "  "+monitorFit(f.Summary, 360))
			}
			if f.Mitigation != "" {
				lines = append(lines, "  Vendor mitigation: "+monitorFit(f.Mitigation, 360))
			}
			for _, r := range f.Sources[:min(8, len(f.Sources))] {
				line := "  Source: " + monitorFit(r.Feed, 80) + " / " + monitorFit(r.Record, 128)
				if r.Authority != "" {
					line += " (" + monitorFit(r.Authority, 36) + ")"
				}
				if r.Result != "" {
					line += ": " + monitorFit(r.Result, 80)
				}
				lines = append(lines, line)
				if source := terminalVendorLink(r.URL); source != "" && source != terminalVendorLink(f.URL) {
					lines = append(lines, "    "+source)
				}
			}
			if len(f.Sources) > 8 {
				lines = append(lines, fmt.Sprintf("  %d additional sources in the JSON finding.", len(f.Sources)-8))
			}
			if localEvidenceID.MatchString(f.ID) && localEvidenceID.MatchString(f.Revision) {
				lines = append(lines, "  ID: "+f.ID, "  Revision: "+f.Revision)
			}
		}
	}
	if o.offset+len(p.Items) < *p.Total {
		lines = append(lines, fmt.Sprintf("Next page: --offset %d", o.offset+len(p.Items)))
	}
	if full {
		return append(lines, "", "Optional guidance: 1sec help exposure."), nil
	}
	return append(lines, "", "Add --full for sources and revision IDs. Optional guidance: 1sec help exposure."), nil
}

// Use the same missing-clock convention for both the date and the age.
// UTC keeps fractional seconds supplied by the report.
func exposureInstantLabel(stamp time.Time) string {
	if stamp.IsZero() {
		return "unknown"
	}
	return stamp.UTC().Format(time.RFC3339Nano)
}

// These helpers format existing report fields. They never infer coverage,
// select an update or use the machine clock.
func exposureAgeLabel(asOf, generated *time.Time) string {
	if asOf == nil || generated == nil || asOf.IsZero() || generated.IsZero() {
		return "age unknown"
	}
	if generated.After(*asOf) {
		return "age unknown (timestamp after snapshot)"
	}
	return "age " + formatFeedAge(asOf.Sub(*generated))
}

func exposureEmptyLabel(total int) string {
	if total == 0 {
		return "No findings match this selection. Coverage may be incomplete."
	}
	if total == 1 {
		return "This page starts after the only finding. Choose an earlier page."
	}
	return fmt.Sprintf("This page starts after the last of %d findings. Choose an earlier page.", total)
}

func exposureVersionLabel(version string) string {
	if strings.TrimSpace(version) == "" {
		return "(version not reported)"
	}
	return version
}

func exposureFooterLabel(width int) string {
	for _, label := range []string{"More: --once --full | Ctrl+C", "More | Ctrl+C", "Ctrl+C", "^C"} {
		if len(label) <= width {
			return label
		}
	}
	return ""
}

func formatFeedAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
}

// Match the dashboard's conservative terminal-cell estimate without losing
// coverage labels, identifiers or applicability evidence on a narrow display.
func terminalCells(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 126 {
			n++
		}
	}
	return n
}
func wrapExposureRows(rows []string, width int) []string {
	if width < 4 {
		out := make([]string, len(rows))
		for i, s := range rows {
			out[i] = monitorFit(s, max(width, 1))
		}
		return out
	}
	out := make([]string, 0, len(rows))
	for _, line := range rows {
		s := monitorFit(line, 2*len(line)+4)
		if terminalCells(s) <= width {
			out = append(out, s)
			continue
		}
		prefix := ""
		for len(s) > 0 {
			budget := width - len(prefix)
			used := 0
			end := 0
			space := -1
			for i, r := range s {
				size := 1
				if r > 126 {
					size = 2
				}
				if used+size > budget {
					break
				}
				used += size
				end = i + len(string(r))
				if r == ' ' && i > 0 {
					space = i
				}
			}
			if end == len(s) {
				out = append(out, prefix+s)
				break
			}
			if space >= budget/3 {
				end = space
			}
			out = append(out, strings.TrimRight(prefix+s[:end], " "))
			s = strings.TrimLeft(s[end:], " ")
			prefix = "  "
		}
	}
	return out
}
func watchExposure(ctx context.Context, w io.Writer, read monitorRead, opt monitorOptions, o exposurePageOptions) error {
	if _, err := o.path(); err != nil {
		return err
	}
	if opt.terminal {
		if _, err := io.WriteString(w, "\x1b[?25l"); err != nil {
			return err
		}
		defer io.WriteString(w, "\x1b[0m\x1b[?25h\n")
	}
	for ctx.Err() == nil {
		started := time.Now()
		request, cancel := context.WithTimeout(ctx, monitorBudget)
		rows, err := terminalInventory(request, read, o, opt.full)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if opt.terminal {
			cols, height := consoleDimensions()
			if cols <= 0 {
				cols = 80
			}
			rows = wrapExposureRows(rows, max(1, cols-1))
			if height > 3 && len(rows) > height-1 {
				rows = append(rows[:height-2], exposureFooterLabel(max(1, cols-1)))
			}
			if _, e := io.WriteString(w, "\x1b[H"+strings.Join(rows, "\x1b[K\r\n")+"\x1b[K\x1b[J"); e != nil {
				return e
			}
		} else {
			if _, e := fmt.Fprintln(w, strings.Join(rows, "\n")); e != nil {
				return e
			}
		}
		if opt.once {
			return err
		}
		delay := opt.interval - time.Since(started)
		if delay <= 0 {
			delay = opt.interval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

var localEvidenceID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var advisoryRouteName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,179}$`)
var exposureFocus = map[string]string{
	"check_vendor_fix":         "Review the published fix in your vendor advisory. Verify the installed version again after updating.",
	"review_sources":           "Read the local vendor references before making a change.",
	"review_vendor_mitigation": "Review the vendor's mitigation. A workaround is not proof of a fix.",
	"monitor_vendor_updates":   "Monitor the vendor for a supported update. No fix is confirmed by this evidence.",
	"refresh_evidence":         "Refresh the inventory and advisory evidence before drawing conclusions.",
	"compare_vendor_evidence":  "Compare the vendor evidence. Conflicting claims require operator review.",
}

func explainExposureCLI(ctx context.Context, w io.Writer, base, key, id, rev, provider, model string, consent bool) error {
	if !localEvidenceID.MatchString(id) || !localEvidenceID.MatchString(rev) {
		return fmt.Errorf("use the finding ID and matching revision from 1sec dashboard --exposure --once --full")
	}
	if (consent && (!advisoryRouteName.MatchString(provider) || !advisoryRouteName.MatchString(model))) || (!consent && (provider != "" || model != "")) {
		return fmt.Errorf("external guidance requires --allow-public-facts, --provider and --model together")
	}
	if err := safeDashboardBase(base); err != nil {
		return err
	}
	client := core.NewAuthenticatedHTTPClient(15 * time.Second)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req := func(method string, body []byte, epoch string) ([]byte, error) {
		r, e := http.NewRequestWithContext(ctx, method, base+"/api/v1/exposure/explain", bytes.NewReader(body))
		if e != nil {
			return nil, fmt.Errorf("invalid engine address")
		}
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		r.Header.Set("Cache-Control", "no-store")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("If-Match", strconv.Quote(epoch))
		}
		resp, e := client.Do(r)
		if e != nil {
			return nil, fmt.Errorf("engine unavailable; use local vendor evidence")
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("engine returned HTTP %d; recheck authorization, finding revision and selected route before retrying", resp.StatusCode)
		}
		const maxBody = 128 << 10
		data, e := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		if e != nil || len(data) > maxBody {
			return nil, fmt.Errorf("incomplete or oversized engine response")
		}
		return data, nil
	}
	var route struct {
		Available              bool
		Provider, Model, Epoch string
	}
	raw, e := req(http.MethodGet, nil, "")
	if e != nil {
		return e
	}
	if json.Unmarshal(raw, &route) != nil || !route.Available || !slices.Contains([]string{"openrouter", "gemini", "deepseek", "anthropic", "openai"}, route.Provider) || !advisoryRouteName.MatchString(route.Model) || !advisoryRouteName.MatchString(route.Epoch) {
		fmt.Fprintln(w, "External explanation unavailable for this operator. Use the local vendor evidence; no model was contacted.")
		if consent {
			return fmt.Errorf("requested external route is unavailable")
		}
		return nil
	}
	if !consent {
		fmt.Fprintf(w, "No model was contacted. Optional route: %s / %s.\nThis sends only published severity and five public advisory flags, never your devices, package versions, labels or source URLs. Your provider may charge.\nIf you choose to send them, repeat this command with --allow-public-facts --provider %s --model %s.\n", route.Provider, route.Model, route.Provider, route.Model)
		return nil
	}
	if route.Provider != provider || route.Model != model {
		return fmt.Errorf("configured route does not match your explicit choice; no model was contacted")
	}
	body, _ := json.Marshal(struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
	}{id, rev})
	raw, e = req(http.MethodPost, body, route.Epoch)
	if e != nil {
		return e
	}
	var reply struct {
		Assisted  bool
		Focus     string
		Citations []struct {
			Feed   string `json:"feed"`
			Record string `json:"record"`
		} `json:"citations"`
	}
	if json.Unmarshal(raw, &reply) != nil || !reply.Assisted || exposureFocus[reply.Focus] == "" {
		fmt.Fprintln(w, "Explanation unavailable. Use the local vendor evidence; the finding has not changed.")
		return nil
	}
	fmt.Fprintln(w, exposureFocus[reply.Focus])
	fmt.Fprintln(w, "This explanation does not change the finding or take action. Sources: see the local finding.")
	for _, c := range reply.Citations[:min(len(reply.Citations), 8)] {
		if c.Feed != "" && c.Record != "" && len(c.Feed) <= 128 && len(c.Record) <= 256 {
			fmt.Fprintf(w, "  Evidence: %s / %s\n", monitorFit(c.Feed, 80), monitorFit(c.Record, 150))
		}
	}
	return nil
}
