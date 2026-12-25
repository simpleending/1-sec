package exposure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrInput marks a caller mistake. ErrConflict marks valid input that is
	// older than, or contradicts, what is already stored.
	ErrInput    = errors.New("exposure input rejected")
	ErrConflict = errors.New("exposure state changed")
	ErrStorage  = errors.New("exposure storage unavailable")
)

func reject(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}

const stateVersion = 1

// Options supplies the engine's existing private-path and ownership helpers.
type Options struct {
	Restrict func(path string, directory bool) error
	Lock     func(*os.File) error
	Now      func() time.Time
	OnAlert  func(AlertNotice)
}

// report is the latest accepted inventory for one asset, format and label.
type report struct {
	Asset       string      `json:"asset"`
	Format      string      `json:"format"`
	Label       string      `json:"label,omitempty"`
	Origin      string      `json:"origin"`
	Platform    string      `json:"platform,omitempty"`
	Artifact    string      `json:"artifact,omitempty"`
	ObservedAt  time.Time   `json:"observed_at"`
	ReceivedAt  time.Time   `json:"received_at"`
	Complete    bool        `json:"complete"`
	Skipped     int         `json:"skipped,omitempty"`
	Unsupported int         `json:"unsupported,omitempty"`
	Duplicates  int         `json:"duplicates,omitempty"`
	Digest      string      `json:"digest"`
	Components  []Component `json:"components"`
}

func (r *report) key() string { return r.Asset + "\x00" + r.Format + "\x00" + r.Label }

// lifecycle remembers a confirmed finding until newer evidence resolves it.
type lifecycle struct {
	Report       string     `json:"report"`
	Component    Component  `json:"component"`
	Advisory     string     `json:"advisory"`
	Aliases      []string   `json:"aliases,omitempty"`
	Summary      string     `json:"summary,omitempty"`
	Severity     string     `json:"severity,omitempty"`
	FirstSeen    time.Time  `json:"first_seen"`
	LastAffected time.Time  `json:"last_affected"`
	Versions     []string   `json:"versions"`
	Resolved     *time.Time `json:"resolved,omitempty"`
	Basis        string     `json:"basis,omitempty"`
}

type decision struct {
	// Local only. A review cannot suppress a materially different finding.
	Finding    string    `json:"finding,omitempty"`
	Material   string    `json:"material,omitempty"`
	Superseded bool      `json:"superseded,omitempty"`
	State      string    `json:"state"`
	Reason     string    `json:"reason"`
	Actor      string    `json:"actor"`
	At         time.Time `json:"at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Severity   string    `json:"severity"`
	Exploited  bool      `json:"exploited"`
}

type feedState struct {
	GeneratedAt time.Time `json:"generated_at"`
	ImportedAt  time.Time `json:"imported_at"`
	Complete    bool      `json:"complete"`
	Rejected    int       `json:"rejected,omitempty"`
	Duplicates  int       `json:"duplicates,omitempty"`
	OutOfScope  int       `json:"out_of_scope,omitempty"`
	Digest      string    `json:"digest"`
	Exploited   []string  `json:"exploited,omitempty"`
}

type inventoryFile struct {
	Version   int                   `json:"version"`
	Tenant    string                `json:"tenant"`
	Reports   []*report             `json:"reports"`
	Lifecycle map[string]*lifecycle `json:"lifecycle"`
}

type advisoryFile struct {
	Version    int                  `json:"version"`
	Tenant     string               `json:"tenant"`
	Feeds      map[string]feedState `json:"feeds"`
	Advisories []Advisory           `json:"advisories"`
}

type decisionFile struct {
	Version   int                 `json:"version"`
	Tenant    string              `json:"tenant"`
	Decisions map[string]decision `json:"decisions"`
}

// row is one evaluated component and vulnerability pair. Time-dependent state
// is derived when it is read.
type row struct {
	id        string
	key       string
	revision  string
	material  string
	asset     *AssetConfig
	report    *report
	component Component
	result
	firstSeen time.Time
	resolved  *time.Time
	vex       *VEXView
}

// state is immutable after publication. Readers never wait for an import.
type state struct {
	reports   map[string]*report
	feeds     map[string]feedState
	lifecycle map[string]*lifecycle
	decisions map[string]decision
	matcher   *matcher
	rows      []*row
	perReport map[string][]*row
	evaluated time.Time

	advisories []Advisory     // the sorted records behind matcher; never changed in place
	records    map[string]int // how many of them each feed has
}

type retry struct {
	failures int
	last     time.Time
	next     time.Time
	message  string
}

// Manager owns one tenant's exposure state for one engine.
type Manager struct {
	vex    *vexIndex
	cfg    Config
	opts   Options
	dir    string
	lock   *os.File
	assets map[string]*AssetConfig
	feeds  map[string]FeedConfig

	mu         sync.Mutex // serialises writers
	advisories []Advisory
	current    atomic.Pointer[state]

	firmware      chan firmwareReport
	sensorRefused atomic.Int64

	pollMu  sync.Mutex
	polls   map[string]retry
	local   retry
	alertMu sync.Mutex
	alerted map[string]string
}

// Open loads existing state. It refuses foreign, newer or damaged files and
// leaves them unchanged.
func Open(cfg Config, dir string, opts Options) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	m := &Manager{cfg: cfg, opts: opts, dir: dir, assets: map[string]*AssetConfig{}, feeds: map[string]FeedConfig{}, polls: map[string]retry{}, firmware: make(chan firmwareReport, 256)}
	for i := range cfg.Assets {
		m.assets[cfg.Assets[i].ID] = &cfg.Assets[i]
	}
	for _, f := range cfg.Feeds {
		m.feeds[f.Name] = f
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, reject(ErrStorage, "cannot create the state directory")
	}
	if opts.Restrict != nil {
		if err := opts.Restrict(dir, true); err != nil {
			return nil, reject(ErrStorage, "cannot protect the state directory")
		}
	}
	lock, err := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, reject(ErrStorage, "cannot open the ownership lock")
	}
	if opts.Lock != nil {
		if err := opts.Lock(lock); err != nil {
			_ = lock.Close()
			return nil, reject(ErrStorage, "another engine owns this state")
		}
	}
	m.lock = lock
	if m.vex, err = loadVEX(cfg.VEX); err != nil {
		_ = lock.Close()
		return nil, err
	}
	if err := m.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return m, nil
}

// Close releases ownership. Every accepted change is already on disk.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		return nil
	}
	err := m.lock.Close()
	m.lock = nil
	return err
}

func (m *Manager) read(name string, out any) error {
	f, err := os.Open(filepath.Join(m.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return reject(ErrStorage, "cannot read %s", name)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(data) > maxState {
		return reject(ErrStorage, "cannot read %s within its size limit", name)
	}
	var header struct {
		Version int    `json:"version"`
		Tenant  string `json:"tenant"`
	}
	if json.Unmarshal(data, &header) != nil || header.Version < 1 {
		return reject(ErrStorage, "%s is damaged. The file was left unchanged", name)
	}
	if header.Version > stateVersion {
		return reject(ErrStorage, "%s was written by a newer engine. The file was left unchanged", name)
	}
	if header.Tenant != m.cfg.Tenant {
		return reject(ErrStorage, "%s belongs to a different tenant", name)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return reject(ErrStorage, "%s is damaged. The file was left unchanged", name)
	}
	return nil
}

func (m *Manager) write(name string, value any) error {
	if m.lock == nil {
		return reject(ErrStorage, "the store is closed")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return reject(ErrStorage, "cannot encode state")
	}
	if len(data) > maxState {
		return reject(ErrStorage, "state exceeds its size limit")
	}
	path := filepath.Join(m.dir, name)
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return reject(ErrStorage, "cannot write %s", name)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		_ = os.Remove(path + ".tmp")
		return reject(ErrStorage, "cannot commit %s", name)
	}
	return nil
}

func (m *Manager) load() error {
	inv := inventoryFile{Lifecycle: map[string]*lifecycle{}}
	adv := advisoryFile{Feeds: map[string]feedState{}}
	dec := decisionFile{Decisions: map[string]decision{}}
	if err := errors.Join(m.read("inventory.json", &inv), m.read("advisories.json", &adv), m.read("decisions.json", &dec)); err != nil {
		return err
	}
	s := &state{reports: map[string]*report{}, feeds: map[string]feedState{}, lifecycle: map[string]*lifecycle{}, decisions: dec.Decisions}
	// Records for assets or feeds that are no longer configured are hidden, and
	// removed at the next write.
	for _, r := range inv.Reports {
		if r == nil {
			return reject(ErrStorage, "inventory.json is damaged. The file was left unchanged")
		}
		if m.assets[r.Asset] != nil {
			s.reports[r.key()] = r
		}
	}
	for k, l := range inv.Lifecycle {
		if l != nil && s.reports[l.Report] != nil {
			s.lifecycle[k] = l
		}
	}
	for name, f := range adv.Feeds {
		if _, ok := m.feeds[name]; ok {
			s.feeds[name] = f
		}
	}
	for _, a := range adv.Advisories {
		if _, ok := s.feeds[a.Feed]; ok {
			m.advisories = append(m.advisories, a)
		}
	}
	if s.decisions == nil {
		s.decisions = map[string]decision{}
	}
	if err := m.evaluate(s, ""); err != nil {
		return err
	}
	m.current.Store(s)
	m.EmitAlerts()
	return nil
}

// evaluate fills rows and lifecycle. An empty only means every report.
func (m *Manager) evaluate(s *state, only string) error {
	now := m.opts.Now().UTC()
	old := m.current.Load()
	if only != "" && old != nil && s.matcher != nil {
		s.perReport = make(map[string][]*row, len(old.perReport))
		for k, v := range old.perReport {
			if k != only {
				s.perReport[k] = v
			}
		}
	} else {
		only = ""
		exploited, loaded := map[string]bool{}, map[string]bool{}
		for name, f := range s.feeds {
			loaded[name] = true
			for _, id := range f.Exploited {
				exploited[id] = true
			}
		}
		s.matcher = newMatcher(m.advisories, exploited, m.cfg.Feeds, loaded)
		s.perReport = map[string][]*row{}
		s.advisories, s.records = m.advisories, map[string]int{}
		for i := range m.advisories {
			s.records[m.advisories[i].Feed]++
		}
	}
	byReport := map[string][]string{}
	for k, l := range s.lifecycle {
		if only == "" || l.Report == only {
			byReport[l.Report] = append(byReport[l.Report], k)
		}
	}
	budget := maxFindings
	for _, keep := range s.perReport {
		budget -= len(keep)
	}
	for key, r := range s.reports {
		if only == "" || key == only {
			rows, err := m.evaluateReport(s, r, byReport[key], now, budget)
			if err != nil {
				return err
			}
			s.perReport[key] = rows
			budget -= len(rows)
		}
	}
	total := 0
	for _, rows := range s.perReport {
		total += len(rows)
	}
	if total > maxFindings {
		return reject(ErrInput, "the result would exceed %d findings", maxFindings)
	}
	s.rows = make([]*row, 0, total)
	for _, rows := range s.perReport {
		s.rows = append(s.rows, rows...)
	}
	s.evaluated = now
	// Persist a one-way invalidation before acknowledging the new snapshot. This
	// also protects a reopened finding if a source later rolls back and after restart.
	if len(s.decisions) > 0 {
		still := map[string]bool{}
		for _, w := range s.rows {
			if d, ok := s.decisions[w.key]; ok && !d.Superseded && d.Finding == w.id && d.Material == w.material && !(w.exploited && !d.Exploited) && severityRank[w.severity] <= severityRank[d.Severity] {
				still[w.key] = true
			}
		}
		changed := false
		for k, d := range s.decisions {
			if !d.Superseded && !still[k] {
				d.Superseded = true
				s.decisions[k] = d
				changed = true
			}
		}
		if changed {
			if err := m.write("decisions.json", decisionFile{Version: stateVersion, Tenant: m.cfg.Tenant, Decisions: s.decisions}); err != nil {
				return err
			}
		}
	}
	return nil
}

func findingKey(reportKey string, c Component, id string) string {
	return digest(reportKey, c.identity(), id)
}

func (m *Manager) evaluateReport(s *state, r *report, known []string, now time.Time, budget int) ([]*row, error) {
	asset := m.assets[r.Asset]
	reportKey := r.key()
	var rows []*row
	affected := map[string][]*row{} // lifecycle key to confirmed rows
	cleared := map[string][]*row{}
	present := map[string]bool{}
	versions := map[string]map[string]bool{}
	cache := map[Component][]result{}
	for _, c := range r.Components {
		identity := c.identity()
		present[identity] = true
		if versions[identity] == nil {
			versions[identity] = map[string]bool{}
		}
		versions[identity][c.Version] = true
		results, ok := cache[c]
		if !ok {
			var e error
			results, e = s.matcher.matchBounded(c, budget-len(rows))
			if e != nil {
				return nil, e
			}
			cache[c] = results
		}
		if len(results) > budget-len(rows) {
			return nil, reject(ErrInput, "finding capacity exceeded")
		}
		for _, res := range results {
			w := &row{asset: asset, report: r, component: c, result: res}
			w.key = findingKey(reportKey, c, res.id)
			// An alias learned later must find the earlier history and decision.
			for _, id := range res.aliases {
				k := findingKey(reportKey, c, id)
				if _, ok := s.lifecycle[w.key]; !ok && s.lifecycle[k] != nil {
					s.lifecycle[w.key] = s.lifecycle[k]
					delete(s.lifecycle, k)
				}
				if _, ok := s.decisions[w.key]; !ok {
					if d, ok := s.decisions[k]; ok {
						s.decisions[w.key] = d
						delete(s.decisions, k)
					}
				}
			}
			w.id = digest(w.key, c.Version, c.SourceVersion)
			switch res.status {
			case StatusAffected, StatusNoFix:
				affected[w.key] = append(affected[w.key], w)
			case StatusNotAffected:
				cleared[w.key] = append(cleared[w.key], w)
			}
			rows = append(rows, w)
		}
	}
	for key, items := range affected {
		first := items[0]
		l := s.lifecycle[key]
		next := lifecycle{Report: reportKey, FirstSeen: now}
		if l != nil {
			next.FirstSeen = l.FirstSeen
		}
		next.Component, next.Advisory, next.Aliases = first.component, first.result.id, first.aliases
		next.Summary, next.Severity, next.LastAffected = first.summary, first.severity, r.ObservedAt
		for _, w := range items {
			next.Versions = append(next.Versions, w.component.Version)
			w.firstSeen = next.FirstSeen
		}
		slices.Sort(next.Versions)
		next.Versions = slices.Compact(next.Versions)
		s.lifecycle[key] = &next
	}
	live := map[string]bool{}
	for _, w := range rows {
		live[w.key] = true
	}
	for key, items := range cleared {
		l := s.lifecycle[key]
		if l == nil || len(affected[key]) > 0 {
			continue
		}
		// Changed advisory data alone is not a repair. The installed version
		// must differ in a newer observation.
		if l.Resolved == nil && r.ObservedAt.After(l.LastAffected) && !slices.ContainsFunc(l.Versions, func(v string) bool { return versions[l.Component.identity()][v] }) {
			fixed := *l
			at := r.ObservedAt
			fixed.Resolved, fixed.Basis = &at, "A newer inventory reports version "+items[0].component.Version+"."
			s.lifecycle[key] = &fixed
			l = &fixed
		}
		for _, w := range items {
			w.firstSeen = l.FirstSeen
			if l.Resolved != nil {
				w.status, w.resolved = StatusRemediated, l.Resolved
				w.reasons = append(slices.Clone(w.reasons), l.Basis)
			} else {
				w.reasons = append(slices.Clone(w.reasons), "Earlier results listed this version as affected. The advisory data changed, not the installed version.")
			}
		}
	}
	for _, key := range known {
		l := s.lifecycle[key]
		if l == nil || live[key] {
			continue
		}
		if len(rows) >= budget {
			return nil, reject(ErrInput, "finding history capacity exceeded")
		}
		w := &row{asset: asset, report: r, component: l.Component, key: key, firstSeen: l.FirstSeen}
		w.result = result{id: l.Advisory, aliases: l.Aliases, summary: l.Summary, severity: l.Severity, fixState: FixUnknown, exploited: s.matcher.exploited[l.Advisory]}
		w.id = digest(key, "history")
		gone := !present[l.Component.identity()]
		if l.Resolved == nil && gone && r.Complete && r.ObservedAt.After(l.LastAffected) {
			fixed := *l
			at := r.ObservedAt
			fixed.Resolved, fixed.Basis = &at, "A newer complete inventory no longer contains this component."
			s.lifecycle[key] = &fixed
			l = &fixed
		}
		switch {
		case l.Resolved != nil && gone:
			w.status, w.resolved, w.reasons = StatusRemediated, l.Resolved, []string{l.Basis}
		case gone:
			w.status, w.reasons = StatusUnknown, []string{"A newer partial inventory does not mention this component. Its absence is not proof of removal."}
		default:
			w.status, w.reasons = StatusReview, []string{"The advisory evidence for this earlier finding is no longer available."}
		}
		rows = append(rows, w)
	}
	for _, w := range rows {
		m.vex.apply(w)
		// The revision changes with evidence, never with time alone.
		restart := "unknown"
		if w.restart != nil {
			restart = fmt.Sprint(*w.restart)
		}
		// Timestamp-only observations or a refreshed vendor publication with the same
		// guidance must not cancel a review. Changed advice, context or applicability must.
		w.material = digest(w.id, w.status, w.fixState, w.fixed, w.mitigation, restart, fmt.Sprint(w.ownerReview, w.conflict, w.disputed), w.component.Version, w.component.Source, w.component.SourceVersion, w.component.ManagedBy)
		w.revision = digest(w.material, w.severity, w.modified, fmt.Sprint(w.exploited), r.ObservedAt.Format(time.RFC3339Nano))
	}
	return rows, nil
}

func (s *state) clone() *state {
	n := &state{reports: map[string]*report{}, feeds: map[string]feedState{}, lifecycle: map[string]*lifecycle{}, decisions: map[string]decision{}, matcher: s.matcher, advisories: s.advisories, records: s.records}
	for k, v := range s.reports {
		n.reports[k] = v
	}
	for k, v := range s.feeds {
		n.feeds[k] = v
	}
	for k, v := range s.lifecycle {
		n.lifecycle[k] = v
	}
	for k, v := range s.decisions {
		n.decisions[k] = v
	}
	return n
}

func (m *Manager) saveInventory(s *state) error {
	f := inventoryFile{Version: stateVersion, Tenant: m.cfg.Tenant, Lifecycle: s.lifecycle}
	for _, r := range s.reports {
		f.Reports = append(f.Reports, r)
	}
	slices.SortFunc(f.Reports, func(a, b *report) int { return strings.Compare(a.key(), b.key()) })
	return m.write("inventory.json", f)
}

// Receipt reports what an import did. It never repeats document content.
type Receipt struct {
	Status      string    `json:"status"`
	Asset       string    `json:"asset,omitempty"`
	Feed        string    `json:"feed,omitempty"`
	Records     int       `json:"records"`
	Complete    bool      `json:"complete"`
	Skipped     int       `json:"skipped"`
	Unsupported int       `json:"unsupported"`
	Duplicates  int       `json:"duplicates"`
	ObservedAt  time.Time `json:"observed_at"`
}

// ImportInventory accepts a supplied report for an enrolled asset.
func (m *Manager) ImportInventory(in Import) (Receipt, error) { return m.accept(in, "supplied") }

func (m *Manager) accept(in Import, origin string) (Receipt, error) {
	asset := m.assets[in.Asset]
	if in.Tenant != m.cfg.Tenant {
		return Receipt{}, reject(ErrInput, "the report names a different tenant")
	}
	if asset == nil {
		return Receipt{}, reject(ErrInput, "the asset is not enrolled")
	}
	if in.Label != "" && !token(in.Label, 200) {
		return Receipt{}, reject(ErrInput, "the label has unsupported characters")
	}
	now := m.opts.Now().UTC()
	v, err := parseInventory(in, *asset)
	if err != nil {
		return Receipt{}, reject(ErrInput, "%v", err)
	}
	observed := in.ObservedAt
	if observed.IsZero() {
		observed = v.observed
	}
	if !plausible(observed, now) {
		return Receipt{}, reject(ErrInput, "observed_at is missing or in the future")
	}
	r := &report{Asset: in.Asset, Format: in.Format, Label: in.Label, Origin: origin, Platform: v.platform, Artifact: v.artifact, ObservedAt: observed.UTC(), ReceivedAt: now,
		Complete: in.Complete && !v.incomplete, Skipped: v.skipped, Unsupported: v.unsupported, Duplicates: v.duplicates, Components: v.components}
	content, _ := json.Marshal(v.components)
	r.Digest = digest(string(content), v.artifact, v.platform, fmt.Sprint(r.Complete))
	receipt := Receipt{Status: "accepted", Asset: r.Asset, Records: len(r.Components), Complete: r.Complete, Skipped: r.Skipped, Unsupported: r.Unsupported, Duplicates: r.Duplicates, ObservedAt: r.ObservedAt}

	emitAlerts := false
	defer func() {
		if emitAlerts {
			m.EmitAlerts()
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.current.Load()
	if prev := cur.reports[r.key()]; prev != nil {
		if r.ObservedAt.Before(prev.ObservedAt) && plausible(prev.ObservedAt, now) {
			return Receipt{}, reject(ErrConflict, "a newer report is already stored")
		}
		if r.ObservedAt.Equal(prev.ObservedAt) {
			if r.Digest != prev.Digest {
				return Receipt{}, reject(ErrConflict, "a different report has the same observed_at")
			}
			receipt.Status = "unchanged"
			return receipt, nil
		}
	}
	reports, total := 0, len(r.Components)
	for k, o := range cur.reports {
		if k == r.key() {
			continue
		}
		total += len(o.Components)
		if o.Asset == r.Asset {
			reports++
		}
	}
	if reports >= maxReports || total > maxTotal {
		return Receipt{}, reject(ErrInput, "the inventory limit is reached")
	}
	next := cur.clone()
	next.reports[r.key()] = r
	if err := m.evaluate(next, r.key()); err != nil {
		return Receipt{}, err
	}
	if err := m.saveInventory(next); err != nil {
		m.reopen(cur, next)
		return Receipt{}, err
	}
	m.current.Store(next)
	emitAlerts = true
	return receipt, nil
}

// reopen keeps memory equal to the disk after a failed import: reviews that the
// new evidence ended are already stored as ended.
func (m *Manager) reopen(cur, failed *state) {
	kept := *cur
	kept.decisions = make(map[string]decision, len(cur.decisions))
	for k, d := range cur.decisions {
		d.Superseded = d.Superseded || failed.decisions[k].Superseded
		kept.decisions[k] = d
	}
	m.current.Store(&kept)
}

// ImportAdvisories validates and merges one local snapshot. A failure keeps the
// last accepted records.
func (m *Manager) ImportAdvisories(feed string, data []byte) (Receipt, error) {
	cfg, ok := m.feeds[feed]
	if !ok {
		return Receipt{}, reject(ErrInput, "the advisory feed is not configured")
	}
	now := m.opts.Now().UTC()
	p, err := parseSnapshot(data, cfg, now)
	if err != nil {
		return Receipt{}, reject(ErrInput, "%v", err)
	}
	receipt := Receipt{Status: "accepted", Feed: feed, Records: len(p.records) + len(p.exploited), Complete: p.complete, Skipped: p.rejected, Unsupported: p.outOfScope, Duplicates: p.duplicates, ObservedAt: p.generated}
	emitAlerts := false
	defer func() {
		if emitAlerts {
			m.EmitAlerts()
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.current.Load()
	if prev, ok := cur.feeds[feed]; ok {
		if p.generated.Before(prev.GeneratedAt) && plausible(prev.GeneratedAt, now) {
			return Receipt{}, reject(ErrConflict, "a newer snapshot is already stored")
		}
		if p.generated.Equal(prev.GeneratedAt) {
			if p.digest != prev.Digest {
				return Receipt{}, reject(ErrConflict, "a different snapshot has the same generated_at")
			}
			receipt.Status = "unchanged"
			return receipt, nil
		}
	}
	merged := make([]Advisory, 0, len(m.advisories)+len(p.records))
	incoming := make(map[string]int, len(p.records))
	for i := range p.records {
		incoming[p.records[i].ID] = i
	}
	for _, a := range m.advisories {
		if a.Feed != feed {
			merged = append(merged, a)
			continue
		}
		if i, ok := incoming[a.ID]; ok {
			// A record cannot move backwards inside a newer snapshot.
			if p.records[i].Modified.Before(a.Modified) && plausible(a.Modified, now) {
				a.Unlisted = nil
				p.records[i] = a
			}
			continue
		}
		at, retired := p.retired[a.ID]
		if (p.complete || retired && !at.Before(a.Modified)) && a.Unlisted == nil {
			at := p.generated
			a.Unlisted = &at
		}
		merged = append(merged, a)
	}
	merged = append(merged, p.records...)
	if len(merged) > maxAdvisories {
		return Receipt{}, reject(ErrInput, "the advisory limit is reached")
	}
	slices.SortFunc(merged, func(a, b Advisory) int { return strings.Compare(a.Feed+"\x00"+a.ID, b.Feed+"\x00"+b.ID) })
	next := cur.clone()
	exploited := p.exploited
	if cfg.Authority == AuthorityExploited && !p.complete {
		// A partial catalogue can add identifiers but cannot remove them.
		exploited = append(slices.Clone(exploited), cur.feeds[feed].Exploited...)
		slices.Sort(exploited)
		exploited = slices.Compact(exploited)
	}
	next.feeds[feed] = feedState{GeneratedAt: p.generated, ImportedAt: now, Complete: p.complete, Rejected: p.rejected, Duplicates: p.duplicates, OutOfScope: p.outOfScope, Digest: p.digest, Exploited: exploited}
	previous := m.advisories
	m.advisories = merged
	next.matcher = nil
	err = m.evaluate(next, "")
	if err == nil {
		if err = m.write("advisories.json", advisoryFile{Version: stateVersion, Tenant: m.cfg.Tenant, Feeds: next.feeds, Advisories: merged}); err != nil {
			m.reopen(cur, next)
		}
	}
	if err != nil {
		m.advisories = previous
		return Receipt{}, err
	}
	m.current.Store(next)
	emitAlerts = true
	// Lifecycle can be rebuilt from the two inputs, so a failure here is
	// reported without discarding the committed snapshot.
	if err := m.saveInventory(next); err != nil {
		return receipt, err
	}
	return receipt, nil
}

// DecisionRequest records a review choice. It never changes match evidence.
type DecisionRequest struct {
	ID        string    `json:"id"`
	Revision  string    `json:"revision"`
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Decide acknowledges, snoozes or reopens one finding.
func (m *Manager) Decide(in DecisionRequest, actor string) error {
	now := m.opts.Now().UTC()
	if in.State != "acknowledged" && in.State != "snoozed" && in.State != "open" {
		return reject(ErrInput, "state must be acknowledged, snoozed or open")
	}
	reason := clean(in.Reason, 500)
	if in.State != "open" {
		if len([]rune(reason)) < 3 || reason != in.Reason {
			return reject(ErrInput, "a plain-text reason of 3 to 500 characters is required")
		}
		if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(365*24*time.Hour)) {
			return reject(ErrInput, "expires_at must be within one year")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.current.Load()
	i := slices.IndexFunc(cur.rows, func(w *row) bool { return w.id == in.ID })
	if i < 0 {
		return reject(ErrInput, "the finding does not exist")
	}
	w := cur.rows[i]
	if w.revision != in.Revision {
		return reject(ErrConflict, "the evidence changed. Review the finding again")
	}
	switch w.status {
	case StatusAffected, StatusNoFix, StatusReview, StatusUnknown, StatusUnsupported:
	default:
		if in.State != "open" {
			return reject(ErrInput, "a closed finding needs no decision")
		}
	}
	next := *cur
	next.decisions = make(map[string]decision, len(cur.decisions)+1)
	for k, d := range cur.decisions {
		if d.ExpiresAt.After(now.Add(-30 * 24 * time.Hour)) {
			next.decisions[k] = d
		}
	}
	if in.State == "open" {
		delete(next.decisions, w.key)
	} else {
		next.decisions[w.key] = decision{Finding: w.id, Material: w.material, State: in.State, Reason: reason, Actor: clean(actor, 200), At: now, ExpiresAt: in.ExpiresAt.UTC(), Severity: w.severity, Exploited: w.exploited}
	}
	if err := m.write("decisions.json", decisionFile{Version: stateVersion, Tenant: m.cfg.Tenant, Decisions: next.decisions}); err != nil {
		return err
	}
	m.current.Store(&next)
	return nil
}
