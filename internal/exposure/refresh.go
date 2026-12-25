package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// hostReader is a read-only view of this host's package database. It never
// starts a program and never reads credentials or user files.
type hostReader interface {
	read() (Import, error)
}

type firmwareReport struct {
	asset string
	raw   json.RawMessage
}

// ObserveFirmware queues one authenticated IoT & OT firmware report. The
// caller has already verified the sensor signature. The report is ignored
// unless configuration ties that sensor to that device. It never blocks.
func (m *Manager) ObserveFirmware(sensorID string, details map[string]any) {
	device, _ := details["device_id"].(string)
	asset := m.assets[device]
	if asset == nil || asset.SensorID == "" || asset.SensorID != sensorID {
		return
	}
	fields := map[string]any{}
	for _, k := range []string{"device_id", "vendor", "model", "release_train", "firmware_version", "observed_at"} {
		if v, ok := details[k].(string); ok {
			fields[k] = v
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) > 16<<10 {
		m.sensorRefused.Add(1)
		return
	}
	select {
	case m.firmware <- firmwareReport{device, raw}:
	default:
		m.sensorRefused.Add(1)
	}
}

func (m *Manager) acceptFirmware(r firmwareReport) {
	_, err := m.accept(Import{Tenant: m.cfg.Tenant, Asset: r.asset, Format: FormatFirmware, Label: "sensor", Complete: true, Document: r.raw}, "sensor")
	if err != nil {
		m.sensorRefused.Add(1)
	}
}

// Run refreshes configured local files and the opted-in host inventory until
// ctx ends. It opens no network connection.
func (m *Manager) Run(ctx context.Context) {
	var host hostReader
	if m.cfg.Local.Enabled {
		host = newHostReader("/")
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-m.firmware:
			m.acceptFirmware(r)
		case <-timer.C:
			delay := m.refresh(host)
			m.EmitAlerts()
			timer.Reset(delay)
		}
	}
}

// refresh performs due work and returns the delay until the next check.
func (m *Manager) refresh(host hostReader) time.Duration {
	for _, f := range m.cfg.Feeds {
		if f.Path == "" {
			continue
		}
		m.pollMu.Lock()
		p := m.polls[f.Name]
		m.pollMu.Unlock()
		if m.opts.Now().Before(p.next) {
			continue
		}
		interval := time.Duration(f.RefreshMinutes) * time.Minute
		if interval == 0 {
			interval = 6 * time.Hour
		}
		p = m.attempt(p, interval, func() error {
			data, err := readBounded(f.Path, MaxDocument)
			if err != nil {
				return errors.New("the local snapshot file is missing, unreadable or too large")
			}
			_, err = m.ImportAdvisories(f.Name, data)
			return err
		})
		m.pollMu.Lock()
		m.polls[f.Name] = p
		m.pollMu.Unlock()
	}
	if host != nil {
		m.pollMu.Lock()
		p := m.local
		m.pollMu.Unlock()
		if !m.opts.Now().Before(p.next) {
			interval := time.Duration(m.cfg.Local.IntervalHours) * time.Hour
			if interval == 0 {
				interval = 24 * time.Hour
			}
			p = m.attempt(p, interval, func() error {
				in, err := host.read()
				if err != nil {
					return err
				}
				in.Tenant, in.Asset, in.Label = m.cfg.Tenant, m.cfg.Local.Asset, "this-host"
				_, err = m.accept(in, "local")
				return err
			})
			m.pollMu.Lock()
			m.local = p
			m.pollMu.Unlock()
		}
	}
	return time.Minute
}

// attempt keeps the last accepted data on failure and backs off from one
// minute up to six hours.
func (m *Manager) attempt(p retry, interval time.Duration, work func() error) retry {
	err := work()
	now := m.opts.Now().UTC()
	p.last = now
	if err != nil {
		p.message = clean(err.Error(), 240)
		p.failures++
		p.next = now.Add(min(time.Minute<<min(p.failures-1, 9), 6*time.Hour))
		return p
	}
	return retry{last: now, next: now.Add(interval)}
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("file is unreadable or too large")
	}
	return data, nil
}

// linuxHost reads the package database under root. Tests use a synthetic root.
type linuxHost struct {
	root string
	now  func() time.Time
}

func (h linuxHost) read() (Import, error) {
	release, err := readBounded(filepath.Join(h.root, "etc", "os-release"), 64<<10)
	if err != nil {
		return Import{}, errors.New("os-release is unavailable, so the distribution is unknown")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(release), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[k] = strings.Trim(v, `"'`)
		}
	}
	in := Import{OS: fields["ID"], OSVersion: fields["VERSION_ID"], Complete: true, ObservedAt: h.now().UTC()}
	path := ""
	switch strings.ToLower(in.OS) {
	case "debian", "ubuntu":
		in.Format, path = FormatDpkg, filepath.Join("var", "lib", "dpkg", "status")
	case "alpine":
		in.Format, path = FormatAPK, filepath.Join("lib", "apk", "db", "installed")
	default:
		return Import{}, errors.New("local collection supports Debian, Ubuntu and Alpine. Supply a report for this system")
	}
	data, err := readBounded(filepath.Join(h.root, path), MaxDocument)
	if err != nil {
		return Import{}, errors.New("the package database is unavailable")
	}
	in.Document, err = json.Marshal(string(data))
	return in, err
}
