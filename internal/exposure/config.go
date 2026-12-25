// Package exposure keeps an opt-in, local inventory of enrolled assets and
// compares it with advisory snapshots supplied by the operator. It performs no
// network access, executes nothing, and never changes a host. Advisory and
// inventory documents are untrusted input and are only stored as inert text.
package exposure

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Feed authority is a local decision. A document cannot raise its own rank.
const (
	AuthorityVendor       = "vendor"
	AuthorityDistribution = "distribution"
	AuthorityAggregator   = "aggregator"
	AuthorityExploited    = "exploited_catalog"
)

// Config is disabled by default. Assets listed here form the coverage
// denominator, and a report for any other asset is refused.
type Config struct {
	Explanation        map[string]any `yaml:"exposure_explain,omitempty" json:"-"` // server-local authorization, never part of fleet counts
	ShareFleetCounts   bool           `yaml:"share_fleet_counts,omitempty"`
	Enabled            bool           `yaml:"enabled"`
	Tenant             string         `yaml:"tenant,omitempty"`
	StateDir           string         `yaml:"state_dir,omitempty"`
	StaleAfterHours    int            `yaml:"stale_after_hours,omitempty"`
	AdvisoryStaleHours int            `yaml:"advisory_stale_after_hours,omitempty"`
	Assets             []AssetConfig  `yaml:"assets,omitempty"`
	Feeds              []FeedConfig   `yaml:"feeds,omitempty"`
	Local              LocalConfig    `yaml:"local_inventory,omitempty"`
	// VEX lists local exploitability statements. Read when the engine starts.
	VEX []VEXConfig `yaml:"vex,omitempty" json:"-"`
}

type AssetConfig struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name,omitempty" json:"name,omitempty"`
	Group       string `yaml:"group,omitempty" json:"group,omitempty"`
	Kind        string `yaml:"kind" json:"kind"`
	DeviceClass string `yaml:"device_class,omitempty" json:"device_class,omitempty"`
	// SensorID permits signed firmware reports from one enrolled sensor.
	SensorID string `yaml:"sensor_id,omitempty" json:"-"`
}

type FeedConfig struct {
	Name       string   `yaml:"name"`
	Authority  string   `yaml:"authority"`
	Ecosystems []string `yaml:"ecosystems,omitempty"`
	// Path is an optional local file that another process keeps current.
	Path           string `yaml:"path,omitempty"`
	RefreshMinutes int    `yaml:"refresh_minutes,omitempty"`
}

// LocalConfig enables package-database reads for this engine's own host.
type LocalConfig struct {
	Enabled       bool   `yaml:"enabled"`
	Asset         string `yaml:"asset,omitempty"`
	IntervalHours int    `yaml:"interval_hours,omitempty"`
}

const (
	maxAssets     = 5000
	maxFeeds      = 64
	maxReports    = 64
	maxComponents = 50000
	maxTotal      = 200000
	maxAdvisories = 200000
	maxFindings   = 400000

	// MaxDocument bounds an imported file or request body.
	MaxDocument = 32 << 20
	maxState    = 512 << 20
)

func (c Config) staleAfter() time.Duration {
	if c.StaleAfterHours == 0 {
		return 7 * 24 * time.Hour
	}
	return time.Duration(c.StaleAfterHours) * time.Hour
}

func (c Config) feedStaleAfter() time.Duration {
	if c.AdvisoryStaleHours == 0 {
		return 72 * time.Hour
	}
	return time.Duration(c.AdvisoryStaleHours) * time.Hour
}

func validID(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return v != "." && v != ".."
}

// Validate checks the configuration without touching storage.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if !validID(c.Tenant) {
		return fmt.Errorf("exposure.tenant must use letters, digits, dot, underscore or hyphen")
	}
	if c.StaleAfterHours < 0 || c.StaleAfterHours > 24*365 || c.AdvisoryStaleHours < 0 || c.AdvisoryStaleHours > 24*365 {
		return fmt.Errorf("exposure stale limits must be between 1 hour and one year")
	}
	if len(c.Assets) > maxAssets || len(c.Feeds) > maxFeeds {
		return fmt.Errorf("exposure accepts at most %d assets and %d feeds", maxAssets, maxFeeds)
	}
	assets := make(map[string]string, len(c.Assets))
	for i, a := range c.Assets {
		if !validID(a.ID) || assets[a.ID] != "" {
			return fmt.Errorf("exposure.assets[%d].id is invalid or repeated", i)
		}
		if clean(a.Name, 128) != a.Name || clean(a.Group, 128) != a.Group || clean(a.DeviceClass, 64) != a.DeviceClass {
			return fmt.Errorf("exposure.assets[%d] name, group or device_class has unsupported characters", i)
		}
		switch a.Kind {
		case "host", "device", "image", "application":
		default:
			return fmt.Errorf("exposure.assets[%d].kind must be host, device, image or application", i)
		}
		if a.SensorID != "" && (!validID(a.SensorID) || a.Kind != "device") {
			return fmt.Errorf("exposure.assets[%d].sensor_id applies only to a device", i)
		}
		assets[a.ID] = a.Kind
	}
	feeds := make(map[string]bool, len(c.Feeds))
	for i, f := range c.Feeds {
		if !validID(f.Name) || feeds[f.Name] {
			return fmt.Errorf("exposure.feeds[%d].name is invalid or repeated", i)
		}
		feeds[f.Name] = true
		switch f.Authority {
		case AuthorityVendor, AuthorityDistribution:
			if len(f.Ecosystems) == 0 {
				return fmt.Errorf("exposure.feeds[%d] needs ecosystems for authority %s", i, f.Authority)
			}
		case AuthorityAggregator, AuthorityExploited:
		default:
			return fmt.Errorf("exposure.feeds[%d].authority is unknown", i)
		}
		for _, e := range f.Ecosystems {
			if feedScope(e) == "" {
				return fmt.Errorf("exposure.feeds[%d] ecosystem %q is unsupported", i, e)
			}
		}
		if f.Path != "" && !filepath.IsAbs(f.Path) {
			return fmt.Errorf("exposure.feeds[%d].path must be absolute", i)
		}
		if f.RefreshMinutes < 0 || f.RefreshMinutes > 60*24*30 {
			return fmt.Errorf("exposure.feeds[%d].refresh_minutes is out of range", i)
		}
	}
	if err := validateVEX(c.VEX, assets); err != nil {
		return err
	}
	if c.Local.Enabled && assets[c.Local.Asset] != "host" {
		return fmt.Errorf("exposure.local_inventory.asset must name an enrolled host asset")
	}
	if c.Local.IntervalHours < 0 || c.Local.IntervalHours > 24*30 {
		return fmt.Errorf("exposure.local_inventory.interval_hours is out of range")
	}
	return nil
}
