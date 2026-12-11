package ransomware

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAggregateAlertsDoNotAuthorizeIncidentalProcessOrFile(t *testing.T) {
	for _, kind := range []string{"data_exfiltration", "compound_ransomware_prep"} {
		t.Run(kind, func(t *testing.T) {
			cp := makeCapturingPipeline()
			i := startedModuleWithPipeline(t, cp)
			defer i.Stop()
			e := core.NewSecurityEvent("collector", "network_egress", core.SeverityInfo, "egress")
			e.SourceIP = "127.0.0.1"
			e.Details["process_id"], e.Details["process_name"], e.Details["path"] = 4242, "innocent", "/data/victim"
			if kind == "data_exfiltration" {
				i.exfilTracker.Record(e.SourceIP, "destination", i.exfilTracker.threshold)
				e.Details["bytes"] = 1
				i.HandleEvent(e)
			} else {
				i.recordRecoverySignal(e, "vss_delete")
				i.recordRecoverySignal(e, "backup_destroy")
				i.checkCompoundAttack(e)
			}
			found := false
			for _, a := range cp.alerts {
				if a.Type == kind {
					found = true
					for _, key := range []string{"process_id", "process_name", "file_path"} {
						if a.Metadata[key] != nil {
							t.Errorf("aggregate carried %s authority", key)
						}
					}
				}
			}
			if !found {
				t.Fatal("aggregate alert missing")
			}
		})
	}
}

func TestVictimFileDoesNotBecomeQuarantineTarget(t *testing.T) {
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()
	e := core.NewSecurityEvent("collector", "file_modified", core.SeverityInfo, "write")
	e.Details["path"] = "/data/victim.locked"
	e.Details["process_id"] = 4242
	i.HandleEvent(e)
	for _, a := range cp.alerts {
		if a.Metadata["file_path"] != nil {
			t.Fatal("victim promoted to quarantine target")
		}
	}
	if cp.count() == 0 {
		t.Fatal("ransomware evidence disappeared")
	}
}

func TestEgressStateBoundsAndCounterSafety(t *testing.T) {
	et := NewExfilTracker(1024)
	for n := 0; n < 4200; n++ {
		et.Record(fmt.Sprintf("source-%d", n), "destination", 1)
	}
	if et.records.Len() > 4096 {
		t.Errorf("retained %d source records", et.records.Len())
	}
	for n := 0; n < 1000; n++ {
		et.Record("active", fmt.Sprintf("destination-%d", n), 1)
	}
	if n := et.GetStats("active").UniqueDestinations; n > 256 {
		t.Errorf("retained %d destinations", n)
	}
	if stats := et.GetStats("active"); !stats.DestinationsTruncated || stats.TotalBytes != 1000 {
		t.Fatal("bounded destination accounting lost bytes or lower-bound flag")
	}
	if _, stats := et.record("new-source", "destination", 1); !stats.CapacityEvicted {
		t.Fatal("source eviction was silent")
	}
	et.Record("overflow", "destination", math.MaxInt64)
	if !et.Record("overflow", "destination", 1) {
		t.Error("positive byte count overflow suppressed detection")
	}
	et.Record("negative", "destination", 100)
	et.Record("negative", "destination", -99)
	if et.GetStats("negative").TotalBytes != 100 {
		t.Error("negative transfer subtracted evidence")
	}
}

func TestJSONEgressCountCannotWrapBeforeAccounting(t *testing.T) {
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()
	e, err := core.UnmarshalSecurityEvent([]byte(`{"module":"collector","type":"network_egress","source_ip":"8.8.8.8","details":{"bytes":9223372036854775807}}`))
	if err != nil {
		t.Fatal(err)
	}
	i.HandleEvent(e)
	if i.exfilTracker.GetStats(e.SourceIP).TotalBytes != math.MaxInt64 || !cp.hasAlertType("data_exfiltration") {
		t.Fatal("positive JSON byte count wrapped before saturation")
	}
}

func TestEgressByteRepresentations(t *testing.T) {
	for _, value := range []interface{}{int64(math.MaxInt64), uint64(math.MaxUint64), float64(math.MaxInt64), "+9223372036854775807", "9999999999999999999999999999999999"} {
		if egressBytes(value) != math.MaxInt64 {
			t.Fatalf("wide positive value %v was lost", value)
		}
	}
	for _, value := range []interface{}{-1, int64(-1), -1.0, math.Inf(1), math.NaN(), "-1", "99999999999999999999999999999999x", "", nil} {
		if egressBytes(value) != 0 {
			t.Fatalf("invalid count %v accepted", value)
		}
	}
	for _, value := range []interface{}{42, int64(42), uint64(42), float64(42), "42"} {
		if egressBytes(value) != 42 {
			t.Fatalf("ordinary count %v changed", value)
		}
	}
}

// Recovery operations can be routine maintenance. Aggregate only evidence
// attributed to the same monitored source, and leave interventions to operators.
func TestRecoveryPreparationCorrelatesOnlySameReportOrigin(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		firstIP, secondIP         string
		firstSource, secondSource string
		firstSensor, secondSensor *core.SensorEvidence
		want                      bool
	}{
		{name: "unknown source", firstSource: "collector", secondSource: "collector"},
		{name: "same IP on independent collectors", firstIP: "192.0.2.6", secondIP: "192.0.2.6", firstSource: "collector-a", secondSource: "collector-b"},
		{name: "same monitored IP", firstIP: "192.0.2.6", secondIP: "192.0.2.6", firstSource: "collector-a", secondSource: "collector-a", want: true},
		{name: "same sensor without IP", firstSensor: &core.SensorEvidence{SensorID: "sensor-a", HostID: "host-a"}, secondSensor: &core.SensorEvidence{SensorID: "sensor-a", HostID: "host-a"}, want: true},
		{name: "different sensor hosts without IP", firstSensor: &core.SensorEvidence{SensorID: "sensor-a", HostID: "host-a"}, secondSensor: &core.SensorEvidence{SensorID: "sensor-b", HostID: "host-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := makeCapturingPipeline()
			i := startedModuleWithPipeline(t, cp)
			defer i.Stop()
			for _, fixture := range []struct {
				kind, ip, source string
				sensor           *core.SensorEvidence
			}{
				{"shadow_copy_delete", tc.firstIP, tc.firstSource, tc.firstSensor},
				{"backup_delete", tc.secondIP, tc.secondSource, tc.secondSensor},
			} {
				ev := core.NewSecurityEvent("maintenance-fixture", fixture.kind, core.SeverityInfo, "reported recovery operation")
				ev.SourceIP, ev.Source, ev.Sensor = fixture.ip, fixture.source, fixture.sensor
				if err := i.HandleEvent(ev); err != nil {
					t.Fatal(err)
				}
			}
			if !cp.hasAlertType("shadow_copy_delete") || !cp.hasAlertType("backup_destruction") {
				t.Fatal("standalone recovery reports must remain visible")
			}
			if got := cp.hasAlertType("compound_ransomware_prep"); got != tc.want {
				t.Fatalf("compound finding = %v, want %v", got, tc.want)
			}
			for _, a := range cp.alerts {
				if a.Type == "compound_ransomware_prep" && !a.ObservationOnly {
					t.Fatal("a compound maintenance signal must not authorize intervention")
				}
			}
		})
	}
}

func TestBackupCorrelationHistoryIsBoundedAndExpires(t *testing.T) {
	tracker := NewBackupDestructionTracker()
	for n := 0; n <= 4096; n++ {
		tracker.RecordEvent(fmt.Sprintf("separate-inventory-source-%d", n), "vss_delete")
	}
	if tracker.records.Len() != 4096 || tracker.GetStats("separate-inventory-source-0").ShadowCopyChange {
		t.Fatal("historical source state was not bounded")
	}
	now := time.Now()
	tracker.recordAt("old", "vss_delete", now.Add(-31*time.Minute))
	tracker.recordAt("old", "backup_destroy", now)
	if stats := tracker.statsAt("old", now); stats.ShadowCopyChange || !stats.BackupOperation {
		t.Fatal("expired evidence contributed to a fresh operation")
	}
	tracker.recordAt("rolling", "vss_delete", now.Add(-31*time.Minute))
	tracker.recordAt("rolling", "vss_delete", now.Add(-2*time.Minute))
	tracker.recordAt("rolling", "backup_destroy", now)
	if stats := tracker.statsAt("rolling", now); !stats.ShadowCopyChange || !stats.BackupOperation || stats.Duration != 2*time.Minute {
		t.Fatalf("fresh evidence spanning the original bucket was not correlated: %+v", stats)
	}
}

func TestBackupCorrelationSeparatesAuthorityLanes(t *testing.T) {
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()
	inventory := core.NewSecurityEvent("maintenance-fixture", "shadow_copy_delete", core.SeverityInfo, "scheduled recovery operation")
	inventory.SourceIP, inventory.Source, inventory.ObservationOnly = "192.0.2.6", "collector", true
	change := core.NewSecurityEvent("maintenance-fixture", "backup_delete", core.SeverityInfo, "separate report of a scheduled recovery operation")
	change.SourceIP, change.Source = inventory.SourceIP, inventory.Source
	i.HandleEvent(inventory)
	i.HandleEvent(change)
	if cp.hasAlertType("compound_ransomware_prep") {
		t.Fatal("independent authority histories were merged")
	}
	if !cp.hasAlertType("shadow_copy_delete") || !cp.hasAlertType("backup_destruction") {
		t.Fatal("standalone investigative signals disappeared")
	}
}

func TestBackupCorrelationOriginKeyBounds(t *testing.T) {
	ev := core.NewSecurityEvent("maintenance-fixture", "backup_delete", core.SeverityInfo, "ordinary report")
	ev.SourceIP = "fe80::1%" + strings.Repeat("z", 256)
	if _, _, ok := backupCorrelationKey(ev); ok {
		t.Fatal("unbounded IPv6 zone was retained")
	}
	ev.SourceIP = "fe80::1%eth0"
	if _, _, ok := backupCorrelationKey(ev); ok {
		t.Fatal("unqualified collection configuration assigned a scope zone")
	}
	ev.Sensor = &core.SensorEvidence{SensorID: "sensor", HostID: strings.Repeat("a.", 100) + "example"}
	if _, _, ok := backupCorrelationKey(ev); !ok {
		t.Fatal("registry-supported long sensor hostname was discarded")
	}
}
