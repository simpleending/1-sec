package ransomware

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

const ModuleName = "ransomware"

var rawDiskTarget = regexp.MustCompile(`(?i)^(?:/dev/(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+|loop[0-9]+|md[0-9]+|dm-[0-9]+)|\\\\\.\\physicaldrive[0-9]+)$`)

// Interceptor is the Ransomware Interceptor module providing encryption detection,
// canary file monitoring, data exfiltration detection, wiper detection, shadow copy
// deletion detection, and backup destruction detection.
type Interceptor struct {
	core.InputMonitor
	logger                           zerolog.Logger
	bus                              *core.EventBus
	pipeline                         *core.AlertPipeline
	cfg                              *core.Config
	ctx                              context.Context
	cancel                           context.CancelFunc
	fileTracker                      *FileActivityTracker
	exfilTracker                     *ExfilTracker
	wiperTracker                     *WiperTracker
	backupTracker                    *BackupDestructionTracker
	machineStops                     *stopCounter
	notes                            *noteWatch
	disks, lockedHosts, opened, told *core.ManyWatch
	stopped                          *lru.Cache[string, time.Time] // machines that were switched off
	storeMu                          sync.Mutex
	taken                            *lru.Cache[string, *takenStores] // password places each program read
	robbed                           *lru.Cache[string, robbery]      // computers where a stranger read them
	canaries                         *canaryMonitor
}

func New() *Interceptor { return &Interceptor{} }

func (i *Interceptor) Name() string { return ModuleName }
func (i *Interceptor) Description() string {
	return "Ransomware detection via file encryption patterns, opt-in canary file deployment and watching, data exfiltration monitoring, wiper detection, shadow copy deletion, and backup destruction detection"
}
func (i *Interceptor) EventTypes() []string {
	return []string{
		"file_modified", "file_change", "file_renamed", "file_created",
		"network_egress", "data_transfer", "upload",
		"canary_triggered",
		"process_execution", "command_execution",
		"process_start", "process_exec", // sent by the collectors and the process sensor
		"syslog_event", "auth_attempt", // shell logs of virtual machine hosts
		"shadow_copy_delete", "vss_manipulation",
		"backup_destruction", "backup_delete", "backup_status",
		"wiper_activity", "disk_write", "mbr_write", "partition_write",
		// 2025-2026: intermittent encryption, ESXi/hypervisor targeting, data-only extortion
		"vm_encryption", "esxi_command", "hypervisor_activity",
		"credential_dump", "credential_access",
	}
}

func (i *Interceptor) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	i.ctx, i.cancel = context.WithCancel(ctx)
	i.bus = bus
	i.pipeline = pipeline
	i.cfg = cfg
	i.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	settings := cfg.GetModuleSettings(ModuleName)
	encryptionThreshold := getIntSetting(settings, "encryption_threshold", 5)
	exfilMBThreshold := getIntSetting(settings, "exfil_mb_threshold", 100)

	i.fileTracker = NewFileActivityTracker(encryptionThreshold)
	i.exfilTracker = NewExfilTracker(int64(exfilMBThreshold) * 1024 * 1024)
	i.wiperTracker = NewWiperTracker()
	i.backupTracker = NewBackupDestructionTracker()
	i.machineStops = &stopCounter{hosts: map[string]*stopCount{}}
	i.notes = newNoteWatch()
	i.disks = core.NewManyWatch(3, time.Hour, false)
	i.lockedHosts = core.NewManyWatch(manyLocked, time.Hour, false)
	i.opened = core.NewManyWatch(manyOpened, time.Hour, false)
	i.told = core.NewManyWatch(1, time.Hour, false)
	i.stopped, _ = lru.New[string, time.Time](10000)
	i.taken, _ = lru.New[string, *takenStores](maxRememberTaken)
	i.robbed, _ = lru.New[string, robbery](maxRememberTaken)

	go i.fileTracker.CleanupLoop(i.ctx)
	go i.exfilTracker.CleanupLoop(i.ctx)
	go i.wiperTracker.CleanupLoop(i.ctx)
	go i.backupTracker.CleanupLoop(i.ctx)

	if err := i.startCanaries(i.ctx, settings); err != nil {
		i.cancel()
		return fmt.Errorf("ransomware: %w", err)
	}

	i.logger.Info().
		Int("encryption_threshold", encryptionThreshold).
		Int("exfil_mb_threshold", exfilMBThreshold).
		Msg("ransomware interceptor started")

	return nil
}

func (i *Interceptor) Stop() error {
	if i.cancel != nil {
		i.cancel()
	}
	return nil
}

func (i *Interceptor) HandleEvent(event *core.SecurityEvent) error {
	switch event.Type {
	case "file_modified", "file_change", "file_renamed":
		i.handleFileActivity(event)
	case "file_created":
		i.handleFileCreated(event)
	case "network_egress", "data_transfer", "upload":
		i.handleEgress(event)
	case "canary_triggered":
		i.handleCanaryTriggered(event)
	case "process_execution", "command_execution", "process_start", "process_exec":
		i.handleProcessExecution(event)
	case "shadow_copy_delete", "vss_manipulation":
		i.handleShadowCopyDeletion(event)
	case "backup_status":
		i.RecordInput(recoveryEvidence(event, time.Now()))
	case "backup_destruction", "backup_delete":
		i.handleBackupDestruction(event)
	case "wiper_activity", "disk_write", "mbr_write", "partition_write":
		i.handleWiperActivity(event)
	// 2025-2026: ESXi/hypervisor ransomware targeting
	case "vm_encryption", "esxi_command", "hypervisor_activity":
		i.handleHypervisorAttack(event)
	// 2025-2026: pre-ransomware credential harvesting
	case "credential_dump", "credential_access":
		i.handleCredentialHarvesting(event)
	case "syslog_event", "auth_attempt":
		i.checkShellLine(event)
	}
	return nil
}

func (i *Interceptor) handleFileActivity(event *core.SecurityEvent) {
	path := getStringDetail(event, "path")
	oldPath := path
	if renamed := getStringDetail(event, "new_path"); renamed != "" && event.Type == "file_renamed" {
		path = renamed // the new name shows the added extension
	}
	processName := getStringDetail(event, "process_name")
	entropy := getFloatDetail(event, "entropy")

	if isRansomwareExtension(path) {
		i.raiseAlert(event, core.SeverityCritical,
			"Ransomware Extension Detected [T1486]",
			fmt.Sprintf("File with known ransomware extension detected: %s (process: %s). MITRE ATT&CK T1486: Data Encrypted for Impact.",
				path, processName),
			"ransomware_extension")
		return
	}

	// 2025-2026: Intermittent/partial encryption detection.
	// Modern ransomware encrypts only portions of files (first N bytes, random segments,
	// or every Nth block) to evade entropy-based detection while still rendering files unusable.
	partialEncryption := getStringDetail(event, "partial_encryption")
	bytesEncrypted := getIntDetail(event, "bytes_encrypted")
	fileSize := getIntDetail(event, "file_size")
	encryptionPattern := getStringDetail(event, "encryption_pattern")

	if partialEncryption == "true" || (bytesEncrypted > 0 && fileSize > 0 && bytesEncrypted < fileSize) {
		ratio := float64(0)
		if fileSize > 0 {
			ratio = float64(bytesEncrypted) / float64(fileSize) * 100
		}
		desc := fmt.Sprintf("Intermittent encryption detected on %s by process %s. Only %.1f%% of file encrypted (%d/%d bytes).",
			path, processName, ratio, bytesEncrypted, fileSize)
		if encryptionPattern != "" {
			desc += fmt.Sprintf(" Pattern: %s.", encryptionPattern)
		}
		desc += " Modern ransomware uses partial encryption to evade entropy-based detection while rendering files unusable."
		i.raiseAlert(event, core.SeverityCritical,
			"Intermittent Encryption Detected [T1486]",
			desc,
			"intermittent_encryption")
		return
	}

	// Scope file activity to the reporting host and process instance when supplied.
	host := reportingHost(event)
	process := processName
	if pid := processID(event); pid != "" {
		process = "pid:" + pid
	}
	if process == "" || path == "" {
		return // Missing attribution must not pool unrelated file changes.
	}
	key := fmt.Sprintf("%q/%q", host, process)
	if started := getStringDetail(event, "process_start_time"); started != "" {
		key += fmt.Sprintf("/%q", started)
	}
	before, hasBefore := event.Details["entropy_before"]
	transition := false
	if hasBefore {
		switch before.(type) {
		case int, float64:
			previous := getFloatDetail(event, "entropy_before")
			transition = previous >= 0 && previous <= 8 && entropy <= 8 && entropy-previous >= 1
		}
	}
	if hasBefore && event.Type == "file_renamed" && ordinaryRename(oldPath, path) && math.Abs(entropy-getFloatDetail(event, "entropy_before")) < 0.05 {
		entropy = 0 // photos and archives look random, and only the name is new
	}
	renamed := event.Type == "file_renamed" && !ordinaryRename(oldPath, getStringDetail(event, "new_path"))
	if logRotation(event, oldPath, path) {
		entropy, renamed, transition = 0, false, false // compressed logs look random
	}
	result := i.fileTracker.recordActivity(key, path, entropy, renamed, transition)

	if result.MassEncryption {
		severity := core.SeverityHigh
		if result.EncryptionTransitions >= i.fileTracker.encryptionThreshold {
			severity = core.SeverityCritical
		}
		i.raiseAlert(event, severity,
			"Mass File Encryption Detected [T1486]",
			fmt.Sprintf("Process %s has modified %d files in %s with high entropy (avg: %.2f); %d files have reported entropy increases of at least 1 bit/byte. Compression and authorized encryption can also cause this. MITRE ATT&CK T1486: possible Data Encrypted for Impact.",
				processName, result.FileCount, result.Duration.String(), result.AvgEntropy, result.EncryptionTransitions),
			"mass_encryption")
	}

	// A file that was as random before is only saved again: Office files and
	// photos always look like this.
	if result.HighEntropy && !(hasBefore && getFloatDetail(event, "entropy_before") > 7 && !transition) {
		i.raiseAlert(event, core.SeverityMedium,
			"High Entropy File Modification [T1486]",
			fmt.Sprintf("File %s modified with entropy %.2f by process %s. Compression and legitimate encryption can produce high entropy; verify context. MITRE ATT&CK T1486.",
				path, entropy, processName),
			"high_entropy")
	}

	if result.RapidRename {
		i.raiseAlert(event, core.SeverityHigh,
			"Rapid File Renaming Detected [T1486]",
			fmt.Sprintf("Process %s is rapidly renaming files (%d in %s). Common ransomware behavior. MITRE ATT&CK T1486.",
				processName, result.RenameCount, result.Duration.String()),
			"rapid_rename")
	}
}

func (i *Interceptor) handleFileCreated(event *core.SecurityEvent) {
	path := getStringDetail(event, "path")

	if !isRansomNote(path) {
		return
	}
	if !ransomNoteName.MatchString(fileName(path)) {
		// Every program brings a readme. Ransomware leaves one in each folder it encrypts.
		host := reportingHost(event)
		if folders := i.notes.folder(host, path); realHost(event) == "" || !i.notes.encrypting(realHost(event)) {
			if folders == manyNotes {
				observed := *event
				observed.ObservationOnly = true
				i.raiseAlert(&observed, core.SeverityMedium,
					"Same Note In Many Folders",
					fmt.Sprintf("A file named %q was created in %d folders within ten minutes. An installer or archive can do this. Ransomware does it too, so open one and read it.", fileName(path), manyNotes),
					"ransom_note")
			}
			return
		}
	}
	if !i.told.Add("note "+reportingHost(event), strings.ToLower(fileName(path))) {
		return // the same note in the next folder
	}
	i.raiseAlert(event, core.SeverityCritical,
		"Ransom Note Detected [T1491]",
		fmt.Sprintf("Possible ransom note created: %s. MITRE ATT&CK T1491: Defacement / T1486: Data Encrypted for Impact.", path),
		"ransom_note")
}

func (i *Interceptor) handleEgress(event *core.SecurityEvent) {
	bytesTransferred := egressBytes(event.Details["bytes"])
	destIP := event.DestIP
	if destIP == "" {
		destIP = getStringDetail(event, "destination")
	}

	if bytesTransferred <= 0 {
		return
	}
	i.checkStolenUpload(event, destIP)

	if addr, err := netip.ParseAddr(destIP); err == nil {
		if addr = addr.Unmap(); addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			return // a copy to another machine here has not left the network
		}
	}

	exceeded, stats := i.exfilTracker.record(event.SourceIP, destIP, bytesTransferred)
	if stats.CapacityEvicted {
		health := core.NewSecurityEvent(ModuleName, "tracking_capacity", core.SeverityLow, "Egress source history evicted; coverage reduced")
		i.raiseAlert(health, core.SeverityLow, "Egress Tracking Capacity Reached", health.Summary, "tracking_capacity")
	}
	if exceeded && stats.first {
		severity := core.SeverityHigh
		if stats.TotalBytes/10 > i.exfilTracker.threshold {
			severity = core.SeverityCritical
		}
		i.raiseAlert(event, severity,
			"Data Exfiltration Detected [T1041]",
			fmt.Sprintf("Abnormal data egress from %s: %.2f MB transferred to at least %d unique destinations in the last hour. Threshold: %.2f MB. MITRE ATT&CK T1041: Exfiltration Over C2 Channel.",
				event.SourceIP, float64(stats.TotalBytes)/(1024*1024), stats.UniqueDestinations, float64(i.exfilTracker.threshold)/(1024*1024)),
			"data_exfiltration")
	}
}

// Saturate before converting JSON floats or wide counters to a signed byte count.
func egressBytes(value interface{}) int64 {
	switch v := value.(type) {
	case int:
		return max(int64(v), 0)
	case int64:
		return max(v, 0)
	case uint64:
		if v > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return 0
		}
		if v >= float64(math.MaxInt64) {
			return math.MaxInt64
		}
		return int64(v)
	case string:
		text := strings.TrimPrefix(strings.TrimSpace(v), "+")
		for _, digit := range text {
			if digit < '0' || digit > '9' {
				return 0
			}
		}
		n, _ := strconv.ParseUint(text, 10, 64) // Valid decimal overflow returns MaxUint64.
		if n > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(n)
	}
	return 0
}

func (i *Interceptor) handleCanaryTriggered(event *core.SecurityEvent) {
	canaryPath := getStringDetail(event, "canary_path")
	processName := getStringDetail(event, "process_name")

	i.raiseAlert(event, core.SeverityCritical,
		"Canary File Triggered",
		fmt.Sprintf("Canary file %s was accessed/modified by process %s. Strong indicator of ransomware or unauthorized file access.",
			canaryPath, processName),
		"canary_triggered")
}

// handleProcessExecution inspects command-line executions for shadow copy deletion,
// backup destruction, recovery disabling, and wiper-related commands.
// This catches ransomware pre-encryption preparation (T1490: Inhibit System Recovery).
func (i *Interceptor) handleProcessExecution(event *core.SecurityEvent) {
	raw := getStringDetail(event, "command_line")
	if raw == "" { // the process sensor shares only the part that matched
		raw = getStringDetail(event, "matched_command")
	}
	raw, _ = core.ScanText(raw, core.ShortText)
	commandLine := plainCommand(raw)
	processName := strings.ToLower(getStringDetail(event, "process_name"))
	shown := commandLine
	if event.Type == "process_start" || event.Type == "process_exec" {
		// Live command lines can hold secrets; the alert names the rule instead.
		shown = "see the source event"
	}

	if commandLine == "" && processName == "" {
		return
	}

	// Shadow copy / VSS deletion commands

	for _, vp := range vssPatterns {
		if vp.in(commandLine) {
			i.recordRecoverySignal(event, "vss_delete")
			i.raiseAlert(event, core.SeverityCritical,
				"Shadow Copy Deletion Detected [T1490]",
				fmt.Sprintf("Command detected: %s (%s). Process: %s. MITRE ATT&CK T1490: Inhibit System Recovery. This is a critical pre-ransomware indicator.",
					vp.desc, shown, processName),
				"shadow_copy_delete")
			i.checkCompoundAttack(event)
			return
		}
	}

	if i.checkDiskKeys(event, commandLine) || i.checkBuildMemory(event, commandLine) {
		return
	}
	if unsignedAllowed.MatchString(commandLine) {
		i.reportUnsigned(event)
		return
	}

	// Backup destruction commands

	for _, bp := range backupPatterns {
		if bp.in(commandLine) {
			if bp.pattern == snapshotDestroy && snapshotPrograms.MatchString(getStringDetail(event, "parent_process")) {
				i.raiseAlert(event, core.SeverityLow,
					"Old Backups Removed",
					fmt.Sprintf("%s removed a snapshot (%s). Check that newer ones exist.", getStringDetail(event, "parent_process"), shown),
					"backup_retention")
				return
			}
			i.recordRecoverySignal(event, "backup_destroy")
			i.raiseAlert(event, core.SeverityCritical,
				"Backup Destruction Detected [T1490]",
				fmt.Sprintf("Command detected: %s (%s). Process: %s. MITRE ATT&CK T1490: Inhibit System Recovery. Attacker is destroying recovery options.",
					bp.desc, shown, processName),
				"backup_destruction")
			i.checkCompoundAttack(event)
			return
		}
	}

	// Wiper / disk destruction commands

	for _, wp := range wiperPatterns {
		if wp.in(commandLine) {
			if m := mkfsDevice.FindStringSubmatch(commandLine); m != nil && wp.pattern == "mkfs." && i.preparesDisk(event, m[2], commandLine) {
				return
			}
			i.wiperTracker.RecordEvent(event.SourceIP)
			i.raiseAlert(event, core.SeverityCritical,
				"Wiper Activity Detected [T1561]",
				fmt.Sprintf("Destructive command detected: %s (%s). Process: %s. MITRE ATT&CK T1561: Disk Wipe. System destruction in progress.",
					wp.desc, shown, processName),
				"wiper_activity")
			return
		}
	}

	// Service stopping (often precedes ransomware encryption)

	for _, sp := range serviceStopPatterns {
		if strings.Contains(commandLine, sp) {
			i.recordRecoverySignal(event, "service_stop")
			i.raiseAlert(event, core.SeverityHigh,
				"Critical Service Stopped [T1489]",
				fmt.Sprintf("Security/backup/database service stopped: %s. Process: %s. MITRE ATT&CK T1489: Service Stop. Ransomware often stops services before encryption.",
					shown, processName),
				"service_stop")
			i.checkCompoundAttack(event)
			return
		}
	}

	// 2025-2026: ESXi/hypervisor ransomware commands (Akira, ESXiArgs, etc.)
	// Hypervisor ransomware surged from 3% to 25% of encryption incidents in 2025.

	for _, ep := range esxiPatterns {
		if strings.Contains(commandLine, ep.pattern) {
			i.raiseAlert(event, core.SeverityCritical,
				"ESXi/Hypervisor Ransomware Activity [T1486]",
				fmt.Sprintf("ESXi ransomware indicator: %s (%s). Process: %s. Hypervisor targeting can encrypt entire virtualized infrastructure in one strike.",
					ep.desc, shown, processName),
				"esxi_ransomware")
			return
		}
	}

	// 2025-2026: Linux-specific ransomware patterns
	for _, lp := range linuxRansomPatterns {
		if strings.Contains(commandLine, lp.pattern) {
			i.raiseAlert(event, core.SeverityHigh,
				"Linux Ransomware Indicator [T1486]",
				fmt.Sprintf("Linux ransomware indicator: %s (%s). Process: %s.",
					lp.desc, shown, processName),
				"linux_ransomware")
			return
		}
	}
}

// handleShadowCopyDeletion handles direct shadow copy deletion events from OS-level monitoring.
func (i *Interceptor) handleShadowCopyDeletion(event *core.SecurityEvent) {
	method := getStringDetail(event, "method")
	processName := getStringDetail(event, "process_name")
	target := getStringDetail(event, "target")

	if i.copyUpkeep(event) {
		return
	}
	if method == "" {
		method = "unknown"
	}

	i.recordRecoverySignal(event, "vss_delete")

	i.raiseAlert(event, core.SeverityCritical,
		"Shadow Copy Deletion Detected [T1490]",
		fmt.Sprintf("Volume Shadow Copy deletion detected via %s. Process: %s, Target: %s. MITRE ATT&CK T1490: Inhibit System Recovery. This is a critical pre-ransomware indicator — attackers delete shadow copies to prevent file recovery.",
			method, processName, target),
		"shadow_copy_delete")

	i.checkCompoundAttack(event)
}

// A receipt measures reported recovery readiness only. It does not touch backups.
func recoveryEvidence(e *core.SecurityEvent, now time.Time) core.InputState {
	if core.ReportedFields(e, "asset_id", "backup_id", "restore_test_backup_id", "restore_test_result") != core.InputReported {
		return core.InputMissing
	}
	if e.Details["backup_id"] != e.Details["restore_test_backup_id"] {
		return core.InputInconsistent
	}
	if e.Details["restore_test_result"] != "passed" {
		return core.InputUnavailable
	}
	for _, key := range []string{"backup_at", "restore_test_at"} {
		if state := core.ReportAge(e, key, now, 24*time.Hour); state != core.InputReported {
			return state
		}
	}
	backup, _ := time.Parse(time.RFC3339, e.Details["backup_at"].(string))
	restored, _ := time.Parse(time.RFC3339, e.Details["restore_test_at"].(string))
	if restored.Before(backup) {
		return core.InputInconsistent
	}
	return core.InputReported
}

// handleBackupDestruction handles backup deletion/corruption events.
func (i *Interceptor) handleBackupDestruction(event *core.SecurityEvent) {
	backupType := getStringDetail(event, "backup_type")
	processName := getStringDetail(event, "process_name")
	action := getStringDetail(event, "action")
	target := getStringDetail(event, "target")

	if backupType == "" {
		backupType = "unknown"
	}
	if action == "" {
		action = "destroyed"
	}

	if backupRetention(processName, action, getStringDetail(event, "method")) {
		i.raiseAlert(event, core.SeverityLow,
			"Old Backups Removed",
			fmt.Sprintf("%s removed old backups (%s). Type: %s, Target: %s. Check that newer backups exist.",
				processName, action, backupType, target),
			"backup_retention")
		return
	}

	i.recordRecoverySignal(event, "backup_destroy")

	i.raiseAlert(event, core.SeverityCritical,
		"Backup Destruction Detected [T1490]",
		fmt.Sprintf("Backup %s detected. Type: %s, Target: %s, Process: %s. MITRE ATT&CK T1490: Inhibit System Recovery. Attacker is eliminating recovery options before deploying ransomware.",
			action, backupType, target, processName),
		"backup_destruction")

	i.checkCompoundAttack(event)
}

var retentionWords = regexp.MustCompile(`(?i)(^|[\W_])(prun(e|ed|ing)|expir(e|ed|y|ation)|rotat(e|ed|ion)|retention)([\W_]|$)`)

var onSchedule = regexp.MustCompile(`(?i)^(scheduled?|automatic|policy)([\W_](job|task|run|policy))?$`)

// backupRetention reports a backup program that clears out old copies by its own
// schedule. Commands typed by a person are judged by handleProcessExecution.
func backupRetention(process, action, method string) bool {
	if !retentionWords.MatchString(action) {
		return false
	}
	if process == "" && onSchedule.MatchString(method) {
		return true
	}
	process = strings.ToLower(process[strings.LastIndexAny(process, `/\`)+1:])
	switch strings.TrimSuffix(process, ".exe") {
	case "restic", "borg", "borgmatic", "kopia", "duplicity", "duplicacy", "pgbackrest", "barman", "velero", "rsnapshot", "bacula-dir", "bareos-dir", "proxmox-backup-manager", "veeamagent", "veeam.backup.manager", "backupexec":
		return true
	}
	return false
}

// ordinaryRename reports renames programs do all day: a finished download or
// build output getting its real name, a rotated log, a name with the same ending.
func ordinaryRename(from, to string) bool {
	if from == "" || to == "" {
		return false
	}
	before, after := strings.ToLower(pathExtension(from)), strings.ToLower(pathExtension(to))
	if before == after {
		return true
	}
	switch before {
	case ".tmp", ".temp", ".part", ".partial", ".crdownload", ".download", ".new", ".swp":
		return !isRansomwareExtension(to)
	}
	switch after {
	case ".bak", ".old", ".orig", ".gz", ".xz", ".zst", ".bz2":
		return true
	}
	return len(after) > 1 && len(after) < 5 && strings.Trim(after[1:], "0123456789") == ""
}

func pathExtension(path string) string {
	name := path[strings.LastIndexAny(path, `/\`)+1:]
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		return name[dot:]
	}
	return ""
}

// handleWiperActivity handles disk wipe, MBR overwrite, and partition destruction events.
func (i *Interceptor) handleWiperActivity(event *core.SecurityEvent) {
	wiperType := getStringDetail(event, "wiper_type")
	processName := getStringDetail(event, "process_name")
	target := getStringDetail(event, "target")
	bytesWritten := getIntDetail(event, "bytes_written")
	writeOffset := getIntDetail(event, "offset")

	if wiperType == "" {
		wiperType = event.Type
	}

	// Missing or malformed offsets must not become an asserted boot-sector write.
	offsetValue := event.Details["offset"]
	hasOffset := false
	switch value := offsetValue.(type) {
	case int:
		hasOffset = value >= 0
	case float64:
		hasOffset = value >= 0 && !math.IsInf(value, 0) && value == math.Trunc(value)
	default:
		hasOffset = false
	}
	rawDisk := rawDiskTarget.MatchString(target)
	if event.Type == "disk_write" && (!rawDisk || !hasOffset) {
		return
	}
	if event.Type == "mbr_write" || (event.Type == "disk_write" && rawDisk && hasOffset && writeOffset == 0) {
		i.raiseAlert(event, core.SeverityCritical,
			"MBR/GPT Overwrite Detected [T1561.002]",
			fmt.Sprintf("Boot-sector write reported. Process: %s, Target: %s, Bytes: %d, Offset: %d. MITRE ATT&CK T1561.002: possible Disk Structure Wipe. Verify authorized disk maintenance. Response depends on enforcement policy and mode.",
				processName, target, bytesWritten, writeOffset),
			"mbr_overwrite")
		return
	}

	// Explicit partition telemetry is routed through the ordinary response policy.
	if event.Type == "partition_write" {
		if diskTool.MatchString(processName) && i.preparesDisk(event, target, "") {
			return
		}
		i.raiseAlert(event, core.SeverityCritical,
			"Partition Table Destruction [T1561.002]",
			fmt.Sprintf("Partition table modification reported. Process: %s, Target: %s, Bytes: %d. MITRE ATT&CK T1561.002: possible Disk Structure Wipe. Response depends on enforcement policy and mode.",
				processName, target, bytesWritten),
			"partition_destroy")
		return
	}

	// Check for zero-fill or random-fill wipe patterns
	pattern := getStringDetail(event, "write_pattern")
	if pattern == "" && (wiperType == "zero_fill" || wiperType == "random_fill") {
		pattern = wiperType
	}
	if event.Type == "disk_write" && pattern != "zero_fill" && pattern != "random_fill" {
		return
	}
	i.wiperTracker.RecordEvent(event.SourceIP)
	severity := core.SeverityCritical
	title := "Disk Wipe Activity Detected [T1561.001]"
	desc := fmt.Sprintf("Disk wipe activity detected. Type: %s, Process: %s, Target: %s, Bytes written: %d",
		wiperType, processName, target, bytesWritten)

	if pattern == "zero_fill" {
		desc += ". Write pattern: zero-fill (all 0x00 bytes). MITRE ATT&CK T1561.001: Disk Content Wipe."
	} else if pattern == "random_fill" {
		desc += ". Write pattern: random data overwrite. MITRE ATT&CK T1561.001: Disk Content Wipe."
	} else {
		desc += ". MITRE ATT&CK T1561: Disk Wipe."
	}

	// Track cumulative wipe activity — escalate to active response on rapid wiping
	stats := i.wiperTracker.GetStats(event.SourceIP)
	if stats.EventCount > 3 {
		desc += fmt.Sprintf(" ESCALATION: %d wipe events from this host in %s. Response depends on enforcement policy and mode.",
			stats.EventCount, stats.Duration.String())
		i.raiseAlert(event, severity, title, desc, "wiper_activity")
		return
	}

	i.raiseAlert(event, severity, title, desc, "wiper_activity")
}

// Recovery signals have investigative value, but a relay or an unverified
// network address cannot magically turn two reports into a host identity.
func backupCorrelationKey(event *core.SecurityEvent) (key, label string, ok bool) {
	lane := core.EventMayAffectLocalResponse(event)
	if sensor := event.Sensor; sensor != nil {
		id, host := strings.TrimSpace(sensor.SensorID), strings.TrimSpace(sensor.HostID)
		if id == "" || host == "" || len(id) > 64 || len(host) > 253 {
			return "", "", false
		}
		return fmt.Sprintf("sensor:%t:%q:%q", lane, id, host), host, true
	}
	rawIP := strings.TrimSpace(event.SourceIP)
	if len(rawIP) > 45 { // Maximum length of an unscoped textual IPv6 address.
		return "", "", false
	}
	ip, err := netip.ParseAddr(rawIP)
	if err != nil || ip.Zone() != "" {
		return "", "", false
	}
	ip = ip.Unmap()
	source := strings.TrimSpace(event.Source)
	if ip.IsUnspecified() || len(source) > 256 {
		return "", "", false
	}
	label = ip.String()
	if source != "" {
		label += " via " + source
	}
	return fmt.Sprintf("network:%t:%q:%s", lane, source, ip), label, true
}

func (i *Interceptor) recordRecoverySignal(event *core.SecurityEvent, eventType string) {
	if key, _, ok := backupCorrelationKey(event); ok {
		i.backupTracker.RecordEvent(key, eventType)
	}
}

// checkCompoundAttack correlates recovery operations in the same reported
// origin and authority lane. It remains an investigative lead, not proof
// of ransomware or authority to act on the last event's host or process.
func (i *Interceptor) checkCompoundAttack(event *core.SecurityEvent) {
	key, label, ok := backupCorrelationKey(event)
	if !ok {
		return
	}
	stats := i.backupTracker.GetStats(key)

	// Require two distinct recovery-related signals from the same reported origin.
	if signals := stats.signals(); len(signals) >= 2 {
		observation := *event
		observation.ObservationOnly = true
		i.raiseAlert(&observation, core.SeverityCritical,
			"Correlated Recovery Interference Signals",
			fmt.Sprintf("Received reports for %q within the past 30 minutes: %s. Verify the monitored origin and scheduled maintenance before concluding ransomware or isolating a system.",
				label, strings.Join(signals, ", ")),
			"compound_ransomware_prep")
	}
}

var (
	// Options come before the host or right after it; later ones belong to the command.
	sshTunnel   = regexp.MustCompile(`\bssh(` + sshOption + `)*(\s+[^-\s]\S*(` + sshOption + `)*)?\s+-[46AaCfGgKkMNnqsTtVvXxYy]*[DR]|(?i:\bssh\b.*\bsocks)`)
	machineStop = regexp.MustCompile(`\bvm process kill\b|\bvmsvc/power\.off\b|\bvmsvc/destroy\b`)
	forcedStop  = regexp.MustCompile(`--type[= ](force|hard)\b|-t (force|hard)\b`)
	eachMachine = regexp.MustCompile(`\bxargs\b|\bsystem\(|\bfor\b.*\bdo\b|\bwhile\b.*\bdo\b`)
	ownScript   = regexp.MustCompile(`(^|[\s;&|])\./[^\s/]+\.sh\s`)
	diskProgram = regexp.MustCompile(`(^|[\s;&|])(\./\S+|(/bin/)?(ba)?sh /tmp/\S+|(/var)?/tmp/\S+|/dev/shm/\S+|/vmfs/volumes/\S+/[^/\s.]+)\s.*(/vmfs/volumes|\bvmdk\b)`)
)

const sshOption = `\s+-(?:[46AaCfGgKkMNnqsTtVvXxYy]+|[46AaCfGgKkMNnqsTtVvXxYy]*[BbcEeFIiJLlmOopQSWw]\s*\S+)`

const manyMachines = 5 // virtual machines stopped by command on one host in an hour

// checkHypervisorCommand judges a command typed on a virtual machine host.
// Administrators stop a stuck machine now and then, but not all of them.
func (i *Interceptor) checkHypervisorCommand(event *core.SecurityEvent, line string) bool {
	host := getStringDetail(event, "hostname")
	if host == "" {
		host = event.SourceIP
	}
	switch {
	case diskProgram.MatchString(line) && ownScript.MatchString(line):
		observed := *event
		observed.ObservationOnly = true
		i.raiseAlert(&observed, core.SeverityMedium,
			"Script Works On Virtual Disks",
			fmt.Sprintf("On %s, a script was started on the disks of the virtual machines: %s. Backup scripts do this, and so does ransomware. Check who put the script there.", host, line),
			"esxi_ransomware")
	case diskProgram.MatchString(line):
		i.raiseAlert(event, core.SeverityCritical,
			"Unknown Program Works On Virtual Disks [T1486]",
			fmt.Sprintf("On %s, a program from a temporary folder was started on the disks of the virtual machines: %s. Ransomware for these hosts starts this way.", host, line),
			"esxi_ransomware")
	case machineStop.MatchString(line) && eachMachine.MatchString(line):
		i.raiseAlert(event, core.SeverityCritical,
			"Many Virtual Machines Stopped [T1529]",
			fmt.Sprintf("One command on %s stops every virtual machine in a list. Their disks can only be encrypted while they are off. Check for planned maintenance.", host),
			"vm_power_off")
	case machineStop.MatchString(line):
		if n := i.machineStops.add(host); n == manyMachines {
			i.raiseAlert(event, core.SeverityCritical,
				"Many Virtual Machines Stopped [T1529]",
				fmt.Sprintf("%d virtual machines on %s were stopped by command within an hour. Their disks can only be encrypted while they are off. Check for planned maintenance.", n, host),
				"vm_power_off")
		} else if n == 1 && forcedStop.MatchString(line) {
			i.raiseAlert(event, core.SeverityLow,
				"Virtual Machine Stopped By Force",
				fmt.Sprintf("Someone stopped a virtual machine on %s by force. This is normal for a stuck machine.", host),
				"vm_power_off")
		}
	default:
		return false
	}
	return true
}

// stopCounter counts per host within an hour.
type stopCounter struct {
	mu    sync.Mutex
	hosts map[string]*stopCount
}

type stopCount struct {
	since time.Time
	n     int
}

func (c *stopCounter) add(host string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.hosts) >= 10000 {
		for name, s := range c.hosts {
			if time.Since(s.since) > time.Hour {
				delete(c.hosts, name)
			}
		}
	}
	s := c.hosts[host]
	if s == nil || time.Since(s.since) > time.Hour {
		if len(c.hosts) >= 10000 {
			return 0
		}
		s = &stopCount{since: time.Now()}
		c.hosts[host] = s
	}
	s.n++
	return s.n
}

// handleHypervisorAttack detects ESXi/hypervisor-targeted ransomware activity.
// 2025-2026 threat: Akira, ESXiArgs, and other groups targeting VMware ESXi directly.
// Hypervisor ransomware surged from 3% to 25% of encryption incidents in H2 2025.
// Attackers use SSH tunneling, native esxcli commands, and LotL techniques.
// References: Huntress 2025 report, Sygnia ESXi SSH tunneling research, CrowdStrike ESXi detection.
func (i *Interceptor) handleHypervisorAttack(event *core.SecurityEvent) {
	action := strings.ToLower(getStringDetail(event, "action"))
	vmName := getStringDetail(event, "vm_name")
	datastore := getStringDetail(event, "datastore")
	processName := getStringDetail(event, "process_name")
	typed, _ := core.ScanText(getStringDetail(event, "command_line"), core.ShortText)
	commandLine := strings.ToLower(typed)
	vmCount := getIntDetail(event, "vm_count")

	// VM encryption event (direct VMDK/snapshot encryption)
	if event.Type == "vm_encryption" {
		desc := fmt.Sprintf("Virtual machine encryption detected. VM: %s, Datastore: %s, Process: %s.",
			vmName, datastore, processName)
		if vmCount > 1 {
			desc += fmt.Sprintf(" %d VMs affected — mass VM encryption in progress.", vmCount)
		}
		desc += " MITRE ATT&CK T1486. Hypervisor-level encryption can destroy entire virtualized infrastructure."
		i.raiseAlert(event, core.SeverityCritical,
			"VM Encryption Detected [T1486]",
			desc,
			"vm_encryption")
		return
	}

	// ESXi SSH tunneling (C2 via SSH SOCKS proxy)
	if sshTunnel.MatchString(typed) {
		i.raiseAlert(event, core.SeverityCritical,
			"ESXi SSH Tunneling Detected [T1572]",
			fmt.Sprintf("SSH tunnel established on ESXi host: %s. Attackers use SSH SOCKS tunnels to proxy C2 traffic through ESXi, blending with legitimate admin traffic.",
				commandLine),
			"esxi_ssh_tunnel")
		return
	}

	if unsignedAllowed.MatchString(plainCommand(commandLine)) {
		i.reportUnsigned(event)
		return
	}
	if i.checkHypervisorCommand(event, plainCommand(commandLine)) || i.checkMachineEvent(event, action) {
		return
	}

	// ESXi configuration tampering
	if strings.Contains(action, "config_change") || strings.Contains(action, "firewall_disable") ||
		strings.Contains(action, "syslog_disable") {
		i.raiseAlert(event, core.SeverityHigh,
			"ESXi Configuration Tampering",
			fmt.Sprintf("ESXi configuration modified: %s. Action: %s. Attackers tamper with ESXi configs to disable logging and security controls before encryption.",
				commandLine, action),
			"esxi_config_tamper")
		return
	}

	// VM power-off (pre-encryption step — VMs must be off to encrypt VMDK files)
	if strings.Contains(action, "power_off") || strings.Contains(action, "vm_kill") {
		desc := fmt.Sprintf("VM power-off detected: %s. Process: %s.", vmName, processName)
		if vmCount > 2 {
			desc += fmt.Sprintf(" %d VMs powered off — likely pre-encryption preparation.", vmCount)
		}
		i.raiseAlert(event, core.SeverityHigh,
			"Mass VM Power-Off Detected [T1529]",
			desc,
			"vm_power_off")
		return
	}

	// Snapshot deletion (removing recovery points)
	if strings.Contains(action, "snapshot_delete") || strings.Contains(action, "snapshot_remove") {
		i.raiseAlert(event, core.SeverityHigh,
			"VM Snapshot Deletion Detected [T1490]",
			fmt.Sprintf("VM snapshot deletion: VM=%s, Action=%s. Removing snapshots eliminates recovery options before encryption.",
				vmName, action),
			"vm_snapshot_delete")
	}
}

// handleCredentialHarvesting detects pre-ransomware credential harvesting.
// 2025-2026 threat: ransomware operators increasingly harvest credentials before
// deploying encryption to enable lateral movement and maximize blast radius.
// References: Splunk 2026 ransomware trends, Microsoft Storm-0501 analysis.
func (i *Interceptor) handleCredentialHarvesting(event *core.SecurityEvent) {
	technique := strings.ToLower(getStringDetail(event, "technique"))
	toolName := strings.ToLower(getStringDetail(event, "tool_name"))
	processName := strings.ToLower(getStringDetail(event, "process_name"))
	target := getStringDetail(event, "target")

	// Check specific techniques first (before generic tool matching)

	if i.checkPasswordStore(event) {
		return
	}

	// LSASS memory access
	if technique == "lsass_dump" || technique == "lsass_access" || strings.Contains(strings.ToLower(target), "lsass") {
		if i.antivirusLooked(event, technique) {
			return
		}
		if getStringDetail(event, "installed_program") == "true" {
			// Other makers' virus scanners look there all day, and stopping them
			// would help an attacker.
			if seen := *event; i.told.Add("lsass "+getStringDetail(event, "executable_path"), "x") {
				seen.ObservationOnly = true
				i.raiseAlert(&seen, core.SeverityMedium,
					"Installed Program Reads The Sign-in Service",
					fmt.Sprintf("%s opened the memory of lsass.exe, where passwords are kept. Virus scanners do this. If this is not yours, take the computer off the network. This is reported once an hour. MITRE ATT&CK T1003.001.", getStringDetail(event, "executable_path")),
					"lsass_access")
			}
			return
		}
		i.raiseAlert(event, core.SeverityCritical,
			"LSASS Memory Access Detected [T1003.001]",
			fmt.Sprintf("LSASS process memory accessed by %s. Technique: %s. MITRE ATT&CK T1003.001: LSASS Memory. Credential theft enables lateral movement for ransomware deployment.",
				processName, technique),
			"lsass_access")
		return
	}

	// NTLM hash extraction
	if technique == "ntlm_dump" || technique == "sam_dump" || technique == "ntds_dump" {
		i.raiseAlert(event, core.SeverityCritical,
			"NTLM/SAM Hash Extraction [T1003.002]",
			fmt.Sprintf("Credential hash extraction detected. Technique: %s, Process: %s, Target: %s. MITRE ATT&CK T1003.002/003. Extracted hashes enable pass-the-hash attacks for ransomware propagation.",
				technique, processName, target),
			"ntlm_hash_extraction")
		return
	}

	// Kerberos ticket theft
	if technique == "kerberoasting" || technique == "ticket_dump" || technique == "golden_ticket" {
		i.raiseAlert(event, core.SeverityCritical,
			"Kerberos Credential Theft [T1558]",
			fmt.Sprintf("Kerberos credential theft detected. Technique: %s, Process: %s. MITRE ATT&CK T1558. Kerberos tickets enable domain-wide ransomware deployment.",
				technique, processName),
			"kerberos_theft")
		return
	}

	// Known credential dumping tools
	knownTools := []struct {
		name string
		desc string
	}{
		{"mimikatz", "Mimikatz credential dumper"},
		{"lazagne", "LaZagne credential recovery"},
		{"secretsdump", "Impacket secretsdump"},
		{"pypykatz", "Python Mimikatz implementation"},
		{"nanodump", "Nanodump LSASS dumper"},
		{"procdump", "ProcDump (potential LSASS dump)"},
		{"comsvcs.dll", "LSASS dump via comsvcs.dll"},
	}

	for _, kt := range knownTools {
		if strings.Contains(toolName, kt.name) || strings.Contains(processName, kt.name) {
			i.raiseAlert(event, core.SeverityCritical,
				"Credential Dumping Tool Detected [T1003]",
				fmt.Sprintf("Credential dumping tool detected: %s. Process: %s, Target: %s. MITRE ATT&CK T1003: OS Credential Dumping. This is a common pre-ransomware lateral movement technique.",
					kt.desc, processName, target),
				"credential_dump")
			return
		}
	}

	// Generic credential access
	if technique != "" || toolName != "" {
		i.raiseAlert(event, core.SeverityHigh,
			"Pre-Ransomware Credential Access [T1003]",
			fmt.Sprintf("Credential access detected. Technique: %s, Tool: %s, Process: %s, Target: %s. Credential harvesting often precedes ransomware deployment.",
				technique, toolName, processName, target),
			"credential_access")
	}
}

func (i *Interceptor) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	switch alertType {
	case "ransomware_extension", "intermittent_encryption", "mass_encryption", "rapid_rename", "shadow_copy_delete", "backup_destruction":
		if host := realHost(event); host != "" { // a collector speaks for many computers
			i.notes.sign(host)
		}
	}
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID

	if i.bus != nil {
		_ = i.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent, title, description)
	alert.EventIDs = append(alert.EventIDs, event.ID)
	alert.Metadata["original_event_id"] = event.ID
	processHost := getStringDetail(event, "hostname")
	if processHost == "" {
		processHost = event.SourceIP
	}
	if processHost == "" {
		processHost = getStringDetail(event, "host_id")
	}
	if processHost != "" {
		alert.Metadata["process_host"] = processHost
	}
	if alertType != "data_exfiltration" && alertType != "compound_ransomware_prep" {
		if name := getStringDetail(event, "process_name"); name != "" {
			alert.Metadata["process_name"] = name
		}
		if pid := processID(event); pid != "" {
			alert.Metadata["process_id"] = pid
		}
	}
	if path := getStringDetail(event, "path"); path != "" {
		// This may be victim data or a raw disk, not a malicious artifact.
		alert.Metadata["affected_path"] = path
	}
	alert.Mitigations = getRansomwareMitigations(alertType)
	if i.pipeline != nil {
		i.pipeline.Process(alert)
	}
}

// getRansomwareMitigations returns context-specific mitigations based on alert type.
func getRansomwareMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	base := []string{
		"Immediately isolate the affected system from the network",
		"Preserve forensic evidence for investigation",
	}

	switch alertType {
	case "disk_prepared":
		return []string{
			"Ask who set up the disk, and check that it was empty",
		}
	case "disk_keys_removed":
		return []string{
			"Do not restart the computers. After a restart nobody can open the disks without the new password",
			"Stop the account and the script that removed the keys",
			"Save new rescue keys on every computer that is still switched on",
			"Check when the rescue keys were last stored in the directory",
		}
	case "vm_disk_attached":
		return []string{
			"Detach the disk, and keep the machine it was attached to for the investigation",
			"If it belongs to a domain controller, change the krbtgt password twice and all administrator passwords",
			"Allow fewer accounts to change machines on the management server",
			"Encrypt the disks of domain controllers",
		}
	case "compound_ransomware_prep":
		return []string{
			"Verify the source identity and check the approved maintenance schedule",
			"Confirm recovery-point integrity from an independent source",
			"Escalate corroborated findings to incident response before taking host action",
		}
	case "shadow_copy_delete", "backup_destruction":
		return append(base,
			"Verify offline/air-gapped backup integrity immediately",
			"Block the responsible process and user account",
			"Check for lateral movement to other systems",
			"Ransomware deployment is likely imminent — escalate to incident response",
			"Do NOT restart the system — it may trigger encryption payload",
		)
	case "wiper_activity", "mbr_overwrite", "partition_destroy":
		return append(base,
			"This is a DESTRUCTIVE attack — data recovery may not be possible",
			"Power off affected systems to prevent further destruction",
			"Do NOT attempt to reboot — MBR/partition may be destroyed",
			"Engage disk forensics team for potential data recovery",
			"Check for wiper propagation to other networked systems",
		)
	case "service_stop":
		return append(base,
			"Restart critical services if safe to do so",
			"Monitor for subsequent encryption activity",
			"Verify backup service availability",
		)
	case "data_exfiltration":
		return append(base,
			"Block outbound connections from the affected host",
			"Identify what data was transferred and to where",
			"This may indicate double-extortion ransomware (encrypt + leak)",
		)
	// 2025-2026: intermittent/partial encryption
	case "intermittent_encryption":
		return append(base,
			"Intermittent encryption evades entropy-based detection — do not rely solely on entropy monitoring",
			"Terminate the encrypting process immediately",
			"Check file headers for corruption even if entropy appears normal",
			"Restore affected files from immutable backups",
		)
	// 2025-2026: ESXi/hypervisor ransomware
	case "esxi_ransomware", "vm_encryption", "esxi_ssh_tunnel", "esxi_config_tamper", "vm_power_off", "vm_snapshot_delete":
		return append(base,
			"Disable SSH on ESXi hosts when not in active maintenance",
			"Enable ESXi lockdown mode to restrict management access",
			"Stream ESXi logs to external SIEM — attackers tamper with local logs",
			"Maintain offline backups of VM configurations and VMDK files",
			"Restrict ESXi management to dedicated jump hosts with MFA",
		)
	// 2025-2026: Linux ransomware
	case "linux_ransomware":
		return append(base,
			"Audit /tmp and world-writable directories for suspicious binaries",
			"Implement application allowlisting on Linux servers",
			"Monitor for unusual file enumeration patterns (find commands targeting VM files)",
		)
	// 2025-2026: pre-ransomware credential harvesting
	case "credential_dump", "lsass_access", "ntlm_hash_extraction", "kerberos_theft", "credential_access":
		return append(base,
			"Enable Credential Guard and VBS key isolation on Windows endpoints",
			"Rotate all potentially compromised credentials immediately",
			"Check for lateral movement — credential theft precedes ransomware deployment",
			"Implement LSASS protection (RunAsPPL) on all Windows systems",
			"Monitor for pass-the-hash and pass-the-ticket activity",
		)
	default:
		return append(base,
			"Identify and terminate the malicious process",
			"Verify backup integrity before attempting restoration",
			"Do not pay the ransom — it does not guarantee data recovery",
		)
	}
}

// ---------------------------------------------------------------------------
// WiperTracker monitors disk wipe activity patterns.
// ---------------------------------------------------------------------------

type WiperTracker struct {
	mu      sync.RWMutex
	records map[string]*wiperRecord // sourceIP -> record
}

type wiperRecord struct {
	events    int
	firstSeen time.Time
	lastSeen  time.Time
}

type WiperStats struct {
	EventCount int
	Duration   time.Duration
}

func NewWiperTracker() *WiperTracker {
	return &WiperTracker{
		records: make(map[string]*wiperRecord),
	}
}

func (wt *WiperTracker) RecordEvent(sourceIP string) {
	wt.mu.Lock()
	defer wt.mu.Unlock()

	now := time.Now()
	rec, exists := wt.records[sourceIP]
	if !exists {
		if len(wt.records) >= 10000 {
			return // the cleanup makes room
		}
		rec = &wiperRecord{
			firstSeen: now,
		}
		wt.records[sourceIP] = rec
	}

	rec.events++
	rec.lastSeen = now
}

func (wt *WiperTracker) GetStats(sourceIP string) WiperStats {
	wt.mu.RLock()
	defer wt.mu.RUnlock()

	rec, exists := wt.records[sourceIP]
	if !exists {
		return WiperStats{}
	}
	return WiperStats{
		EventCount: rec.events,
		Duration:   rec.lastSeen.Sub(rec.firstSeen),
	}
}

func (wt *WiperTracker) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			wt.mu.Lock()
			cutoff := time.Now().Add(-1 * time.Hour)
			for ip, rec := range wt.records {
				if rec.lastSeen.Before(cutoff) {
					delete(wt.records, ip)
				}
			}
			wt.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// BackupDestructionTracker monitors backup/VSS/service-stop compound attacks.
// ---------------------------------------------------------------------------

type BackupDestructionTracker struct {
	mu      sync.RWMutex
	records *lru.Cache[string, *backupDestructionRecord]
}

const backupCorrelationWindow = 30 * time.Minute

type backupDestructionRecord struct {
	latest   [3]time.Time
	lastSeen time.Time
}

type BackupDestructionStats struct {
	ShadowCopyChange    bool
	BackupOperation     bool
	CriticalServiceStop bool
	Duration            time.Duration
}

func (s BackupDestructionStats) signals() []string {
	var signals []string
	if s.ShadowCopyChange {
		signals = append(signals, "shadow-copy change (T1490)")
	}
	if s.BackupOperation {
		signals = append(signals, "backup operation (T1490)")
	}
	if s.CriticalServiceStop {
		signals = append(signals, "critical service stop (T1489)")
	}
	return signals
}

func NewBackupDestructionTracker() *BackupDestructionTracker {
	records, _ := lru.New[string, *backupDestructionRecord](4096)
	return &BackupDestructionTracker{records: records}
}

func (bt *BackupDestructionTracker) RecordEvent(key, eventType string) {
	bt.recordAt(key, eventType, time.Now())
}

func (bt *BackupDestructionTracker) recordAt(key, eventType string, now time.Time) {
	var kind int
	switch eventType {
	case "vss_delete":
		kind = 0
	case "backup_destroy":
		kind = 1
	case "service_stop":
		kind = 2
	default:
		return
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	rec, exists := bt.records.Get(key)
	if !exists {
		rec = &backupDestructionRecord{}
		bt.records.Add(key, rec)
	}
	if now.After(rec.latest[kind]) {
		rec.latest[kind] = now
	}
	if now.After(rec.lastSeen) {
		rec.lastSeen = now
	}
}

func (bt *BackupDestructionTracker) GetStats(key string) BackupDestructionStats {
	return bt.statsAt(key, time.Now())
}

func (bt *BackupDestructionTracker) statsAt(key string, now time.Time) BackupDestructionStats {
	bt.mu.RLock()
	defer bt.mu.RUnlock()
	rec, exists := bt.records.Peek(key)
	if !exists {
		return BackupDestructionStats{}
	}
	var active [3]bool
	var first, last time.Time
	for i, stamp := range rec.latest {
		if stamp.IsZero() || stamp.After(now) || now.Sub(stamp) > backupCorrelationWindow {
			continue
		}
		active[i] = true
		if first.IsZero() || stamp.Before(first) {
			first = stamp
		}
		if stamp.After(last) {
			last = stamp
		}
	}
	return BackupDestructionStats{
		ShadowCopyChange: active[0], BackupOperation: active[1], CriticalServiceStop: active[2],
		Duration: last.Sub(first),
	}
}

func (bt *BackupDestructionTracker) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			bt.mu.Lock()
			cutoff := time.Now().Add(-backupCorrelationWindow)
			for _, key := range bt.records.Keys() {
				if rec, ok := bt.records.Peek(key); ok && rec.lastSeen.Before(cutoff) {
					bt.records.Remove(key)
				}
			}
			bt.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// FileActivityTracker monitors file modification patterns for ransomware behavior.
// ---------------------------------------------------------------------------

type FileActivityTracker struct {
	mu                  sync.RWMutex
	processActivity     map[string]*processFileActivity
	encryptionThreshold int
}

type processFileActivity struct {
	modifiedFiles map[string]float64
	renamedFiles  map[string]bool
	transitions   map[string]bool
	totalEntropy  float64
	entropyCount  int
	firstSeen     time.Time
	lastSeen      time.Time
}

type ActivityResult struct {
	MassEncryption        bool
	HighEntropy           bool
	RapidRename           bool
	FileCount             int
	RenameCount           int
	AvgEntropy            float64
	Duration              time.Duration
	EncryptionTransitions int
}

func NewFileActivityTracker(threshold int) *FileActivityTracker {
	if threshold <= 0 {
		threshold = 5
	}
	return &FileActivityTracker{
		processActivity:     make(map[string]*processFileActivity),
		encryptionThreshold: threshold,
	}
}

func (ft *FileActivityTracker) RecordModification(process, path string, entropy float64) ActivityResult {
	return ft.recordActivity(process, path, entropy, isRansomwareExtension(path), false)
}

func (ft *FileActivityTracker) recordActivity(process, path string, entropy float64, renamed, transitioned bool) ActivityResult {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	result := ActivityResult{}
	if process == "" || path == "" {
		return result
	}
	now := time.Now()

	activity, exists := ft.processActivity[process]
	if !exists || now.Sub(activity.firstSeen) >= 5*time.Minute {
		activity = &processFileActivity{
			modifiedFiles: make(map[string]float64),
			renamedFiles:  make(map[string]bool),
			transitions:   make(map[string]bool),
			firstSeen:     now,
		}
		ft.processActivity[process] = activity
	}

	activity.lastSeen = now

	// Keep one current entropy sample per distinct file, not one vote per write.
	if previous, ok := activity.modifiedFiles[path]; ok && previous > 0 {
		activity.totalEntropy -= previous
		activity.entropyCount--
	}
	if math.IsNaN(entropy) || math.IsInf(entropy, 0) || entropy < 0 || entropy > 8 {
		entropy = 0
	}
	activity.modifiedFiles[path] = entropy
	if entropy > 7 && transitioned {
		activity.transitions[path] = true
	} else {
		delete(activity.transitions, path)
	}
	if entropy > 0 {
		activity.totalEntropy += entropy
		activity.entropyCount++
	}

	result.FileCount = len(activity.modifiedFiles)
	result.EncryptionTransitions = len(activity.transitions)
	result.Duration = now.Sub(activity.firstSeen)

	if activity.entropyCount > 0 {
		result.AvgEntropy = activity.totalEntropy / float64(activity.entropyCount)
	}

	// High entropy indicates encryption (random data has entropy ~8.0)
	if entropy > 7.5 {
		result.HighEntropy = true
	}

	// Mass encryption: many files modified with high average entropy
	if activity.entropyCount >= ft.encryptionThreshold && result.AvgEntropy > 7.0 {
		result.MassEncryption = true
	}

	// Rapid rename detection
	if renamed {
		activity.renamedFiles[path] = true
	}
	result.RenameCount = len(activity.renamedFiles)
	if result.RenameCount > 5 && result.Duration < 2*time.Minute {
		result.RapidRename = true
	}

	return result
}

func (ft *FileActivityTracker) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ft.mu.Lock()
			cutoff := time.Now().Add(-30 * time.Minute)
			for proc, activity := range ft.processActivity {
				if activity.lastSeen.Before(cutoff) {
					delete(ft.processActivity, proc)
				}
			}
			ft.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// ExfilTracker monitors data egress for exfiltration detection.
// ---------------------------------------------------------------------------

type ExfilTracker struct {
	mu        sync.RWMutex
	records   *lru.Cache[string, *exfilRecord] // sourceIP -> record
	threshold int64
}

type exfilRecord struct {
	totalBytes            int64
	destinations          map[string]bool
	destinationsTruncated bool
	firstSeen             time.Time
	lastSeen              time.Time
	reported              int
}

type ExfilStats struct {
	TotalBytes            int64
	UniqueDestinations    int
	DestinationsTruncated bool
	CapacityEvicted       bool
	first                 bool // this record passed a limit that was not reported yet
}

func NewExfilTracker(thresholdBytes int64) *ExfilTracker {
	records, _ := lru.New[string, *exfilRecord](4096)
	return &ExfilTracker{
		records:   records,
		threshold: thresholdBytes,
	}
}

func (et *ExfilTracker) Record(sourceIP, destIP string, bytes int64) bool {
	exceeded, _ := et.record(sourceIP, destIP, bytes)
	return exceeded
}

func (et *ExfilTracker) record(sourceIP, destIP string, bytes int64) (bool, ExfilStats) {
	et.mu.Lock()
	defer et.mu.Unlock()
	if sourceIP == "" || bytes <= 0 {
		return false, ExfilStats{}
	}

	now := time.Now()
	rec, exists := et.records.Get(sourceIP)
	evicted := false
	if !exists || now.Sub(rec.firstSeen) > time.Hour {
		rec = &exfilRecord{
			destinations: make(map[string]bool),
			firstSeen:    now,
		}
		evicted = et.records.Add(sourceIP, rec)
	}

	if bytes > math.MaxInt64-rec.totalBytes {
		rec.totalBytes = math.MaxInt64
	} else {
		rec.totalBytes += bytes
	}
	rec.lastSeen = now
	if destIP != "" {
		if len(rec.destinations) < 256 || rec.destinations[destIP] {
			rec.destinations[destIP] = true
		} else {
			rec.destinationsTruncated = true
		}
	}

	// One report when the limit is passed and one at ten times the limit.
	first := false
	for level := 1; level <= 2; level++ {
		if rec.reported < level && (level == 1 && rec.totalBytes > et.threshold || level == 2 && rec.totalBytes/10 > et.threshold) {
			rec.reported, first = level, true
		}
	}
	return rec.totalBytes > et.threshold, ExfilStats{first: first, TotalBytes: rec.totalBytes, UniqueDestinations: len(rec.destinations), DestinationsTruncated: rec.destinationsTruncated, CapacityEvicted: evicted}
}

func (et *ExfilTracker) GetStats(sourceIP string) ExfilStats {
	et.mu.RLock()
	defer et.mu.RUnlock()

	rec, exists := et.records.Peek(sourceIP)
	if !exists {
		return ExfilStats{}
	}
	return ExfilStats{
		TotalBytes:            rec.totalBytes,
		UniqueDestinations:    len(rec.destinations),
		DestinationsTruncated: rec.destinationsTruncated,
	}
}

func (et *ExfilTracker) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			et.mu.Lock()
			cutoff := time.Now().Add(-2 * time.Hour)
			for _, ip := range et.records.Keys() {
				rec, _ := et.records.Peek(ip)
				if rec.lastSeen.Before(cutoff) {
					et.records.Remove(ip)
				}
			}
			et.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func isRansomwareExtension(path string) bool {
	ransomExts := []string{
		".encrypted", ".locked", ".crypto", ".crypt",
		".locky", ".cerber", ".zepto", ".thor",
		".aesir", ".zzzzz", ".micro", ".enc",
		".crypted", ".crinf", ".r5a", ".xrtn",
		".xtbl", ".crypt1", ".da_vinci_code",
		".magic", ".SUPERCRYPT", ".CTBL", ".CTB2",
		".wncry", ".wcry", ".wncryt", ".WNCRYPT",
		".petya", ".notpetya", ".gandcrab",
		".ryuk", ".sodinokibi", ".revil",
		".conti", ".lockbit", ".blackcat",
		".alphv", ".hive", ".royal",
		".play", ".blackbasta", ".akira",
		".rhysida", ".medusa", ".bianlian",
	}
	pathLower := strings.ToLower(path)
	for _, ext := range ransomExts {
		if strings.HasSuffix(pathLower, strings.ToLower(ext)) {
			return true
		}
	}
	return false
}

func isRansomNote(path string) bool {
	notePatterns := []string{
		"readme", "how_to_decrypt", "how_to_recover", "how_to_restore",
		"decrypt_instructions", "ransom", "restore_files",
		"your_files", "attention", "warning",
		"recovery_key", "decrypt_your_files",
		"!readme!", "help_decrypt", "read_me",
		"_readme_", "how_to_back", "restore_data",
		"recover_your_files", "files_encrypted",
		"important_read_me", "decrypt_info",
	}
	path = fileName(path)
	pathLower := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(path))
	for _, pattern := range notePatterns {
		if strings.Contains(pathLower, pattern) {
			ext := strings.ToLower(pathAfterLastDot(path))
			if ext == "txt" || ext == "html" || ext == "hta" || ext == "" {
				return true
			}
		}
	}
	return false
}

func pathAfterLastDot(s string) string {
	idx := strings.LastIndex(s, ".")
	if idx < 0 {
		return ""
	}
	return s[idx+1:]
}

// ShannonEntropy calculates the Shannon entropy of a byte slice.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for _, b := range data {
		freq[b]++
	}
	length := float64(len(data))
	entropy := 0.0
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

// processID preserves valid numeric or string collector PIDs for response executors.
func processID(event *core.SecurityEvent) string {
	value := event.Details["process_id"]
	if value == nil {
		value = event.Details["pid"]
	}
	var pid int64
	switch v := value.(type) {
	case string:
		parsed, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return ""
		}
		pid = parsed
	case int:
		pid = int64(v)
	case int64:
		pid = v
	case json.Number:
		parsed, ok := core.ParseProcessIDNumber(v)
		if !ok {
			return ""
		}
		return parsed
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) || v > math.MaxInt32 {
			return ""
		}
		pid = int64(v)
	}
	if pid <= 0 || pid > math.MaxInt32 {
		return ""
	}
	return strconv.FormatInt(pid, 10)
}

func getIntDetail(event *core.SecurityEvent, key string) int {
	return core.DetailInt(event, key)
}

func getFloatDetail(event *core.SecurityEvent, key string) float64 {
	return core.DetailFloat(event, key)
}

func getIntSetting(settings map[string]interface{}, key string, defaultVal int) int {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case int:
			return v
		case float64:
			return int(v)
		}
	}
	return defaultVal
}

type commandPattern struct{ pattern, desc string }

// clang-format C:\main.cpp and dotnet format C:\app.sln only change source text.
var formatDisk = regexp.MustCompile(`(^|[\s\\/&|;(])format(\.com)?\s+([a-z]:)([\s&|;)]|$)`)

// Overwriting one ordinary file is how backup scripts remove temporary secrets.
var shredTarget = regexp.MustCompile(`\bshred\s.*(/dev/|\*|/var/log|/\s*$)|(find|xargs)\b.*\bshred\s`)

// in reports whether the plain command line uses this command.
func (p commandPattern) in(line string) bool {
	switch p.pattern {
	case "vssadmin resize shadowstorage":
		return tinyShadowStorage.MatchString(line)
	case "win32_shadowcopy": // listing them is harmless
		return strings.Contains(line, p.pattern) && shadowRemoval.MatchString(line)
	case snapshotDestroy:
		return snapshotRemoval.MatchString(line)
	case rawDisk:
		return rawDiskWrite.MatchString(line)
	case "format c:", "format d:":
		m := formatDisk.FindStringSubmatchIndex(line)
		return m != nil && line[m[6]:m[7]] == p.pattern[len("format "):] &&
			!strings.HasSuffix(line[:m[3]], "dotnet ")
	case "shred -":
		return shredTarget.MatchString(line)
	case "dd if=/dev/zero", "dd if=/dev/urandom": // the operands come in any order
		return ddCommand.MatchString(line) && strings.Contains(line, p.pattern[len("dd "):]) && writesToDisk(line)
	}
	return strings.Contains(line, p.pattern)
}

// Windows drops all restore points when their space becomes too small. The
// smallest size it takes is about 300 MB; attackers use a little more.
var tinyShadowStorage = regexp.MustCompile(`vssadmin resize shadowstorage\b.*/maxsize=(\d+(b|kb)?|\d{1,3}mb|[1-2]gb|[0-2]%)(\s|$)`)

var shadowRemoval = regexp.MustCompile(`delete|remove`)

var ddCommand = regexp.MustCompile(`(^|[\s/&|;(])dd\s`)

var vssPatterns = []commandPattern{
	{"vssadmin delete shadows", "vssadmin shadow copy deletion"},
	{"vssadmin resize shadowstorage", "vssadmin shadow storage resize (to zero)"},
	{"wmic shadowcopy delete", "WMI shadow copy deletion"},
	{"get-wmiobject win32_shadowcopy | foreach-object {$_.delete()}", "PowerShell WMI shadow copy deletion"},
	{"win32_shadowcopy", "WMI shadow copy manipulation"},
	{"delete shadows /all", "shadow copy bulk deletion"},
	{"delete shadows /quiet", "silent shadow copy deletion"},
}

var backupPatterns = []commandPattern{
	{"wbadmin delete catalog", "Windows backup catalog deletion"},
	{"wbadmin delete systemstatebackup", "system state backup deletion"},
	{"bcdedit /set {default} recoveryenabled no", "Windows recovery disabled via bcdedit"},
	{"bcdedit /set {default} bootstatuspolicy ignoreallfailures", "boot failure recovery disabled"},
	{"bcdedit /set safeboot", "safe boot configuration tampering"},
	{"reagentc /disable", "Windows Recovery Environment disabled"},
	{"delete catalog -quiet", "quiet backup catalog deletion"},
	{snapshotDestroy, "file system snapshots removed (Linux)"},
}

const snapshotDestroy = "zfs destroy"

var (
	snapshotRemoval  = regexp.MustCompile(`\bzfs\s+destroy\s.*@|\bzfs\s+destroy\s+(-\S+\s+)*-\w*r|\bbtrfs\s+subvolume\s+delete\s.*snapshot`)
	snapshotPrograms = regexp.MustCompile(`(?i)(sanoid|syncoid|zfs-auto-sna|zfsnap|zrepl|znapzend|snapper|timeshift|btrbk|pyznap)`)
	rawDiskWrite     = regexp.MustCompile(`(\bof=|>\s*)\\\\\.\\physicaldrive`)
)

const rawDisk = `\\.\physicaldrive`

var wiperPatterns = []commandPattern{
	{"format c:", "disk format command"},
	{"format d:", "disk format command"},
	{"cipher /w:", "disk overwrite via cipher"},
	{"sdelete", "secure deletion tool"},
	{"dd if=/dev/zero", "zero-fill disk wipe (Linux)"},
	{"dd if=/dev/urandom", "random overwrite disk wipe (Linux)"},
	{"shred -", "file shredding (Linux)"},
	{"wipefs", "filesystem signature wipe (Linux)"},
	{"mkfs.", "filesystem reformat (Linux)"},
	{rawDisk, "raw physical drive overwritten (Windows)"},
}

var esxiPatterns = []commandPattern{
	{"esxcli vm process kill", "ESXi VM process kill (pre-encryption)"},
	{"esxcli vm process list", "ESXi VM enumeration (reconnaissance)"},
	{"vim-cmd vmsvc/power.off", "ESXi VM power off via vim-cmd"},
	{"vim-cmd vmsvc/getallvms", "ESXi VM enumeration via vim-cmd"},
	{"esxcli storage filesystem list", "ESXi datastore enumeration"},
	{"esxcli system syslog config set", "ESXi syslog tampering (anti-forensics)"},
	{"esxcli network firewall set --enabled false", "ESXi firewall disabled"},
	{"/sbin/esxcli", "ESXi CLI tool execution"},
	{"openssl enc -aes", "OpenSSL encryption (Linux ransomware)"},
	{"chmod +x /tmp/encrypt", "Encryption binary staging in /tmp"},
}

var linuxRansomPatterns = []commandPattern{
	{"find / -name *.vmdk", "VMDK file enumeration (VM disk targeting)"},
	{"find / -name *.vmsn", "VM snapshot file enumeration"},
	{"find / -name *.vmem", "VM memory file enumeration"},
	{"chmod 777 /tmp/", "Permissive /tmp staging (ransomware deployment)"},
	{"nohup ./encrypt", "Background encryption process launch"},
	{"systemctl stop firewalld", "Linux firewall disabled"},
	{"iptables -f", "Linux iptables flushed"},
}

var serviceStopPatterns = []string{
	"net stop vss", "net stop sql", "net stop exchange",
	"net stop backup", "net stop veeam", "net stop sophos",
	"net stop mssql", "net stop mysql", "net stop oracle",
	"sc config vss start= disabled", "sc stop vss",
	"taskkill /f /im sqlservr", "taskkill /f /im oracle",
	"taskkill /f /im veeam", "taskkill /f /im backup",
}

var deviceTarget = regexp.MustCompile(`\bof=(/[^\s'"]+)`)

// writesToDisk reports whether a copy command targets a device that can hold
// data. Device names are open-ended, so only the harmless ones are listed.
func writesToDisk(line string) bool {
	for _, m := range deviceTarget.FindAllStringSubmatch(line, -1) {
		target, device := strings.CutPrefix(path.Clean(m[1]), "/dev/")
		if !device {
			continue
		}
		name, _, _ := strings.Cut(target, "/")
		switch name {
		case "null", "zero", "full", "shm", "stdout", "stderr", "fd", "pts":
		default:
			if !strings.HasPrefix(name, "tty") {
				return true
			}
		}
	}
	return false
}

// MatchedCommand names the known recovery, wipe or service command in a command
// line, or returns "". The answer comes from this module's own lists, so it can
// be shared where the command line itself must not be.
func MatchedCommand(commandLine string) string {
	line := plainCommand(commandLine)
	for _, p := range slices.Concat(vssPatterns, backupPatterns, wiperPatterns, esxiPatterns, linuxRansomPatterns) {
		switch {
		case p.pattern == "openssl enc -aes" || !p.in(line): // backup scripts encrypt files too
		case strings.HasPrefix(p.pattern, "dd "):
			return p.pattern + " of=/dev/disk"
		case p.pattern == "shred -":
			return p.pattern + "u /dev/disk"
		case p.pattern == snapshotDestroy:
			return p.pattern + " -r pool@snapshot"
		case p.pattern == rawDisk:
			return "dd of=" + p.pattern
		default:
			return p.pattern
		}
	}
	for _, p := range serviceStopPatterns {
		if strings.Contains(line, p) {
			return p
		}
	}
	return ""
}

var exeSuffix = regexp.MustCompile(`\.exe\b`)

// plainCommand lets one pattern match every ordinary way to write a command:
// "C:\Windows\System32\vssadmin.exe"  Delete Shadows -> ...vssadmin delete shadows
func plainCommand(line string) string {
	line = strings.ReplaceAll(strings.ToLower(line), `"`, "")
	return strings.Join(strings.Fields(exeSuffix.ReplaceAllString(line, "")), " ")
}
