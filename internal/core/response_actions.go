package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// shellUnsafe matches characters that could be used for shell injection.
var shellUnsafe = regexp.MustCompile(`[;&|$` + "`" + `\\'"(){}<>\n\r!#~]`)

// sanitizeShellArg strips shell metacharacters from a string before it is
// interpolated into a command template. This prevents attacker-controlled
// alert fields (e.g., title, source_ip) from injecting arbitrary commands.
// Also strips null bytes and limits length to prevent abuse.
func sanitizeShellArg(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = shellUnsafe.ReplaceAllString(s, "_")
	if len(s) > 256 {
		s = strings.ToValidUTF8(s[:256], "")
	}
	return strings.TrimLeft(s, "-") // a value must never read as an option
}

// validateWebhookURL checks that a webhook URL is a valid HTTPS (or HTTP for
// local dev) endpoint. Returns an error if the URL is empty, unparseable,
// uses a dangerous scheme, or points to a private/loopback address (SSRF).
func validateWebhookURL(rawURL string) error {
	if rawURL == "" {
		return fmt.Errorf("webhook URL is empty — configure the 'url' param in your enforcement policy")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid webhook URL %q: %w", rawURL, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("webhook URL must use http or https scheme, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("webhook URL has no host: %q", rawURL)
	}
	// Block private/loopback addresses to prevent SSRF
	host := u.Hostname()
	if isPrivateHost(host) {
		return fmt.Errorf("webhook URL must not point to private or loopback addresses: %q", host)
	}
	return nil
}

// isPrivateHost returns true if the host is a loopback, private, or link-local address.
func isPrivateHost(host string) bool {
	lower := strings.ToLower(host)
	if lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || strings.HasSuffix(lower, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false // hostname — can't check statically, but DNS rebinding is a separate concern
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// validateIPAddress checks that a string is a valid IPv4 or IPv6 address
// and is not a reserved/broadcast/multicast address that should never be blocked.
func validateIPAddress(ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	if parsed.IsUnspecified() {
		return fmt.Errorf("cannot target unspecified address: %q", ip)
	}
	if parsed.IsMulticast() {
		return fmt.Errorf("cannot target multicast address: %q", ip)
	}
	if parsed.IsLoopback() {
		return fmt.Errorf("cannot target loopback address: %q", ip)
	}
	// Block broadcast 255.255.255.255
	if parsed.Equal(net.IPv4bcast) {
		return fmt.Errorf("cannot target broadcast address: %q", ip)
	}
	return nil
}

// safeProcessName matches only safe process name characters (alphanumeric, dots, dashes, underscores).
var safeProcessName = regexp.MustCompile(`^[a-zA-Z0-9._\-]+$`)

// validateProcessName checks that a process name contains only safe characters.
func validateProcessName(name string) error {
	if !safeProcessName.MatchString(name) {
		return fmt.Errorf("invalid process name (must be alphanumeric/dots/dashes/underscores): %q", name)
	}
	return nil
}

// validatePID checks that a process ID is a positive integer.
func validatePID(pid string) error {
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 0 {
		return fmt.Errorf("invalid process ID (must be a positive integer): %q", pid)
	}
	return nil
}

// ---------------------------------------------------------------------------
// BlockIPExecutor — adds IP to system firewall deny rules
// ---------------------------------------------------------------------------

// BlockIPExecutor is ready to use as a zero value: it uses this host's firewall and keeps expiry in
// memory. The response engine attaches a ledger so expiry survives a restart.
type BlockIPExecutor struct {
	once   sync.Once
	ledger *blockLedger
	goos   string        // empty means this host
	run    commandRunner // nil means exec
}

type commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// commandOutputLimit is far more than any record keeps of a command's output.
const commandOutputLimit = 64 << 10

// The buffer is not embedded: io.Copy would use its ReadFrom and pass the limit.
type cappedOutput struct{ buf bytes.Buffer }

func (c *cappedOutput) Write(p []byte) (int, error) {
	if room := commandOutputLimit - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return finish(exec.CommandContext(ctx, name, args...))
}

// finish runs a command and returns soon after it ends or its time is up, even
// if it left a child behind that still holds the output open.
func finish(cmd *exec.Cmd) ([]byte, error) {
	var out cappedOutput
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) { // the command itself ended well
		err = nil
	}
	return out.buf.Bytes(), err
}

const pfTable = "1sec_blocked"

func windowsBlockRule(ip string) string {
	return fmt.Sprintf("1SEC-Block-%s", strings.ReplaceAll(ip, ".", "-"))
}

// iptablesFor picks the tool for the address family; iptables refuses IPv6.
func iptablesFor(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		return "ip6tables"
	}
	return "iptables"
}

// iptables runs one command about the deny rule of ip in a chain. INPUT is the
// traffic to this computer, FORWARD the traffic to containers on it. Without -w it fails at
// once if another program, such as Docker, is changing the firewall.
func iptables(ctx context.Context, run commandRunner, verb, chain, ip string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second) // ends the wait
	defer cancel()
	return run(ctx, iptablesFor(ip), verb, chain, "-s", ip, "-j", "DROP", "-w")
}

// pfEnforces reports why adding to the pf table would block nothing.
func pfEnforces(ctx context.Context, run commandRunner) error {
	info, err := run(ctx, "pfctl", "-s", "info")
	if err != nil || !strings.Contains(string(info), "Status: Enabled") {
		return fmt.Errorf("pf is not enabled, so the block would have no effect")
	}
	rules, err := run(ctx, "pfctl", "-sr")
	if err != nil || !strings.Contains(string(rules), "<"+pfTable+">") {
		return fmt.Errorf("no pf rule uses table %s; add %q to /etc/pf.conf and reload", pfTable, "block drop in quick from <"+pfTable+">")
	}
	return nil
}

func (e *BlockIPExecutor) Validate(rule ResponseRule) error {
	return nil
}

func (e *BlockIPExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionBlockIP) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	if refused := excludedIsolationTarget(alert); refused != "" {
		return "", "", fmt.Errorf("BlockIPExecutor: %s", refused)
	}
	ip, _ := alert.Metadata["source_ip"].(string)
	if ip == "" {
		return "", "", fmt.Errorf("no source_ip in alert metadata")
	}
	ip, err := targetAddress(ip)
	if err != nil {
		return "", "", fmt.Errorf("BlockIPExecutor: %w", err)
	}

	duration, err := blockDuration(rule.Params)
	if err != nil {
		return ip, "", err
	}
	goos, run := e.host()
	details := fmt.Sprintf("blocked IP %s for %s (os=%s)", ip, duration, goos)
	if goos != "linux" && goos != "darwin" && goos != "windows" {
		return ip, "", fmt.Errorf("unsupported OS for IP blocking: %s", goos)
	}

	// Nothing else may add or remove a rule until this block is complete: two
	// modules can report one address together, and an older block can be ending.
	ledger := e.book(logger)
	ledger.rules.Lock()
	defer ledger.rules.Unlock()

	// The end of the block is saved first, so a crash cannot leave a rule that
	// nobody removes.
	known := ledger.has(ip)
	saveErr := ledger.add(ip, time.Now().Add(duration))
	placed := false
	defer func() {
		if !placed && !known {
			_ = ledger.forget(ip)
		}
	}()

	var output []byte
	switch goos {
	case "linux":
		// Do not stack a second copy of a rule this engine already holds.
		if !known || blockRule(ctx, goos, run, ip) != EffectRulePresent {
			output, err = iptables(ctx, run, "-I", "INPUT", ip)
		}
	case "darwin":
		if err := pfEnforces(ctx, run); err != nil {
			return ip, details, err
		}
		output, err = run(ctx, "pfctl", "-t", pfTable, "-T", "add", ip)
	case "windows":
		if !known || blockRule(ctx, goos, run, ip) != EffectRulePresent {
			output, err = run(ctx, "netsh", "advfirewall", "firewall", "add", "rule",
				"name="+windowsBlockRule(ip), "dir=in", "action=block", "remoteip="+ip)
		}
	}
	if err != nil {
		return ip, details, fmt.Errorf("firewall command failed: %w — output: %s", err, string(output))
	}
	effect := blockRule(ctx, goos, run, ip)
	if report, ok := ctx.Value(blockEffectKey{}).(*string); ok {
		*report = effect
	}
	if effect == EffectRuleMissing {
		return ip, details, errors.New("the firewall accepted the command but the rule is not present")
	}
	if goos == "linux" && (!known || linuxRule(ctx, run, "FORWARD", ip) != EffectRulePresent) {
		if out, err := iptables(ctx, run, "-I", "FORWARD", ip); err != nil {
			logger.Warn().Err(err).Str("ip", ip).Str("output", string(out)).Msg("the block does not cover containers")
			details += " (not for containers: the FORWARD rule failed)"
		}
	}

	placed = true
	if saveErr != nil {
		logger.Warn().Err(saveErr).Str("ip", ip).Msg("block expiry could not be saved and will not survive a restart")
		details += " (auto-unblock scheduled for this run only)"
	} else {
		details += " (auto-unblock scheduled)"
	}
	return ip, details, nil
}

// blockDuration reads how long a block lasts. A word it cannot read is an
// error, because a block without an end would stay for good.
func blockDuration(params map[string]string) (time.Duration, error) {
	word := params["duration"]
	if word == "" {
		return time.Hour, nil
	}
	d, err := time.ParseDuration(word)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("duration %q is not a time such as 30m, 1h or 168h", word)
	}
	return d, nil
}

func unblockIP(ip string, logger zerolog.Logger) error {
	return removeBlock(runtime.GOOS, runCommand, ip, logger)
}

func removeBlock(goos string, run commandRunner, ip string, logger zerolog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var err error
	switch goos {
	case "linux":
		// Earlier versions could add the same rule twice; one delete removes one.
		for _, chain := range []string{"INPUT", "FORWARD"} {
			var chainErr error
			for range 100 {
				if _, chainErr = iptables(ctx, run, "-D", chain, ip); chainErr != nil || linuxRule(ctx, run, chain, ip) != EffectRulePresent {
					break
				}
			}
			if chainErr != nil && linuxRule(ctx, run, chain, ip) != EffectRuleMissing { // already gone is what we want
				err = errors.Join(err, fmt.Errorf("%s: %w", chain, chainErr))
			}
		}
	case "darwin":
		_, err = run(ctx, "pfctl", "-t", pfTable, "-T", "delete", ip)
	case "windows":
		_, err = run(ctx, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+windowsBlockRule(ip))
	default:
		return fmt.Errorf("IP rollback unsupported on this OS")
	}
	if err != nil && (goos == "linux" || blockRule(ctx, goos, run, ip) != EffectRuleMissing) { // already gone is what we want
		logger.Warn().Err(err).Msg("failed to unblock IP")
		return err
	}
	logger.Info().Str("ip", ip).Msg("IP rollback command returned; effect unverified")
	return nil
}

// ExportedUnblockIP is the exported version of unblockIP for use by the API layer.
func ExportedUnblockIP(ip string, logger zerolog.Logger) {
	unblockIP(ip, logger)
}

// The day on which 1-SEC lets a disabled account expire. An owner uses 0 or 1,
// so these two say who did it, and whether the password was locked before.
const (
	disabledHere       = "2"
	disabledHereLocked = "3"
)

// usermodArgs disables or enables a Linux account. Locking the password alone
// leaves SSH keys working, so the account also expires. An expiry date that the
// owner chose is kept; then only the password is locked, and whole is false.
// Without args, the owner locked the account already.
func usermodArgs(shadow, username string, disable bool) (args []string, whole bool) {
	expiry, locked, known := "", false, false
	for line := range strings.Lines(shadow) {
		if fields := strings.Split(strings.TrimSpace(line), ":"); len(fields) == 9 && fields[0] == username {
			expiry, locked, known = fields[7], strings.HasPrefix(fields[1], "!"), true
		}
	}
	switch {
	case disable && expiry == disabledHere:
		return []string{"-L", username}, true
	case disable && (expiry == disabledHereLocked || known && locked && expiry == ""):
		return []string{"-e", disabledHereLocked, username}, true
	case disable && known && expiry == "":
		return []string{"-L", "-e", disabledHere, username}, true
	case disable && locked:
		return nil, false
	case disable:
		return []string{"-L", username}, false
	case expiry == disabledHere:
		return []string{"-U", "-e", "", username}, true
	case expiry == disabledHereLocked: // it stays locked, as before
		return []string{"-e", "", username}, true
	}
	return []string{"-U", username}, true
}

func readShadow() string {
	data, _ := os.ReadFile("/etc/shadow") // needs the same rights as usermod itself
	return string(data)
}

// ExportedEnableUser re-enables a previously disabled user account.
func ExportedEnableUser(username string, logger zerolog.Logger) error {
	username = sanitizeShellArg(username)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		args, _ := usermodArgs(readShadow(), username, false)
		cmd = exec.Command("usermod", args...) // #nosec G204 -- fixed program; the name was cleaned above
	case "windows":
		cmd = exec.Command("net", "user", username, "/active:yes")
	default:
		return fmt.Errorf("unsupported OS for user enable: %s", runtime.GOOS)
	}
	if output, err := finish(cmd); err != nil {
		logger.Warn().Err(err).Str("username", username).Str("output", string(output)).Msg("failed to re-enable user")
		return fmt.Errorf("enable user failed: %w — output: %s", err, string(output))
	}
	logger.Info().Str("username", username).Msg("user re-enabled via rollback")
	return nil
}

// ---------------------------------------------------------------------------
// KillProcessExecutor — terminates a malicious process by PID or name
// ---------------------------------------------------------------------------

type KillProcessExecutor struct{}

func (e *KillProcessExecutor) Validate(rule ResponseRule) error { return nil }

func (e *KillProcessExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionKillProcess) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	if alert.Module == "runtime_watcher" && !responseActionAllowed(alert, ActionKillProcess) {
		return "", "", fmt.Errorf("runtime alert lacks eligible local process evidence")
	}
	pid, procName, err := processToStop(alert)
	if err != nil {
		return "", "", err
	}

	target := pid
	if target == "" {
		target = procName
	}

	output, err := finish(killProcessCommand(ctx, runtime.GOOS, pid, procName))
	details := fmt.Sprintf("killed process %s", target)
	if err != nil {
		return target, details, fmt.Errorf("kill command failed: %w — output: %s", err, string(output))
	}
	return target, details, nil
}

// BlockingProblem says why this engine cannot block addresses, or returns "".
// It only looks; no rule is made.
func BlockingProblem() string {
	if !runsAsAdministrator() {
		return "it needs administrator rights"
	}
	tools := map[string]string{"linux": "iptables", "darwin": "pfctl", "windows": "netsh"}
	tool := tools[runtime.GOOS]
	if tool == "" {
		return "there is no support for this operating system"
	}
	if _, err := exec.LookPath(tool); err != nil {
		return "the program " + tool + " is missing"
	}
	if runtime.GOOS == "darwin" {
		return macFirewall.problem(runCommand, time.Now())
	}
	return ""
}

// macFirewall remembers for a minute whether the Mac firewall uses our table,
// because the dashboards ask every few seconds.
var macFirewall pfMemory

type pfMemory struct {
	mu     sync.Mutex
	asked  time.Time
	answer string
}

func (m *pfMemory) problem(run commandRunner, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.asked.IsZero() || now.Sub(m.asked) >= time.Minute {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		m.asked, m.answer = now, ""
		if err := pfEnforces(ctx, run); err != nil {
			m.answer = err.Error()
		}
	}
	return m.answer
}

// Kept separate so platform argument selection can be tested without signaling processes.
func killProcessCommand(ctx context.Context, goos, pid, name string) *exec.Cmd {
	if pid != "" {
		if goos == "windows" {
			return exec.CommandContext(ctx, "taskkill", "/F", "/PID", pid)
		}
		return exec.CommandContext(ctx, "kill", "-9", pid)
	}
	if goos == "windows" {
		return exec.CommandContext(ctx, "taskkill", "/F", "/IM", name)
	}
	// pkill accepts a regex, not a literal executable name. Exact matching also
	// prevents a short name from selecting unrelated longer names.
	return exec.CommandContext(ctx, "pkill", "-9", "-x", "--", regexp.QuoteMeta(name))
}

// A PID reported by a remote sensor must never target an unrelated local process.
// Compare local identities directly; resolving arbitrary hostnames can redirect us.
func validateLocalProcessHost(host string) error {
	if local, err := os.Hostname(); err == nil && strings.EqualFold(host, local) {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.IsLoopback() {
			return nil
		}
		addresses, err := net.InterfaceAddrs()
		if err == nil {
			for _, address := range addresses {
				local, _, err := net.ParseCIDR(address.String())
				if err == nil && ip.Equal(local) {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("process host %q is not local; route response to an executor on the reporting host", host)
}

// ---------------------------------------------------------------------------
// QuarantineFileExecutor — moves a suspicious file to quarantine directory
// ---------------------------------------------------------------------------

type QuarantineFileExecutor struct{}

func (e *QuarantineFileExecutor) Validate(rule ResponseRule) error { return nil }

func (e *QuarantineFileExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionQuarantineFile) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	if alert.Module == "runtime_watcher" {
		return "", "", fmt.Errorf("runtime observations do not establish a malicious artifact for quarantine")
	}
	if host, _ := alert.Metadata["process_host"].(string); host != "" {
		if err := validateLocalProcessHost(host); err != nil {
			return "", "", err
		}
	}
	filePath, _ := alert.Metadata["file_path"].(string)
	if filePath == "" {
		return "", "", fmt.Errorf("no file_path in alert metadata")
	}

	quarantineDir := rule.Params["quarantine_dir"]
	if quarantineDir == "" {
		quarantineDir = "/var/lib/1sec/quarantine"
		if runtime.GOOS == "windows" {
			quarantineDir = `C:\ProgramData\1sec\quarantine`
		}
	}

	return quarantineLocalFile(ctx, filePath, quarantineDir)
}

// ---------------------------------------------------------------------------
// DropConnectionExecutor — resets/drops active network connections
// ---------------------------------------------------------------------------

type DropConnectionExecutor struct {
	goos string // empty means this host
}

// Windows has no command that ends the connections of one address. Earlier
// versions added a firewall rule here that nothing ever removed.
var errDropOnWindows = errors.New("drop_connection is not available on Windows; use block_ip")

// closedConnections counts what "ss -K" lists: the connections it really closed.
// It skips those that the system cannot close without an error.
func closedConnections(output string) (n int) {
	for line := range strings.Lines(output) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "Netid") && !strings.HasPrefix(line, "State") {
			n++
		}
	}
	return n
}

func (e *DropConnectionExecutor) os() string {
	if e.goos != "" {
		return e.goos
	}
	return runtime.GOOS
}

func (e *DropConnectionExecutor) Validate(rule ResponseRule) error { return nil }

func (e *DropConnectionExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionDropConnection) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	if refused := excludedIsolationTarget(alert); refused != "" {
		return "", "", fmt.Errorf("DropConnectionExecutor: %s", refused)
	}
	ip, _ := alert.Metadata["source_ip"].(string)
	port, _ := alert.Metadata["dest_port"].(string)

	if ip == "" {
		return "", "", fmt.Errorf("no source_ip in alert metadata for connection drop")
	}
	ip, err := targetAddress(ip)
	if err != nil {
		return "", "", fmt.Errorf("DropConnectionExecutor: %w", err)
	}
	if port != "" {
		if _, err := strconv.Atoi(port); err != nil {
			return "", "", fmt.Errorf("DropConnectionExecutor: invalid port %q", port)
		}
	}

	target := ip
	if port != "" {
		target = fmt.Sprintf("%s:%s", ip, port)
	}

	switch e.os() {
	case "linux":
	case "windows":
		return target, "", errDropOnWindows
	default:
		return target, "", fmt.Errorf("unsupported OS for connection drop: %s", e.os())
	}

	output, err := runCommand(ctx, "ss", "-K", "dst", ip)
	details := fmt.Sprintf("closed %d connections from %s", closedConnections(string(output)), ip)
	if err != nil {
		return target, details, fmt.Errorf("drop command failed: %w — output: %s", err, string(output))
	}
	return target, details, nil
}

// ---------------------------------------------------------------------------
// DisableUserExecutor — disables a user account (OS-level or via custom command)
// ---------------------------------------------------------------------------

type DisableUserExecutor struct{}

func (e *DisableUserExecutor) Validate(rule ResponseRule) error { return nil }

func (e *DisableUserExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionDisableUser) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	username, _ := alert.Metadata["username"].(string)
	if username == "" {
		return "", "", fmt.Errorf("no username in alert metadata")
	}

	// Sanitize username to prevent injection in both custom and OS commands
	username = sanitizeShellArg(username)

	// If a custom command is provided, use it (e.g., for LDAP/AD integration)
	if customCmd := rule.Params["command"]; customCmd != "" {
		parts := fillCommand(customCmd, map[string]string{"{{username}}": username})
		if len(parts) == 0 {
			return username, "", fmt.Errorf("custom command is empty after expansion")
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		output, err := runCommand(ctx, parts[0], parts[1:]...)
		details := fmt.Sprintf("disabled user %s via custom command", username)
		if err != nil {
			return username, details, fmt.Errorf("custom disable command failed: %w — output: %s", err, string(output))
		}
		return username, details, nil
	}

	// OS-level user disable
	details := fmt.Sprintf("disabled user account %s", username)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		args, whole := usermodArgs(readShadow(), username, true)
		if args == nil {
			return username, "", fmt.Errorf("the password of %s was already locked and the account has its own expiry date; nothing was changed", username)
		}
		if !whole {
			details = fmt.Sprintf("locked the password of %s; SSH keys can still work, because the expiry date of the account was left alone", username)
		}
		cmd = exec.CommandContext(ctx, "usermod", args...) // #nosec G204 -- fixed program; the name was cleaned above
	case "windows":
		cmd = exec.CommandContext(ctx, "net", "user", username, "/active:no")
	default:
		return username, "", fmt.Errorf("unsupported OS for user disable: %s", runtime.GOOS)
	}

	output, err := finish(cmd)
	if err != nil {
		return username, details, fmt.Errorf("user disable failed: %w — output: %s", err, string(output))
	}
	return username, details, nil
}

// ---------------------------------------------------------------------------
// WebhookExecutor — sends alert + action context to a webhook URL
// ---------------------------------------------------------------------------

type WebhookExecutor struct {
	Dispatcher *WebhookDispatcher
}

func (e *WebhookExecutor) Validate(rule ResponseRule) error {
	if rule.Params["url"] == "" {
		return fmt.Errorf("webhook action requires 'url' param")
	}
	return validateWebhookURL(rule.Params["url"])
}

func (e *WebhookExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	webhookURL := rule.Params["url"]
	if err := validateWebhookURL(webhookURL); err != nil {
		return "", "", err
	}

	template := ruleTemplate(rule)
	if template == nil {
		return "", "", fmt.Errorf("unknown webhook template %q", rule.Params["template"])
	}
	payload := template.Format(alert, rule)

	// Use the reliable dispatcher with retry + dead letter + circuit breaker
	// if available, otherwise fall back to direct HTTP.
	if e.Dispatcher != nil {
		headers := map[string]string{
			"Content-Type": "application/json",
			"User-Agent":   "1sec-response-engine/1.0",
		}
		if token := rule.Params["auth_token"]; token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		deliveryID := e.Dispatcher.Enqueue(webhookURL, payload, headers)
		details := fmt.Sprintf("webhook enqueued to %s (delivery_id=%s, retries enabled)", webhookURL, deliveryID)
		return webhookURL, details, nil
	}

	// Fallback: direct HTTP (no retry)
	data, err := json.Marshal(payload)
	if err != nil {
		return webhookURL, "", fmt.Errorf("marshaling webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", webhookURL, bytes.NewReader(data))
	if err != nil {
		return webhookURL, "", fmt.Errorf("creating webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "1sec-response-engine/1.0")

	if token := rule.Params["auth_token"]; token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := newWebhookHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return webhookURL, "", fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()

	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	details := fmt.Sprintf("webhook sent to %s (status=%d)", webhookURL, resp.StatusCode)
	if resp.StatusCode >= 400 {
		return webhookURL, details, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return webhookURL, details, nil
}

// ---------------------------------------------------------------------------
// CommandExecutor — runs an arbitrary shell command with alert context
// ---------------------------------------------------------------------------

type CommandExecutor struct{}

func (e *CommandExecutor) Validate(rule ResponseRule) error {
	if rule.Params["command"] == "" {
		return fmt.Errorf("command action requires 'command' param")
	}
	return nil
}

// fillCommand splits the operator's command first and then fills in values, so
// one value always stays one argument.
func fillCommand(command string, values map[string]string) []string {
	parts := strings.Fields(command)
	for i := range parts {
		for name, value := range values {
			parts[i] = strings.ReplaceAll(parts[i], name, value)
		}
	}
	return parts
}

func (e *CommandExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	if !sensorResponseAllowed(alert, ActionCommand) {
		return "", "", fmt.Errorf("sensor does not authorize containment")
	}
	cmdStr := rule.Params["command"]
	if cmdStr == "" {
		return "", "", fmt.Errorf("no command configured")
	}

	// Template substitution for common alert fields.
	// Sanitize values to prevent injection via attacker-controlled metadata.
	values := map[string]string{
		"{{alert_id}}": sanitizeShellArg(alert.ID),
		"{{module}}":   sanitizeShellArg(alert.Module),
		"{{severity}}": sanitizeShellArg(alert.Severity.String()),
		"{{title}}":    sanitizeShellArg(alert.Title),
	}
	if strings.Contains(cmdStr, "{{source_ip}}") {
		ip, _ := alert.Metadata["source_ip"].(string)
		addr, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || addr.Zone() != "" {
			return "", "", fmt.Errorf("the command needs a source address, and the alert has none that is valid")
		}
		values["{{source_ip}}"] = addr.Unmap().String()
	}

	timeout := 30 * time.Second
	if t := rule.Params["timeout"]; t != "" {
		if parsed, err := time.ParseDuration(t); err == nil {
			timeout = parsed
		}
	}

	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Use explicit argument array to avoid shell injection.
	// The command string is split on whitespace; for complex commands,
	// operators should use a wrapper script instead of inline shell.
	parts := fillCommand(cmdStr, values)
	if len(parts) == 0 {
		return "", "", fmt.Errorf("command is empty after parsing")
	}
	output, err := runCommand(cmdCtx, parts[0], parts[1:]...)
	target := strings.Join(parts, " ")
	if len(target) > 80 {
		target = target[:80] + "..."
	}
	details := fmt.Sprintf("command output: %s", strings.TrimSpace(string(output)))
	if len(details) > 500 {
		details = details[:500] + "..."
	}

	if cmdCtx.Err() != nil {
		return target, details, fmt.Errorf("command stopped after %s: %w", timeout, cmdCtx.Err())
	}
	if err != nil {
		return target, details, fmt.Errorf("command failed: %w", err)
	}
	return target, details, nil
}

// ---------------------------------------------------------------------------
// LogOnlyExecutor — records the alert without taking any enforcement action
// ---------------------------------------------------------------------------

type LogOnlyExecutor struct{}

func (e *LogOnlyExecutor) Validate(rule ResponseRule) error { return nil }

func (e *LogOnlyExecutor) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	logger.Info().
		Str("alert_id", alert.ID).
		Str("module", alert.Module).
		Str("severity", alert.Severity.String()).
		Str("title", alert.Title).
		Msg("enforcement log: alert recorded (no action taken)")
	return alert.ID, "logged only — no enforcement action", nil
}
