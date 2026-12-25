package core

// What an automatic action may touch. A source address can come from a log line
// or a header that the attacker wrote, so the engine never blocks its own
// computer or router and never ends its own process.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
)

// responseActions are the words policies and approval settings may use.
var responseActions = []ActionType{ActionBlockIP, ActionKillProcess, ActionQuarantineFile, ActionDropConnection,
	ActionDisableUser, ActionWebhook, ActionCommand, ActionLog, ActionChainRun}

func knownAction(name string) bool { return slices.Contains(responseActions, ActionType(name)) }

// targetAddress returns the one spelling of ip used for rules and comparisons.
func targetAddress(ip string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return "", fmt.Errorf("invalid IP address: %q", ip)
	}
	addr = addr.Unmap()
	if err := validateIPAddress(addr.String()); err != nil {
		return "", err
	}
	own, routers := hostNetwork.read(time.Now())
	if slices.Contains(own, addr) {
		return "", fmt.Errorf("%s is an address of this computer", addr)
	}
	if slices.Contains(routers, addr) {
		return "", fmt.Errorf("%s is this computer's router", addr)
	}
	return addr.String(), nil
}

// hostNetwork keeps this computer's addresses for a moment. Asking the system
// takes milliseconds on Windows, too long to do for every alert in a flood.
var hostNetwork networkMemory

type networkMemory struct {
	mu           sync.Mutex
	at           time.Time
	own, routers []netip.Addr
}

func (m *networkMemory) read(now time.Time) (own, routers []netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if age := now.Sub(m.at); m.at.IsZero() || age < 0 || age > 5*time.Second {
		m.at, m.own, m.routers = now, ownAddresses(), defaultGateways()
	}
	return m.own, m.routers
}

func ownAddresses() (own []netip.Addr) {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, item := range list {
		if prefix, err := netip.ParsePrefix(item.String()); err == nil {
			own = append(own, prefix.Addr().Unmap())
		}
	}
	return own
}

// parseAllowed reads one allow list entry: an address or a range.
func parseAllowed(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or a range such as 10.0.0.0/8", entry)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%q covers more than IPv4 addresses", entry)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

func addressListed(list []string, ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return slices.Contains(list, ip)
	}
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(list, func(entry string) bool {
		allowed, err := parseAllowed(entry)
		return err == nil && allowed.Contains(addr)
	})
}

// Ending one of these takes the whole computer down.
var systemProcesses = []string{"init", "systemd", "launchd", "kernel_task", "csrss", "wininit", "winlogon", "services", "lsass", "smss", "svchost", "system"}

// protectedProcess explains why a process must not be ended, or returns nil.
func protectedProcess(pid, name string) error {
	if pid != "" {
		n, err := strconv.Atoi(pid)
		if err != nil {
			return err
		}
		if n == os.Getpid() || n <= 1 || n == 4 && os.PathSeparator == '\\' {
			return fmt.Errorf("process %d is this engine or part of the operating system", n)
		}
		return nil
	}
	plain := func(s string) string { return strings.TrimSuffix(strings.ToLower(filepath.Base(s)), ".exe") }
	own, _ := os.Executable()
	if slices.Contains(systemProcesses, plain(name)) || own != "" && plain(own) == plain(name) {
		return fmt.Errorf("process %q is this engine or part of the operating system", name)
	}
	return nil
}

// targetedExecutor is an executor that needs something from the alert.
type targetedExecutor interface {
	// missingTarget says why the action cannot run for this alert, or "".
	missingTarget(alert *Alert) string
}

func hasText(alert *Alert, key string) bool { s, _ := alert.Metadata[key].(string); return s != "" }

func (e *BlockIPExecutor) missingTarget(alert *Alert) string { return missingAddress(alert) }

func (e *DropConnectionExecutor) missingTarget(alert *Alert) string {
	if refused := excludedIsolationTarget(alert); refused != "" {
		return refused
	}
	if e.os() == "windows" {
		return errDropOnWindows.Error()
	}
	return missingAddress(alert)
}

// excludedIsolationTarget refuses automatic network isolation for plant/OT,
// medical, and uplink/connection-carrying devices. Both live and dry-run paths
// check this so dry-run never announces an isolation that would be refused.
func excludedIsolationTarget(alert *Alert) string {
	if alert == nil || alert.Metadata == nil {
		return ""
	}
	if reason, _ := alert.Metadata["isolation_refused_reason"].(string); reason != "" {
		return reason
	}
	class, _ := alert.Metadata["device_class"].(string)
	group, _ := alert.Metadata["asset_group"].(string)
	name, _ := alert.Metadata["asset_name"].(string)
	assetID, _ := alert.Metadata["asset_id"].(string)
	devType, _ := alert.Metadata["device_type"].(string)
	if excluded, reason := exposure.ExcludedDeviceClass(class, group, name, assetID, devType); excluded {
		return reason
	}
	return ""
}

func missingAddress(alert *Alert) string {
	if refused := excludedIsolationTarget(alert); refused != "" {
		return refused
	}
	ip, _ := alert.Metadata["source_ip"].(string)
	if ip == "" {
		return "the alert names no source address"
	}
	if _, err := targetAddress(ip); err != nil {
		return err.Error()
	}
	return ""
}

func (e *KillProcessExecutor) missingTarget(alert *Alert) string {
	if _, _, err := processToStop(alert); err != nil {
		return err.Error()
	}
	return ""
}

// processToStop refuses what could stop an unintended process. A dry run asks
// it too, so that it does not announce an action that would be refused.
func processToStop(alert *Alert) (pid, name string, err error) {
	pid, _ = alert.Metadata["process_id"].(string)
	name, _ = alert.Metadata["process_name"].(string)
	if host, _ := alert.Metadata["process_host"].(string); host != "" {
		if err := validateLocalProcessHost(host); err != nil {
			return "", "", err
		}
	}
	switch {
	case pid != "":
		err = validatePID(pid)
	case name != "":
		err = validateProcessName(name)
	default:
		err = errors.New("the alert names no process_id or process_name")
	}
	if err == nil {
		err = protectedProcess(pid, name)
	}
	return pid, name, err
}

func (e *QuarantineFileExecutor) missingTarget(alert *Alert) string {
	if !hasText(alert, "file_path") {
		return "the alert names no file"
	}
	if host, _ := alert.Metadata["process_host"].(string); host != "" {
		if err := validateLocalProcessHost(host); err != nil {
			return err.Error()
		}
	}
	return ""
}

func (e *DisableUserExecutor) missingTarget(alert *Alert) string {
	if !hasText(alert, "username") {
		return "the alert names no account"
	}
	return ""
}

func (x *auditedExecutor) missingTarget(alert *Alert) string { return missingTarget(x.inner, alert) }

func missingTarget(executor ActionExecutor, alert *Alert) string {
	if t, ok := executor.(targetedExecutor); ok {
		return t.missingTarget(alert)
	}
	return ""
}

// actionParamIssue finds a value that the action could only misread.
func actionParamIssue(action ActionType, params map[string]string) error {
	switch action {
	case ActionBlockIP:
		_, err := blockDuration(params)
		return err
	case ActionCommand:
		if word := params["timeout"]; word != "" {
			if d, err := time.ParseDuration(word); err != nil || d <= 0 {
				return fmt.Errorf("timeout %q is not a time such as 30s or 2m", word)
			}
		}
	case ActionWebhook:
		if GetNotificationTemplate(params["template"]) == nil {
			return fmt.Errorf("template %q is unknown (use %s)", params["template"], strings.Join(ValidTemplateNames(), ", "))
		}
	}
	return nil
}
