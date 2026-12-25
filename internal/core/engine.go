package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
	"github.com/rs/zerolog"
)

// Engine is the main 1SEC engine that orchestrates all components.
type Engine struct {
	Exposure        *exposure.Manager
	ExposureError   string
	exposureDone    chan struct{}
	Config          *Config
	Sensors         *SensorRegistry
	Operators       *OperatorRegistry
	Audit           *AuditService
	AuditReceiver   *AuditReceiver
	Bus             *EventBus
	Registry        *ModuleRegistry
	Pipeline        *AlertPipeline
	AlertWebhooks   *WebhookDispatcher // nil without alerts.webhook_urls
	Reviews         *AlertReviews      // nil without alerts.review_dir
	RustSidecar     *RustSidecar
	Correlator      *ThreatCorrelator
	ResponseEngine  *ResponseEngine
	RustMatchBridge *RustMatchBridge
	Archiver        *Archiver
	Dedup           *EventDedup
	Logger          zerolog.Logger
	CloudReporter   *CloudReporter
	CommandPoller   *CommandPoller
	Escalation      *EscalationManager
	AlertBatcher    *AlertBatcher // nil unless enforcement.alert_batching is on or a chat gets the alerts
	ctx             context.Context
	cancel          context.CancelFunc
	configPath      string
	logBuffer       *LogRingBuffer
	stopDedup       func()
	startTime       time.Time
	liveParts       atomic.Value // func() map[string]any
}

// validateEngineOptions checks mode and key shape without instantiating state.
func validateEngineOptions(cfg *Config) error {
	if err := cfg.Exposure.Validate(); err != nil {
		return err
	}
	if cfg.RustEngine.FileHunt && !filepath.IsAbs(cfg.RustEngine.Binary) {
		return errors.New("rust_engine.file_hunt requires an absolute, trusted rust_engine.binary path")
	}
	for _, key := range append(append([]string(nil), cfg.Server.APIKeys...), cfg.Server.ReadOnlyKeys...) {
		if strings.HasPrefix(key, SensorTokenPrefix) || strings.HasPrefix(key, OperatorTokenPrefix) || strings.HasPrefix(key, AuditTokenPrefix) {
			return fmt.Errorf("shared keys must not use reserved identity credential prefixes")
		}
	}
	if cfg.Operators.RequireNamed && (!cfg.Operators.Enabled || cfg.Cloud.RemoteCommandsEnabled) {
		return fmt.Errorf("operators.require_named requires operators.enabled and disables cloud remote commands")
	}
	if err := validateAuditConfig(cfg); err != nil {
		return err
	}

	if cfg.Sensors.RequireSensorIngest && !cfg.Sensors.Enabled {
		return fmt.Errorf("require_sensor_ingest needs sensors.enabled")
	}
	return nil
}

// ValidateEngineSettings checks configured input without creating registries,
// opening journals, or starting services. Runtime ownership is a startup check.
func ValidateEngineSettings(cfg *Config) error {
	if err := validateEngineOptions(cfg); err != nil {
		return err
	}
	if cfg.Audit.Enabled {
		if _, _, err := auditSenderSettings(engineAuditConfig(cfg)); err != nil {
			return err
		}
	}
	if cfg.AuditReceiver.Enabled {
		if _, err := auditReceiverTokens(cfg.AuditReceiver); err != nil {
			return err
		}
	}
	return nil
}

func engineAuditConfig(cfg *Config) AuditConfig {
	auditCfg := cfg.Audit
	if auditCfg.Dir == "" {
		auditCfg.Dir = filepath.Join(cfg.Bus.DataDir, "audit")
	}
	return auditCfg
}

// NewEngine creates a new 1SEC engine.
func NewEngine(cfg *Config) (*Engine, error) {
	if err := validateEngineOptions(cfg); err != nil {
		return nil, err
	}
	logBuffer := NewLogRingBuffer(5000)

	// Configure logger — tee output to both console/stdout and the ring buffer
	var logger zerolog.Logger
	if cfg.Logging.Format == "json" {
		logger = zerolog.New(logBuffer.MultiWriter(os.Stdout)).With().Timestamp().Logger()
	} else {
		consoleWriter := zerolog.ConsoleWriter{
			Out:        os.Stdout,
			TimeFormat: time.RFC3339,
		}
		logger = zerolog.New(logBuffer.MultiWriter(consoleWriter)).With().Timestamp().Logger()
	}

	switch cfg.LogLevel() {
	case "debug":
		logger = logger.Level(zerolog.DebugLevel)
	case "warn":
		logger = logger.Level(zerolog.WarnLevel)
	case "error":
		logger = logger.Level(zerolog.ErrorLevel)
	default:
		logger = logger.Level(zerolog.InfoLevel)
	}

	ctx, cancel := context.WithCancel(context.Background())

	engine := &Engine{
		Config:      cfg,
		Registry:    NewModuleRegistry(logger),
		Pipeline:    NewAlertPipeline(logger, cfg.Alerts.MaxStore),
		RustSidecar: NewRustSidecar(&cfg.RustEngine, &cfg.Bus, logger),
		Logger:      logger.With().Str("component", "engine").Logger(),
		ctx:         ctx,
		cancel:      cancel,
		logBuffer:   logBuffer,
	}
	if cfg.emptyFile != "" {
		engine.Logger.Warn().Str("file", cfg.emptyFile).Msg("the config file is empty; every setting is at its default, without API keys")
	}
	if cfg.Sensors.Enabled {
		dir := cfg.Sensors.StateDir
		if dir == "" {
			dir = filepath.Join(cfg.Bus.DataDir, "sensor-identity")
		}
		var err error
		engine.Sensors, err = NewSensorRegistry(dir)
		if err != nil {
			return nil, engine.abandon(fmt.Errorf("loading sensor identity: %w", err))
		}
	}

	if cfg.Operators.Enabled {
		dir := cfg.Operators.StateDir
		if dir == "" {
			dir = filepath.Join(cfg.Bus.DataDir, "operator-identity")
		}
		var err error
		engine.Operators, err = NewOperatorRegistry(dir)
		if err == nil && !engine.Operators.HasAdministrator() && (cfg.Operators.RequireNamed || len(cfg.Server.APIKeys) == 0) {
			err = fmt.Errorf("bootstrap an active administrator using a shared write key before requiring named operators")
		}
		if err != nil {
			return nil, engine.abandon(fmt.Errorf("loading operator identity: %w", err))
		}
	}

	var auditErr error
	if cfg.AuditReceiver.Enabled {
		engine.AuditReceiver, auditErr = NewAuditReceiver(cfg.AuditReceiver)
	}
	if auditErr == nil && cfg.Audit.Enabled {
		engine.Audit, auditErr = NewAuditService(engineAuditConfig(cfg))
	}
	if auditErr != nil {
		return nil, engine.abandon(fmt.Errorf("loading durable audit: %w", auditErr))
	}

	// Add console alert handler if enabled
	if cfg.Alerts.EnableConsole {
		engine.Pipeline.AddHandler(func(alert *Alert) {
			engine.Logger.Warn().
				Str("alert_id", alert.ID).
				Str("module", alert.Module).
				Str("severity", alert.Severity.String()).
				Str("title", alert.Title).
				Str("description", alert.Description).
				Msg("SECURITY ALERT")
		})
	}

	// Add webhook alert handlers
	if len(cfg.Alerts.WebhookURLs) > 0 {
		engine.AlertWebhooks = NewWebhookDispatcher(logger, DefaultWebhookRetryConfig())
		if err := engine.AlertWebhooks.storeIn(deliveryDir(cfg, "alerts"), cfg.Alerts.WebhookURLs...); err != nil {
			engine.Logger.Error().Err(err).Msg("alert webhooks are kept in memory only")
		}
	}
	if cfg.Alerts.ReviewDir != "" {
		reviews, err := OpenAlertReviews(cfg.Alerts.ReviewDir)
		if err != nil {
			// Detection must not depend on a notes file. Reviews are refused, not lost.
			engine.Logger.Error().Err(err).Msg("alert reviews are unavailable")
			reviews = &AlertReviews{failed: fmt.Errorf("alert reviews are unavailable: %w", err)}
		}
		engine.Reviews = reviews
	}
	grouped := slices.DeleteFunc(slices.Clone(cfg.Alerts.WebhookURLs), func(url string) bool { return chatTemplate(url) == nil })
	if e := cfg.Enforcement; e != nil && e.AlertBatching != nil {
		grouped = nil // the settings decide
		if e.AlertBatching.Enabled {
			engine.AlertBatcher, grouped = NewAlertBatcher(logger, *e.AlertBatching), cfg.Alerts.WebhookURLs
		}
	} else if len(grouped) > 0 {
		engine.AlertBatcher = newChatBatcher(logger)
	}
	if engine.AlertBatcher != nil {
		engine.AlertBatcher.AddHandler(func(batch *BatchedNotification) {
			for _, url := range grouped {
				enqueueJSON(engine.AlertWebhooks, url, webhookMessage(url, batch), engine.Logger)
			}
		})
	}
	if len(cfg.Alerts.WebhookURLs) > 0 {
		engine.Pipeline.AddHandler(func(alert *Alert) {
			held := engine.AlertBatcher != nil && engine.AlertBatcher.Ingest(alert)
			for _, url := range cfg.Alerts.WebhookURLs {
				if held && slices.Contains(grouped, url) {
					continue
				}
				enqueueJSON(engine.AlertWebhooks, url, webhookMessage(url, alert), engine.Logger)
			}
		})
	}

	if cfg.Exposure.Enabled {
		dir := cfg.Exposure.StateDir
		if dir == "" {
			dir = filepath.Join(cfg.Bus.DataDir, "exposure")
		}
		m, err := exposure.Open(cfg.Exposure, dir, exposure.Options{
			Restrict: RestrictPrivatePath,
			Lock:     lockSensorRegistry,
			OnAlert:  engine.handleExposureAlert,
		})
		if err != nil {
			engine.ExposureError = "Cannot open private inventory state; inspect the engine log."
			engine.Logger.Warn().Err(err).Msg("exposure inventory unavailable; other protections remain active")
		} else {
			engine.Exposure = m
		}
	}
	return engine, nil
}

func exposureSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// handleExposureAlert routes deduplicated offline exposure findings into the
// alert pipeline as observation-only alerts with deterministic remediation advice.
func (e *Engine) handleExposureAlert(n exposure.AlertNotice) {
	if e == nil || e.Pipeline == nil {
		return
	}
	sev := exposureSeverity(n.Severity)
	ev := NewSecurityEvent("exposure", "exposure_"+n.Kind, sev, n.Description)
	ev.ObservationOnly = true
	alert := NewAlert(ev, n.Title, n.Description)
	alert.Metadata["asset_id"] = n.AssetID
	if n.AssetName != "" {
		alert.Metadata["asset_name"] = n.AssetName
	}
	if n.AssetKind != "" {
		alert.Metadata["asset_kind"] = n.AssetKind
	}
	if n.AssetGroup != "" {
		alert.Metadata["asset_group"] = n.AssetGroup
	}
	if n.DeviceClass != "" {
		alert.Metadata["device_class"] = n.DeviceClass
	}
	alert.Metadata["component"] = n.Component
	if n.Version != "" {
		alert.Metadata["version"] = n.Version
	}
	alert.Metadata["advisory"] = n.Advisory
	alert.Metadata["exposure_status"] = n.Status
	alert.Metadata["fix_state"] = n.FixState
	if n.FixedVersion != "" {
		alert.Metadata["fixed_version"] = n.FixedVersion
	}
	alert.Metadata["known_exploited"] = n.KnownExploited
	alert.Metadata["advice_action"] = n.Advice.Action
	alert.Metadata["isolation_allowed"] = n.Advice.IsolationAllowed
	if n.Advice.IsolationRefusedReason != "" {
		alert.Metadata["isolation_refused_reason"] = n.Advice.IsolationRefusedReason
	}
	if n.Advice.Summary != "" {
		alert.Mitigations = []string{n.Advice.Summary}
	}
	e.Pipeline.Process(alert)
}

// Start initializes the event bus, starts all modules, and begins processing.
func (e *Engine) Start() error {
	e.Logger.Info().Msg("starting 1SEC engine")

	// Start event bus
	bus, err := NewEventBus(&e.Config.Bus, e.Logger)
	if err != nil {
		return fmt.Errorf("starting event bus: %w", err)
	}
	e.Bus = bus
	if bus.embedded { // an external broker can hold the alerts of other engines
		if n, err := e.Pipeline.restore(bus); err != nil {
			e.Logger.Warn().Err(err).Msg("the alert list starts empty")
		} else if n > 0 {
			e.Logger.Info().Int("alerts", n).Msg("alert list restored")
		}
	}
	if e.Audit != nil {
		e.Audit.Start(e.ctx)
	}
	bus.sensors = e.Sensors
	if e.RustSidecar != nil {
		e.RustSidecar.token = bus.token
	}

	// Local decisions and Rust's durable match projection keep their own
	// lifecycle. Report-only storage failure must not disable protection.
	reportingRunning := false
	if err := bus.startObserverReports(e.Config.Bus); err != nil {
		e.Logger.Warn().Err(err).Msg("observer reporting unavailable; local decisions still active")
	} else {
		defer func() {
			if !reportingRunning {
				bus.observerReports.cancel()
			}
		}()
	}
	e.Pipeline.afterLocal = bus.reportPipelineAlert

	// Start cross-module threat correlator — watches alerts from all modules
	// and detects multi-stage attack chains (e.g., recon → exploit → exfil)
	e.Correlator = NewThreatCorrelator(e.Logger, e.Pipeline, e.Bus)
	e.Pipeline.activity = e.Correlator
	e.Pipeline.AddHandler(func(alert *Alert) {
		e.Correlator.submit(alert)
	})
	e.Correlator.Start(e.ctx)

	// Start escalation manager — auto-escalates unacknowledged alerts
	e.Escalation = NewEscalationManager(e.Logger, e.Config.Escalation, e.Pipeline)
	e.Pipeline.AddHandler(func(alert *Alert) {
		go e.Escalation.Track(alert)
	})

	// Start response engine (enforcement layer) — subscribes to alerts and
	// executes configured response actions (block IP, kill process, etc.)
	if e.Config.Enforcement != nil && e.Config.Enforcement.Enabled {
		e.ResponseEngine = NewResponseEngine(e.Logger, e.Bus, e.Pipeline, e.Config, e.Audit)
		e.ResponseEngine.Start(e.ctx)
	}

	// Start Rust match bridge — subscribes to sec.matches.> from the Rust sidecar
	// and converts pattern match results into alerts for the enforcement pipeline.
	// This closes the gap where Rust detects threats but they never reach enforcement.
	if e.Config.RustEngine.Enabled {
		e.RustMatchBridge = NewRustMatchBridge(e.Logger, e.Pipeline, e.Bus)
		if err := e.RustMatchBridge.Start(e.ctx); err != nil {
			e.Logger.Warn().Err(err).Msg("Rust match receiver unavailable at startup; attachment will retry")
		}
	}

	// Start cold archiver — separate durable consumer for indefinite retention
	if e.Config.Archive.Enabled {
		archiver, err := NewArchiver(e.Config.Archive, bus, e.Logger)
		if err != nil {
			e.Logger.Warn().Err(err).Msg("failed to create cold archiver")
		} else {
			e.Archiver = archiver
			if err := e.Archiver.Start(e.ctx); err != nil {
				e.Logger.Warn().Err(err).Msg("failed to start cold archiver")
			}
		}
	}

	// Start all enabled modules
	if err := e.Registry.StartAll(e.ctx, e.Bus, e.Pipeline, e.Config); err != nil {
		return fmt.Errorf("starting modules: %w", err)
	}

	// Start event dedup cache — prevents duplicate processing when syslog
	// listener and a collector both ingest the same log line.
	e.Dedup = NewEventDedup(30*time.Second, 50000)
	e.stopDedup = e.Dedup.StartCleanup(10 * time.Second)

	// Subscribe to all events and route to interested modules only.
	// Dedup check happens here so duplicates never reach modules.
	// Rust detections remain independent; routing a Go event is not a detection.
	if err := e.Bus.SubscribeToAllEvents(func(event *SecurityEvent) {
		if e.Dedup.IsDuplicate(event) {
			e.Logger.Debug().
				Str("event_id", event.ID).
				Str("event_type", event.Type).
				Msg("duplicate event suppressed")
			return
		}
		e.Correlator.Observe(event)
		e.Registry.RouteEvent(event, e.Logger)
	}); err != nil {
		return fmt.Errorf("subscribing to events: %w", err)
	}

	if bus.observerReports != nil {
		bus.observerReports.enable()
		reportingRunning = true
	}

	e.Logger.Info().
		Int("modules", e.Registry.ActiveCount()).
		Msg("1SEC engine started")

	if e.Config.RustEngine.FileHunt {
		e.Correlator.hunt.start(e.ctx, e.Config.RustEngine.Binary, e.Correlator.activity)
	}
	// Start Rust sidecar if enabled (after bus is ready so it can connect)
	if e.Config.RustEngine.Enabled {
		if e.RustSidecar != nil {
			if err := e.RustSidecar.Start(e.ctx, e.configPath); err != nil {
				e.Logger.Warn().Err(err).Msg("failed to start rust engine sidecar")
			}
		}
	} else {
		e.Logger.Info().Msg("Rust sidecar disabled — set rust_engine.enabled: true and install the 1sec-engine binary for high-throughput pattern matching and optional packet capture")
	}

	if e.Exposure != nil {
		e.exposureDone = make(chan struct{})
		go func() { defer close(e.exposureDone); e.Exposure.Run(e.ctx) }()
	}
	// Start cloud reporter — sends heartbeats, enforcement records, and
	// correlations to the 1SEC cloud dashboard for remote monitoring.
	e.startTime = time.Now()
	if e.Config.Cloud.Enabled && e.Config.Cloud.APIKey != "" {
		e.CloudReporter = NewCloudReporter(e)
		e.CloudReporter.Start()

		// Start command poller — receives enforcement commands from the dashboard
		e.CommandPoller = NewCommandPoller(e)
		e.CommandPoller.Start()
	}

	return nil
}

// Run starts the engine and blocks until shutdown signal is received.
func (e *Engine) Run() error {
	if err := e.Start(); err != nil {
		return err
	}

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		e.Logger.Info().Str("signal", sig.String()).Msg("shutdown signal received")
	case <-e.ctx.Done():
		e.Logger.Info().Msg("context cancelled")
	}

	return e.Shutdown()
}

// Shutdown closes admission and drains bounded components before teardown.
// Full completion can still wait for an already admitted module callback.
func (e *Engine) Shutdown() error {
	e.Logger.Info().Msg("shutting down 1SEC engine")
	var closeErr error
	drain := func(stop func(context.Context) error, warning string) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stop(ctx); err != nil {
			closeErr = errors.Join(closeErr, err)
			e.Logger.Warn().Err(err).Msg(warning)
		}
	}
	if e.Bus != nil {
		drain(e.Bus.drainGoEvents, "Go event drain incomplete; pending records will retry; module teardown may still wait for active callbacks")
	}
	// Keep the durable match receiver and broker available while the sidecar
	// persists its accepted work. Stop that receiver before removing handlers.
	if e.RustSidecar != nil {
		closeErr = errors.Join(closeErr, e.RustSidecar.Stop())
	}
	if e.Bus != nil {
		drain(e.Bus.drainRustMatches, "Rust match receiver drain incomplete; unacknowledged matches remain pending")
	}
	if e.Correlator != nil {
		drain(e.Correlator.drain, "IP correlation queue did not finish before shutdown")
	}
	e.cancel()
	if e.exposureDone != nil {
		<-e.exposureDone
	}
	if e.Exposure != nil {
		closeErr = errors.Join(closeErr, e.Exposure.Close())
	}
	if e.Correlator != nil {
		e.Correlator.hunt.wait()
	}

	// Stop cloud reporter
	if e.CloudReporter != nil {
		e.CloudReporter.Stop()
	}

	// Stop command poller
	if e.CommandPoller != nil {
		e.CommandPoller.Stop()
	}

	// Stop response engine
	if e.ResponseEngine != nil {
		e.ResponseEngine.Stop()
	}

	// Stop escalation manager
	if e.Escalation != nil {
		e.Escalation.Stop()
	}

	e.Registry.StopAll()

	// Stop dedup cleanup
	if e.stopDedup != nil {
		e.stopDedup()
	}

	if e.Bus != nil {
		if e.Bus.observerReports != nil {
			drain(e.Bus.observerReports.drain, "observer reporting drain incomplete; locally committed reports remain queued")
		}
		if err := e.Bus.Close(); err != nil {
			e.Logger.Error().Err(err).Msg("error closing event bus")
		}
	}

	// Last, because everything above can still raise an alert while it stops.
	if e.AlertBatcher != nil {
		e.AlertBatcher.Stop()
	}
	if e.AlertWebhooks != nil {
		e.AlertWebhooks.Stop()
	}

	e.Logger.Info().Msg("1SEC engine stopped")
	if e.Sensors != nil {
		closeErr = errors.Join(closeErr, e.Sensors.Close())
	}
	if e.Operators != nil {
		closeErr = errors.Join(closeErr, e.Operators.Close())
	}
	if e.Audit != nil {
		closeErr = errors.Join(closeErr, e.Audit.Close())
	}
	if e.AuditReceiver != nil {
		closeErr = errors.Join(closeErr, e.AuditReceiver.Close())
	}
	return closeErr
}

// Context returns the engine's context.
func (e *Engine) Context() context.Context {
	return e.ctx
}

// SetConfigPath stores the config file path for the Rust sidecar to use.
func (e *Engine) SetConfigPath(path string) {
	e.configPath = path
}

// GetConfigPath returns the config file path.
func (e *Engine) GetConfigPath() string {
	return e.configPath
}

// Uptime returns the duration since the engine started.
func (e *Engine) Uptime() time.Duration {
	if e.startTime.IsZero() {
		return 0
	}
	return time.Since(e.startTime)
}

// SetStartTimeForTest sets the engine start time (test helper only).
func (e *Engine) SetStartTimeForTest(t time.Time) {
	e.startTime = t
}

// GetLogEntries returns the most recent n log entries from the ring buffer.
func (e *Engine) GetLogEntries(n int) []LogEntry {
	if e.logBuffer == nil {
		return []LogEntry{}
	}
	return e.logBuffer.GetEntries(n)
}

// abandon releases what NewEngine opened before a later step failed.
func (e *Engine) abandon(err error) error {
	e.cancel()
	if e.AlertWebhooks != nil {
		e.AlertWebhooks.Stop()
	}
	if e.Exposure != nil {
		_ = e.Exposure.Close()
	}
	if e.Audit != nil {
		_ = e.Audit.Close()
	}
	if e.AuditReceiver != nil {
		_ = e.AuditReceiver.Close()
	}
	if e.Operators != nil {
		_ = e.Operators.Close()
	}
	if e.Sensors != nil {
		_ = e.Sensors.Close()
	}
	return err
}

// enqueueAlert queues an alert for a webhook URL with retry and receipts.
func enqueueJSON(d *WebhookDispatcher, url string, message any, logger zerolog.Logger) {
	data, err := json.Marshal(message)
	var payload map[string]interface{}
	if err == nil {
		err = json.Unmarshal(data, &payload)
	}
	if err != nil {
		logger.Error().Err(err).Msg("failed to marshal alert for webhook")
		return
	}
	d.Enqueue(url, payload, nil)
}

// NewCollectorLogger creates a standalone logger for collector CLI commands.
func NewCollectorLogger(format, level string) zerolog.Logger {
	var logger zerolog.Logger
	if format == "json" {
		logger = zerolog.New(os.Stdout).With().Timestamp().Logger()
	} else {
		consoleWriter := zerolog.ConsoleWriter{
			Out:        os.Stdout,
			TimeFormat: time.RFC3339,
		}
		logger = zerolog.New(consoleWriter).With().Timestamp().Logger()
	}

	switch level {
	case "debug":
		logger = logger.Level(zerolog.DebugLevel)
	case "warn":
		logger = logger.Level(zerolog.WarnLevel)
	case "error":
		logger = logger.Level(zerolog.ErrorLevel)
	default:
		logger = logger.Level(zerolog.InfoLevel)
	}

	return logger
}
