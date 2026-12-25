package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// EventBus wraps NATS JetStream for event publishing and subscribing.
type EventBus struct {
	reportingEpochMS int64
	nc               *nats.Conn
	js               nats.JetStreamContext
	ns               *server.Server // replaced when the store restarts; use server()
	nsMu             sync.RWMutex
	embedded         bool
	owner            *os.File // holds the lock on dataDir
	port             int
	dataDir          string
	watchStop        chan struct{}
	watchDone        chan struct{}
	damaged          sync.Map // unused parts of the store that were reported
	logger           zerolog.Logger
	mu               sync.RWMutex
	closeOnce        sync.Once
	subs             []*nats.Subscription
	// The independent consumers drain before their corresponding handlers stop.
	goDeliveries    deliveryGate
	rustDeliveries  deliveryGate
	token           string
	sensors         *SensorRegistry
	observerReports *observerOutbox

	// Metrics
	metrics *BusMetrics
}

// BusMetrics tracks event bus performance counters.
type BusMetrics struct {
	mu                     sync.Mutex `json:"-"`
	EventsPublished        int64      `json:"events_published"`
	EventsFailed           int64      `json:"events_failed"`
	AlertsPublished        int64      `json:"alerts_published"`
	MessagesAcked          int64      `json:"messages_acked"`
	MessagesNaked          int64      `json:"messages_naked"`
	DeliveryErrors         int64      `json:"delivery_errors"`
	MessagesTerminated     int64      `json:"messages_terminated"`
	StoreRestarts          int64      `json:"store_restarts"`
	ObserverReportsDropped int64      `json:"-"`
}

// deliveryGate stops new work but keeps permitted completions until the drain
// deadline. A callback past that deadline leaves the durable input pending.
type deliveryGate struct {
	mu        sync.Mutex
	closed    bool
	abandoned bool
	active    int
	done      chan struct{}
	sub       *nats.Subscription
}

func (g *deliveryGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.active++
	return true
}

func (g *deliveryGate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	if g.closed && g.active == 0 {
		close(g.done)
	}
}

func (g *deliveryGate) attach(sub *nats.Subscription) bool {
	g.mu.Lock()
	if !g.closed && g.sub == nil {
		g.sub = sub
		g.mu.Unlock()
		return true
	}
	g.mu.Unlock()
	_ = sub.Unsubscribe()
	return false
}

func (g *deliveryGate) activeSubscription() *nats.Subscription {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sub
}

func (g *deliveryGate) settle(fn func() error) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.abandoned {
		return false, nil
	}
	return true, fn()
}

func (g *deliveryGate) drain(ctx context.Context) error {
	g.mu.Lock()
	if !g.closed {
		g.closed = true
		g.done = make(chan struct{})
		if g.active == 0 {
			close(g.done)
		}
	}
	sub, done := g.sub, g.done
	g.sub = nil
	g.mu.Unlock()

	// Bound durable admission by the gate, then unbind after the accepted
	// callbacks finish. The existing consumer retains unacknowledged work.
	if sub != nil {
		defer func() { _ = sub.Unsubscribe() }()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.active == 0 {
			return nil
		}
		g.abandoned = true
		return ctx.Err()
	}
}

func (b *EventBus) drainGoEvents(ctx context.Context) error {
	return b.goDeliveries.drain(ctx)
}

func (b *EventBus) drainRustMatches(ctx context.Context) error {
	return b.rustDeliveries.drain(ctx)
}

type deliveryDisposition string

const (
	deliveryAck   deliveryDisposition = "ack"
	deliveryRetry deliveryDisposition = "nak"
	deliveryTerm  deliveryDisposition = "term"
)

func (b *EventBus) settleDelivery(g *deliveryGate, msg *nats.Msg, kind deliveryDisposition) {
	sent, err := g.settle(func() error {
		switch kind {
		case deliveryTerm:
			return msg.Term()
		case deliveryRetry:
			return msg.NakWithDelay(time.Second)
		default:
			return msg.Ack()
		}
	})
	if !sent {
		return
	}
	b.metrics.mu.Lock()
	defer b.metrics.mu.Unlock()
	if err != nil {
		b.metrics.DeliveryErrors++
		b.logger.Warn().Err(err).Str("disposition", string(kind)).Msg("failed to send delivery receipt")
		return
	}
	switch kind {
	case deliveryTerm:
		b.metrics.MessagesTerminated++
	case deliveryRetry:
		b.metrics.MessagesNaked++
	default:
		b.metrics.MessagesAcked++
	}
}

// NewEventBus creates a new EventBus. If cfg.Embedded is true, it starts an embedded NATS server.
func NewEventBus(cfg *BusConfig, logger zerolog.Logger) (*EventBus, error) {
	if !cfg.Embedded {
		return openEventBus(cfg, logger)
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, fmt.Errorf("creating NATS data dir: %w", err)
	}
	if err := RestrictPrivatePath(cfg.DataDir, true); err != nil {
		return nil, fmt.Errorf("securing NATS data dir: %w", err)
	}
	owner, err := ownDataDir(cfg.DataDir, logger)
	if err != nil {
		return nil, err
	}
	bus, err := openEventBus(cfg, logger)
	if err != nil {
		_ = owner.Close()
		return nil, err
	}
	bus.owner = owner
	return bus, nil
}

// ownDataDir keeps a second engine away from the stored events. Two of them
// overwrite each other's records without any error. The lock ends with the
// process, also after a crash.
func ownDataDir(dir string, logger zerolog.Logger) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".in-use"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening the data folder: %w", err)
	}
	err = lockSensorRegistry(f)
	if err == nil {
		return f, nil
	}
	if heldByOther(err) {
		_ = f.Close()
		return nil, fmt.Errorf("another 1-SEC is using the data folder %s. Stop it with \"1sec stop\", or give this one its own bus.data_dir", dir)
	}
	logger.Warn().Err(err).Str("dir", dir).Msg("this disk has no file locks; make sure that only one engine uses the data folder")
	return f, nil
}

func openEventBus(cfg *BusConfig, logger zerolog.Logger) (retBus *EventBus, retErr error) {
	bus := &EventBus{
		reportingEpochMS: time.Now().UnixMilli(),
		logger:           logger.With().Str("component", "event_bus").Logger(),
		subs:             make([]*nats.Subscription, 0),
		metrics:          &BusMetrics{},
	}
	defer func() {
		if retErr != nil {
			if bus.nc != nil {
				bus.nc.Close()
			}
			if ns := bus.server(); ns != nil {
				ns.Shutdown()
				ns.WaitForShutdown()
			}
		}
	}()

	if cfg.Embedded {
		var err error
		bus.token, err = ReadEmbeddedBusToken(cfg.DataDir)
		newToken := err != nil
		if errors.Is(err, errBusToken) {
			bus.logger.Warn().Msg("the saved event bus credential was damaged; creating a new one")
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errBusToken) {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return nil, fmt.Errorf("creating NATS credential: %w", err)
			}
			bus.token = hex.EncodeToString(secret)
		} else if err != nil {
			return nil, err
		}

		bus.embedded, bus.port, bus.dataDir = true, cfg.Port, cfg.DataDir
		if bus.ns, err = bus.startServer(); err != nil {
			return nil, err
		}
		if addr, ok := bus.ns.Addr().(*net.TCPAddr); ok {
			bus.port = addr.Port // a restart must use the same one
		}
		if newToken {
			err = WritePrivateFile(filepath.Join(cfg.DataDir, busTokenFile), []byte(bus.token))
		} else {
			err = RestrictPrivatePath(filepath.Join(cfg.DataDir, busTokenFile), false)
		}
		if err != nil {
			bus.ns.Shutdown()
			return nil, fmt.Errorf("saving the event bus credential: %w", err)
		}
		bus.logger.Info().Int("port", cfg.Port).Msg("embedded NATS server started")
	}

	url := cfg.URL
	if cfg.Embedded {
		url = bus.ns.ClientURL()
	} else {
		bus.token = cfg.Token
		if bus.token == "" {
			bus.token = os.Getenv("ONESEC_NATS_TOKEN")
		}
	}

	nc, err := nats.Connect(url,
		nats.Token(bus.token),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1), // an external broker may be down for hours
		nats.ReconnectWait(time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				bus.logger.Warn().Err(err).Msg("NATS disconnected")
			}
		}),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			bus.logger.Info().Msg("NATS reconnected")
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("connecting to NATS: %w", err)
	}
	bus.nc = nc

	js, err := nc.JetStream()
	if err != nil {
		return nil, fmt.Errorf("creating JetStream context: %w", err)
	}
	bus.js = js

	// Create or update the main security events stream.
	// AddStream returns the existing stream if config matches; if the stream exists
	// with a different config (e.g., after a version upgrade), we update it.
	eventsStreamCfg := &nats.StreamConfig{
		Name:      eventStreamName,
		Subjects:  []string{"sec.events.>"},
		Retention: nats.LimitsPolicy,
		MaxAge:    24 * time.Hour * 7, // 7 days retention
		MaxBytes:  1024 * 1024 * 1024, // 1GB max
		Storage:   nats.FileStorage,
		Discard:   nats.DiscardOld,
	}
	_, err = js.AddStream(eventsStreamCfg)
	if err != nil {
		// Stream may exist with different config from a previous version — try update
		if _, updateErr := js.UpdateStream(eventsStreamCfg); updateErr != nil {
			return nil, fmt.Errorf("creating/updating events stream: %w (original: %v)", updateErr, err)
		}
	}

	// Create or update the alerts stream.
	alertsStreamCfg := &nats.StreamConfig{
		Name:      alertStreamName,
		Subjects:  []string{"sec.alerts.>"},
		Retention: nats.LimitsPolicy,
		MaxAge:    24 * time.Hour * 30, // 30 days retention
		MaxBytes:  512 * 1024 * 1024,   // 512MB max
		Storage:   nats.FileStorage,
		Discard:   nats.DiscardOld,
	}
	_, err = js.AddStream(alertsStreamCfg)
	if err != nil {
		if _, updateErr := js.UpdateStream(alertsStreamCfg); updateErr != nil {
			return nil, fmt.Errorf("creating/updating alerts stream: %w (original: %v)", updateErr, err)
		}
	}

	// Create or update the enforcement responses stream.
	responsesStreamCfg := &nats.StreamConfig{
		Name:      responseStreamName,
		Subjects:  []string{"sec.responses.>"},
		Retention: nats.LimitsPolicy,
		MaxAge:    24 * time.Hour * 30, // 30 days retention
		MaxBytes:  256 * 1024 * 1024,   // 256MB max
		Storage:   nats.FileStorage,
		Discard:   nats.DiscardOld,
	}
	_, err = js.AddStream(responsesStreamCfg)
	if err != nil {
		if _, updateErr := js.UpdateStream(responsesStreamCfg); updateErr != nil {
			return nil, fmt.Errorf("creating/updating responses stream: %w (original: %v)", updateErr, err)
		}
	}

	if bus.embedded {
		bus.returnInterrupted()
		bus.watchStop, bus.watchDone = make(chan struct{}), make(chan struct{})
		go bus.watchStorage()
	}
	bus.logger.Info().Str("url", url).Msg("connected to NATS JetStream")
	return bus, nil
}

const busTokenFile = "connection.token"

var errBusToken = errors.New("invalid embedded NATS credential")

// ReadEmbeddedBusToken lets same-account collectors join the running instance.
func ReadEmbeddedBusToken(dataDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dataDir, busTokenFile))
	if err != nil {
		return "", fmt.Errorf("reading embedded NATS credential (start the engine first): %w", err)
	}
	if token := strings.TrimSpace(string(data)); len(token) == 64 {
		return token, nil
	}
	return "", errBusToken
}

// PublishEvent publishes a SecurityEvent to the event bus.
func (b *EventBus) PublishEvent(event *SecurityEvent) error {
	CanonicalizeEventRouting(event)
	if event.Sensor != nil {
		a := event.sensorAuthority
		if a == nil || b.sensors == nil || a.registry != b.sensors {
			return fmt.Errorf("unverified sensor provenance")
		}
		r := a.registry
		r.mu.RLock()
		record, ok := r.records[a.id]
		if !ok || !r.activeLocked(record, a.credential) {
			r.mu.RUnlock()
			return fmt.Errorf("inactive sensor provenance")
		}
		err := r.signLocked(event)
		r.mu.RUnlock()
		if err != nil {
			return err
		}
	}

	data, err := event.Marshal()
	if err != nil {
		return fmt.Errorf("marshaling event: %w", err)
	}

	subject := fmt.Sprintf("sec.events.%s.%s", event.Module, event.Type)
	_, err = b.js.Publish(subject, data)
	if err != nil {
		b.metrics.mu.Lock()
		b.metrics.EventsFailed++
		b.metrics.mu.Unlock()
		return fmt.Errorf("publishing event to %s: %w", subject, err)
	}

	b.metrics.mu.Lock()
	b.metrics.EventsPublished++
	b.metrics.mu.Unlock()

	b.logger.Debug().
		Str("event_id", event.ID).
		Str("subject", subject).
		Str("severity", event.Severity.String()).
		Msg("event published")

	return nil
}

// PublishAlert publishes an Alert to the alert stream.
func (b *EventBus) PublishAlert(alert *Alert) error {
	_, err := b.publishAlert(alert)
	return err
}

const (
	alertStreamName    = "SECURITY_ALERTS"
	eventStreamName    = "SECURITY_EVENTS"
	responseStreamName = "SECURITY_RESPONSES"
)

// publishRustAlert returns a validated stored observation when the broker
// already has this projection. Storage is not proof of local handler delivery.
func (b *EventBus) publishRustAlert(ctx context.Context, alert *Alert) (*Alert, error) {
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	messageID := "rust-match:" + alert.ID
	ack, err := b.publishAlert(alert, nats.Context(deadline), nats.MsgId(messageID), nats.ExpectStream(alertStreamName))
	if err != nil || !ack.Duplicate {
		return nil, err
	}

	raw, err := b.js.GetMsg(alertStreamName, ack.Sequence, nats.Context(deadline))
	if err != nil {
		return nil, fmt.Errorf("reading the acknowledged Rust alert: %w", err)
	}
	if ack.Stream != alertStreamName || raw.Sequence != ack.Sequence || raw.Header.Get(nats.MsgIdHdr) != messageID {
		return nil, fmt.Errorf("acknowledged Rust alert receipt does not match persisted provenance")
	}
	stored, status, err := decodeStoredAlert(raw.Data)
	if err != nil {
		return nil, fmt.Errorf("decoding the acknowledged Rust alert: %w", err)
	}
	if stored.ID != alert.ID || stored.Type != "rust_pattern_match" || status != AlertStatusOpen.String() ||
		len(stored.EventIDs) != 1 || len(alert.EventIDs) != 1 || stored.EventIDs[0] != alert.EventIDs[0] ||
		raw.Subject != alertSubject(stored) {
		return nil, fmt.Errorf("acknowledged Rust alert does not match persisted identity")
	}
	stored.alertStreamStored = true
	return stored, nil
}

func alertSubject(alert *Alert) string {
	return fmt.Sprintf("sec.alerts.%s.%s", alert.Module, alert.Severity.String())
}

func (b *EventBus) publishAlert(alert *Alert, opts ...nats.PubOpt) (*nats.PubAck, error) {
	if b == nil || b.js == nil {
		return nil, errors.New("alert store is unavailable")
	}
	data, err := alert.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshaling alert: %w", err)
	}
	subject := alertSubject(alert)
	ack, err := b.js.Publish(subject, data, opts...)
	if err != nil {
		return nil, fmt.Errorf("publishing alert to %s: %w", subject, err)
	}
	if ack == nil {
		return nil, fmt.Errorf("publishing alert to %s returned no storage receipt", subject)
	}
	if !ack.Duplicate {
		b.metrics.mu.Lock()
		b.metrics.AlertsPublished++
		b.metrics.mu.Unlock()
	}
	return ack, nil
}

// startObserverReports is engine-owned. Standalone collectors never
// acquire the engine's local reporting directory.
func (b *EventBus) startObserverReports(cfg BusConfig) error {
	if cfg.DataDir == "" {
		return errors.New("observation reporting needs a local bus data directory")
	}
	// Keeping a broker-specific namespace prevents an endpoint change from
	// silently forwarding reports stored for a different destination.
	identity := "external:" + cfg.URL
	if cfg.Embedded {
		identity = "embedded"
	}
	key := sha256.Sum256([]byte(identity))
	dir := filepath.Join(cfg.DataDir, fmt.Sprintf("observer-outbox-v1-%x", key[:12]))
	out, err := newObserverOutbox(dir, defaultObserverReportLimits(), b.publishObserverReport, b.logger)
	if err != nil {
		return err
	}
	b.observerReports = out
	return nil
}

func (b *EventBus) publishObserverReport(ctx context.Context, record observerReport) (bool, error) {
	stream, subject, id, err := record.destination()
	if err != nil {
		return false, err
	}
	if !b.IsConnected() {
		return false, nats.ErrDisconnected
	}
	ack, err := b.js.Publish(subject, record.Data, nats.Context(ctx), nats.RetryAttempts(0), nats.MsgId(id), nats.ExpectStream(stream))
	if err != nil {
		return false, err
	}
	if ack == nil || ack.Stream != stream || ack.Sequence == 0 {
		return false, errors.New("observer report has no matching broker storage receipt")
	}
	if record.Kind == "alert" && !ack.Duplicate {
		b.metrics.mu.Lock()
		b.metrics.AlertsPublished++
		b.metrics.mu.Unlock()
	}
	return ack.Duplicate, nil
}

func (b *EventBus) submitObserver(record observerReport, formatErr error) {
	if b.observerReports == nil {
		b.metrics.mu.Lock()
		b.metrics.ObserverReportsDropped++
		b.metrics.mu.Unlock()
		return
	}
	if formatErr != nil {
		b.observerReports.reject()
		return
	}
	// Failure/overflow is visible in metrics; it must not undo a decision or
	// make durable input retry just to recover an observer projection.
	_ = b.observerReports.offer(record)
}

func (b *EventBus) reportPipelineAlert(alert *Alert) {
	if alert.alertStreamStored {
		return
	}
	data, err := alert.Marshal()
	b.submitObserver(observerReport{Kind: "alert", ID: alert.ID, Module: alert.Module, Suffix: alert.Severity.String(), Data: data}, err)
}

func (b *EventBus) reportResponse(record *ResponseRecord) {
	data, err := json.Marshal(record)
	b.submitObserver(observerReport{Kind: "response", ID: record.ID, Module: record.Module, Suffix: string(record.Action), Data: data}, err)
}

// How long an event may stay unanswered before it is delivered again. Tests shorten it.
var busAckWait = 2 * time.Minute

const (
	engineEventsConsumer     = "1sec-engine-events"
	archiveEventsConsumer    = "1sec-cold-archive-events"
	archiveAlertsConsumer    = "1sec-cold-archive-alerts"
	archiveResponsesConsumer = "1sec-cold-archive-responses"
	busEnginePending         = 128 // almost a second for each event
	busDefaultPending        = 1000
)

// returnInterrupted hands out at once what a crashed engine still held. Nobody
// else can hold it: this process owns the store and has no subscription yet.
// Without this, detection would wait for busAckWait to pass. What was already
// returned once keeps that wait, so an event that crashes the engine cannot
// restart it in a tight loop.
func (b *EventBus) returnInterrupted() {
	var held []*nats.ConsumerInfo
	for _, c := range [][2]string{
		{eventStreamName, engineEventsConsumer}, {rustMatchesStream, rustMatchesConsumer},
		{eventStreamName, archiveEventsConsumer}, {alertStreamName, archiveAlertsConsumer}, {responseStreamName, archiveResponsesConsumer},
	} {
		info, err := b.js.ConsumerInfo(c[0], c[1])
		if err != nil || info.NumAckPending == 0 || info.NumRedelivered > 0 {
			continue
		}
		short := info.Config
		short.AckWait = time.Millisecond
		if _, err := b.js.UpdateConsumer(c[0], &short); err == nil {
			held = append(held, info)
		}
	}
	if len(held) == 0 {
		return
	}
	time.Sleep(300 * time.Millisecond) // the store looks for overdue events 100 ms after the change
	for _, info := range held {
		if _, err := b.js.UpdateConsumer(info.Stream, &info.Config); err != nil {
			b.logger.Warn().Err(err).Str("consumer", info.Name).Msg("restoring the delivery setting; subscribing sets it again")
		}
		b.logger.Info().Str("consumer", info.Name).Int("records", info.NumAckPending).Msg("continuing records that were in work when the engine stopped")
	}
}

// Subscribe creates a durable subscription to a subject pattern.
func (b *EventBus) Subscribe(subject, durableName string, handler func(msg *nats.Msg)) error {
	_, err := b.subscribe(subject, durableName, handler)
	return err
}

func (b *EventBus) subscribe(subject, durableName string, handler func(msg *nats.Msg), timeout ...nats.ContextOpt) (*nats.Subscription, error) {
	opts := []nats.SubOpt{nats.ManualAck()}
	// A NATS Subscribe context owns the lifetime of the subscription, not
	// just its attachment. Restrict the attempt deadline to management
	// requests; Bind uses the client's own bounded lookup and the gate owns
	// subscription shutdown.
	var management []nats.JSOpt
	for _, deadline := range timeout {
		management = append(management, deadline)
	}
	if durableName != "" {
		// Own durable consumers explicitly. A library-created consumer is deleted
		// by Unsubscribe, discarding its pending/retry state on normal shutdown.
		stream, err := b.js.StreamNameBySubject(subject, management...)
		if err != nil {
			return nil, fmt.Errorf("finding stream for %s: %w", subject, err)
		}
		// The broker resends what is not confirmed in time, and detectors would
		// count a resent event twice. Hand over few enough events at once that
		// the last of them is reached long before that.
		waiting := busDefaultPending
		if durableName == engineEventsConsumer {
			waiting = busEnginePending
		}
		if info, err := b.js.ConsumerInfo(stream, durableName, management...); errors.Is(err, nats.ErrConsumerNotFound) {
			if _, err := b.js.AddConsumer(stream, &nats.ConsumerConfig{
				Durable: durableName, DeliverSubject: nats.NewInbox(),
				FilterSubject: subject, DeliverPolicy: nats.DeliverNewPolicy,
				AckPolicy: nats.AckExplicitPolicy, AckWait: busAckWait, MaxAckPending: waiting,
			}, management...); err != nil {
				return nil, fmt.Errorf("creating consumer %s: %w", durableName, err)
			}
		} else if err != nil {
			return nil, fmt.Errorf("reading consumer %s: %w", durableName, err)
		} else if info.Config.AckWait != busAckWait || info.Config.MaxAckPending != waiting { // from an earlier version
			changed := info.Config
			changed.AckWait, changed.MaxAckPending = busAckWait, waiting
			if _, err := b.js.UpdateConsumer(stream, &changed, management...); err != nil {
				b.logger.Warn().Err(err).Str("consumer", durableName).Msg("an older delivery setting stays in use")
			}
		}
		opts = append(opts, nats.Bind(stream, durableName))
	} else {
		opts = append(opts, nats.DeliverNew(), nats.AckExplicit())
	}
	sub, err := b.js.Subscribe(subject, handler, opts...)
	if err != nil {
		return nil, fmt.Errorf("subscribing to %s: %w", subject, err)
	}

	b.mu.Lock()
	b.subs = append(b.subs, sub)
	b.mu.Unlock()

	b.logger.Debug().Str("subject", subject).Str("durable", durableName).Msg("subscribed")
	return sub, nil
}

// SubscribeToAllEvents subscribes to all security events with a durable consumer.
func (b *EventBus) SubscribeToAllEvents(handler func(event *SecurityEvent)) error {
	sub, err := b.subscribe("sec.events.>", engineEventsConsumer, func(msg *nats.Msg) {
		if !b.goDeliveries.enter() {
			return
		}
		defer b.goDeliveries.leave()
		event, err := UnmarshalSecurityEvent(msg.Data)
		if err != nil {
			// Decoding the same stored bytes again will not repair the record.
			// Term ends this consumer's retry; the limits-retention stream keeps
			// the original bytes subject to its configured age and size bounds.
			b.logger.Error().Str("subject", msg.Subject).Msg("invalid security event; retaining source record without retry")
			b.settleDelivery(&b.goDeliveries, msg, deliveryTerm)
			return
		}
		if event.Sensor != nil || strings.HasPrefix(event.ID, "sensor-") || strings.HasPrefix(event.Source, "sensor/") {
			if b.sensors == nil || !b.sensors.VerifyEvent(event) {
				b.logger.Warn().Str("event_id", event.ID).Msg("rejected invalid or inactive sensor event")
				b.settleDelivery(&b.goDeliveries, msg, deliveryTerm)
				return
			}
		}
		handler(event)
		b.settleDelivery(&b.goDeliveries, msg, deliveryAck)
	})
	if err == nil {
		b.goDeliveries.attach(sub)
	}
	return err
}

// Close shuts down the event bus. It is safe to call more than once.
func (b *EventBus) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		if b.observerReports != nil {
			b.observerReports.cancel()
		}
		b.mu.Lock()
		for _, sub := range b.subs {
			_ = sub.Unsubscribe()
		}
		b.subs = nil
		b.mu.Unlock()

		if b.watchStop != nil {
			close(b.watchStop)
			<-b.watchDone
			b.watchStop = nil
		}
		if b.nc != nil {
			b.nc.Close()
		}

		if ns := b.server(); ns != nil {
			ns.Shutdown()
			ns.WaitForShutdown()
			b.logger.Info().Msg("embedded NATS server stopped")
		}
		if b.owner != nil {
			_ = b.owner.Close()
			b.owner = nil
		}
	})

	return nil
}

// IsConnected returns true if the NATS connection is active.
func (b *EventBus) IsConnected() bool {
	return b.nc != nil && b.nc.IsConnected()
}

const (
	rustMatchesStream   = "SECURITY_MATCH_RESULTS"
	rustMatchesConsumer = "1sec-rust-matches"
	rustMatchesSubject  = "sec.matches.>"
)

// verifyRustMatchBinding observes both ends of the actual binding. Neither
// transport connectivity nor the process PID proves an active JetStream
// consumer, and even this check does not prove the Rust scanner has input.
func (b *EventBus) verifyRustMatchBinding(ctx context.Context) bool {
	sub := b.rustDeliveries.activeSubscription()
	if !b.IsConnected() || !sub.IsValid() {
		return false
	}
	info, err := b.js.ConsumerInfo(rustMatchesStream, rustMatchesConsumer, nats.Context(ctx))
	return err == nil && info != nil && info.PushBound && sub.IsValid() &&
		info.Config.DeliverSubject == sub.Subject && info.Config.FilterSubject == rustMatchesSubject
}

// SubscribeToRustMatches subscribes to pattern match results published by the
// Rust sidecar engine on sec.matches.>. Uses a durable consumer with explicit
// ack for reliable delivery. The SECURITY_MATCH_RESULTS stream is created by
// the Rust engine, but we ensure it exists here too in case Go starts first.
func (b *EventBus) SubscribeToRustMatches(ctx context.Context, handler func(data []byte, receipt uint64) deliveryDisposition) error {
	deadline := nats.Context(ctx)
	// Ensure the match results stream exists (Rust also creates it, but Go may start first)
	matchStreamCfg := &nats.StreamConfig{
		Name:      rustMatchesStream,
		Subjects:  []string{rustMatchesSubject},
		Retention: nats.LimitsPolicy,
		MaxAge:    24 * time.Hour * 7, // 7 days
		MaxBytes:  512 * 1024 * 1024,  // 512MB
		Storage:   nats.FileStorage,
		Discard:   nats.DiscardOld,
	}
	// Do not rewrite retention and duplicate settings on an existing stream.
	// Both processes may create it; a failed bind can reattach after startup.
	_, err := b.js.StreamInfo(matchStreamCfg.Name, deadline)
	if errors.Is(err, nats.ErrStreamNotFound) {
		_, err = b.js.AddStream(matchStreamCfg, deadline)
	}
	if err != nil {
		return fmt.Errorf("opening match results stream: %w", err)
	}

	sub, err := b.subscribe(rustMatchesSubject, rustMatchesConsumer, func(msg *nats.Msg) {
		if !b.rustDeliveries.enter() {
			return
		}
		defer b.rustDeliveries.leave()
		metadata, err := msg.Metadata()
		if err != nil {
			b.logger.Warn().Err(err).Msg("Rust match is missing broker delivery metadata")
			b.settleDelivery(&b.rustDeliveries, msg, deliveryRetry)
			return
		}
		disposition := handler(msg.Data, metadata.Sequence.Stream)
		b.settleDelivery(&b.rustDeliveries, msg, disposition)
	}, deadline)
	if err != nil {
		return err
	}
	if !b.rustDeliveries.attach(sub) {
		return fmt.Errorf("rust match receiver is not accepting new bindings")
	}
	return nil
}

// GetMetrics returns a snapshot of bus metrics.
func (b *EventBus) GetMetrics() map[string]int64 {
	b.metrics.mu.Lock()
	metrics := map[string]int64{
		// Identify this bus lifetime independently of optional observer reporting.
		"bus_epoch_ms":               b.reportingEpochMS,
		"events_published":           b.metrics.EventsPublished,
		"events_failed":              b.metrics.EventsFailed,
		"alerts_published":           b.metrics.AlertsPublished,
		"messages_acked":             b.metrics.MessagesAcked,
		"messages_naked":             b.metrics.MessagesNaked,
		"messages_terminated":        b.metrics.MessagesTerminated,
		"delivery_errors":            b.metrics.DeliveryErrors,
		"store_restarts":             b.metrics.StoreRestarts,
		"observer_reports_available": 0,
		"observer_reports_rejected":  b.metrics.ObserverReportsDropped,
	}
	b.metrics.mu.Unlock()
	if b.observerReports != nil {
		s := b.observerReports.stats()
		metrics["observer_reports_available"] = 1
		metrics["observer_reports_epoch_ms"] = b.reportingEpochMS
		metrics["observer_reports_capacity"] = int64(b.observerReports.limits.records)
		metrics["observer_reports_capacity_bytes"] = b.observerReports.limits.bytes
		metrics["observer_reports_pending"] = s.pending
		metrics["observer_reports_pending_bytes"] = s.pendingBytes
		metrics["observer_reports_oldest_seconds"] = s.oldestSeconds
		metrics["observer_reports_durable"] = s.durable
		metrics["observer_reports_recovered"] = s.recovered
		metrics["observer_reports_confirmed"] = s.confirmed
		metrics["observer_reports_duplicate_receipts"] = s.duplicates
		metrics["observer_reports_rejected"] += s.rejected
		metrics["observer_reports_retry_errors"] = s.retries
		metrics["observer_reports_blocked"] = 0
		if s.blocked {
			metrics["observer_reports_blocked"] = 1
		}
	}
	return metrics
}
