package main

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// Records that were received before the engine is told to stop must be stored.
func TestSyslogRecordsAreStoredBeforeTheEngineStops(t *testing.T) {
	port := func() int {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	cfg := core.DefaultConfig()
	cfg.Bus.Port, cfg.Bus.DataDir = -1, t.TempDir()
	cfg.Server.Host, cfg.Server.Port = "127.0.0.1", freePort(t)
	cfg.Logging.Level = "error"
	cfg.RustEngine.Enabled, cfg.Alerts.EnableConsole = false, false
	cfg.Collectors.Enabled, cfg.Cloud.Enabled = false, false
	cfg.Enforcement = nil
	cfg.Syslog.Enabled, cfg.Syslog.Protocol = true, "udp"
	cfg.Syslog.Host, cfg.Syslog.Port = "127.0.0.1", port()
	for name, m := range cfg.Modules {
		m.Enabled = false
		cfg.Modules[name] = m
	}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	// Join the test goroutine on every exit, before TempDir removes its files.
	defer func() {
		stop()
		<-done
	}()
	// A read deadline on UDP is not evidence that a listener has bound: an
	// unanswered packet can time out before the engine finishes starting.
	ready := make(chan struct{})
	go func() {
		defer close(done)
		runErr = runEngineForInstallation(ctx, engine, true, nil, func() { close(ready) })
	}()
	select {
	case <-ready:
	case <-done:
		t.Fatalf("engine stopped before syslog became ready: %v", runErr)
	case <-time.After(20 * time.Second):
		t.Fatal("syslog did not start within 20 seconds")
	case <-t.Context().Done():
		t.Fatal("test cancelled before syslog became ready")
	}
	c, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", cfg.Syslog.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const sent = 4000
	const record = "<34>1 2026-12-25T00:00:00Z host app - - - record %d"
	start := time.Now()
	for i := range sent {
		if _, err := fmt.Fprintf(c, record, i); err != nil {
			t.Fatalf("sending fixture record %d: %v", i, err)
		}
		if i%100 == 99 { // Linux keeps only a few hundred datagrams for a reader
			time.Sleep(2 * time.Millisecond)
		}
	}
	time.Sleep(50 * time.Millisecond) // the reader takes them into memory
	stop()
	<-done
	if runErr != nil {
		t.Fatal(runErr)
	}
	if engine.Bus.IsConnected() {
		t.Fatal("embedded bus still connected after shutdown")
	}
	metrics := engine.Bus.GetMetrics()
	if metrics["events_failed"] != 0 {
		t.Errorf("%d records were lost while the engine stopped", metrics["events_failed"])
	}
	// The operating system itself may drop a few datagrams of a burst.
	if metrics["events_published"] < sent*9/10 {
		t.Errorf("%d of %d records were published", metrics["events_published"], sent)
	}
	elapsed := time.Since(start).Round(time.Millisecond)
	// A successful publish counter cannot prove that the store survived shutdown.
	// Only reopen this test's temporary store, after the engine has fully stopped.
	want := make(map[string]bool, sent)
	for i := range sent {
		want[fmt.Sprintf(record, i)] = true
	}
	unique := checkShutdownStore(t, cfg.Bus.DataDir, want)
	if int64(unique) != metrics["events_published"] || unique < sent*9/10 {
		t.Fatalf("published %d, recovered %d unique records out of %d", metrics["events_published"], unique, sent)
	}
	t.Logf("sent=%d published=%d failed=%d unique_after_reopen=%d send_through_shutdown=%s", sent, metrics["events_published"], metrics["events_failed"], unique, elapsed)
}

// Read each stored sequence directly. No new network listener, delivery retries,
// or reuse of the engine's counters or consumer position.
func checkShutdownStore(t *testing.T, dir string, want map[string]bool) int {
	t.Helper()
	store, err := server.NewServer(&server.Options{
		DontListen: true, NoLog: true, NoSigs: true,
		JetStream: true, StoreDir: dir, JetStreamMaxStore: 4 << 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.Start()
	defer func() {
		store.Shutdown()
		store.WaitForShutdown()
	}()
	if !store.ReadyForConnections(10 * time.Second) {
		t.Fatal("could not reopen the fixture store")
	}
	nc, err := nats.Connect(nats.DefaultURL, nats.InProcessServer(store), nats.NoReconnect())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := nc.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	const stream = "SECURITY_EVENTS"
	info, err := js.StreamInfo(stream)
	if err != nil {
		t.Fatal(err)
	}
	state := info.State
	if state.Msgs == 0 || state.Msgs > uint64(len(want)) || state.FirstSeq != 1 || state.LastSeq != state.Msgs {
		t.Fatalf("unexpected fixture stream: %d records, sequence %d..%d", state.Msgs, state.FirstSeq, state.LastSeq)
	}
	total := len(want)
	for seq := uint64(1); seq <= state.LastSeq; seq++ {
		msg, err := js.GetMsg(stream, seq)
		if err != nil {
			t.Fatalf("reading stored sequence %d: %v", seq, err)
		}
		event, err := core.UnmarshalSecurityEvent(msg.Data)
		if err != nil {
			t.Fatalf("decoding stored sequence %d: %v", seq, err)
		}
		raw := string(event.RawData)
		if !want[raw] {
			t.Fatalf("duplicate or unexpected fixture record at sequence %d", seq)
		}
		delete(want, raw)
	}
	return total - len(want)
}
