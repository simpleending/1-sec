package core

import (
	"sync"
	"testing"

	"github.com/rs/zerolog"
)

func TestEventBusCloseIsIdempotentAndRaceSafe(t *testing.T) {
	cfg := &BusConfig{
		Embedded: true,
		Port:     -1, // random port
		DataDir:  t.TempDir(),
	}
	bus, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatalf("NewEventBus failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := bus.Close(); err != nil {
				t.Errorf("concurrent Close returned error: %v", err)
			}
		}()
	}
	wg.Wait()

	// Sequential second close after concurrent closes must also succeed cleanly.
	if err := bus.Close(); err != nil {
		t.Fatalf("second Close returned error: %v", err)
	}

	// Nil receiver must not panic.
	var nilBus *EventBus
	if err := nilBus.Close(); err != nil {
		t.Fatalf("nil Close returned error: %v", err)
	}
}
