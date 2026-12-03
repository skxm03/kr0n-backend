package audit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
)

type testSink struct {
	mu     sync.Mutex
	events []pkgAudit.Event
}

func (s *testSink) Name() string { return "test-sink" }

func (s *testSink) WriteBatch(_ context.Context, events []pkgAudit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, events...)
	return nil
}

func (s *testSink) Close() error { return nil }

func (s *testSink) Events() []pkgAudit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]pkgAudit.Event, len(s.events))
	copy(out, s.events)
	return out
}

func TestBatchProcessor_ReturnsErrBrokerDisconnectedOnUnexpectedChannelClose(t *testing.T) {
	sink := &testSink{}
	bp := NewBatchProcessor(sink, BatchConfig{
		BatchSize:    10,
		BatchTimeout: 100 * time.Millisecond,
	})

	deliveries := make(chan amqp.Delivery, 5)

	// Close the deliveries channel without canceling ctx
	close(deliveries)

	ctx := context.Background()
	err := bp.Run(ctx, deliveries)
	if !errors.Is(err, ErrBrokerDisconnected) {
		t.Fatalf("expected ErrBrokerDisconnected on premature channel closure, got: %v", err)
	}
}

func TestBatchProcessor_ReturnsNilOnGracefulContextCancel(t *testing.T) {
	sink := &testSink{}
	bp := NewBatchProcessor(sink, BatchConfig{
		BatchSize:    10,
		BatchTimeout: 100 * time.Millisecond,
	})

	deliveries := make(chan amqp.Delivery, 5)
	ctx, cancel := context.WithCancel(context.Background())

	// Cancel context first
	cancel()

	err := bp.Run(ctx, deliveries)
	if err != nil {
		t.Fatalf("expected nil on graceful context cancel, got: %v", err)
	}
}

type mockAck struct{}

func (m *mockAck) Ack(_ uint64, _ bool) error          { return nil }
func (m *mockAck) Nack(_ uint64, _ bool, _ bool) error { return nil }
func (m *mockAck) Reject(_ uint64, _ bool) error       { return nil }

func TestBatchProcessor_FlushesQueuedBatchBeforeBrokerDisconnected(t *testing.T) {
	sink := &testSink{}
	bp := NewBatchProcessor(sink, BatchConfig{
		BatchSize:    10,
		BatchTimeout: 5 * time.Second, // Long timeout: flush must be triggered by channel closure
	})

	deliveries := make(chan amqp.Delivery, 5)
	evBody := []byte(`{"service":"auth","action":"user.login","target":{"type":"user","id":"u-1"}}`)
	deliveries <- amqp.Delivery{Acknowledger: &mockAck{}, DeliveryTag: 1, Body: evBody}
	deliveries <- amqp.Delivery{Acknowledger: &mockAck{}, DeliveryTag: 2, Body: evBody}
	close(deliveries)

	ctx := context.Background()
	err := bp.Run(ctx, deliveries)
	if !errors.Is(err, ErrBrokerDisconnected) {
		t.Fatalf("expected ErrBrokerDisconnected, got: %v", err)
	}

	events := sink.Events()
	if len(events) != 2 {
		t.Fatalf("expected 2 flushed events before disconnection return, got %d", len(events))
	}
}

type trackingAck struct {
	mu      sync.Mutex
	acked   map[uint64]bool
	nacked  map[uint64]bool
	requeue map[uint64]bool
}

func newTrackingAck() *trackingAck {
	return &trackingAck{
		acked:   make(map[uint64]bool),
		nacked:  make(map[uint64]bool),
		requeue: make(map[uint64]bool),
	}
}

func (a *trackingAck) Ack(tag uint64, _ bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.acked[tag] = true
	return nil
}

func (a *trackingAck) Nack(tag uint64, _ bool, rq bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nacked[tag] = true
	a.requeue[tag] = rq
	return nil
}

func (a *trackingAck) Reject(tag uint64, rq bool) error { return a.Nack(tag, false, rq) }

type partialFailSink struct {
	calls int
}

func (s *partialFailSink) Name() string { return "partial-fail-sink" }
func (s *partialFailSink) Close() error { return nil }
func (s *partialFailSink) WriteBatch(_ context.Context, events []pkgAudit.Event) error {
	s.calls++
	if s.calls == 1 {
		// index 0 succeeds, index 1 permanent error (DLQ), index 2 transient error (retried)
		return &BatchWriteError{
			Permanent: map[int]error{1: errors.New("23503 fk violation")},
			Transient: map[int]error{2: errors.New("deadlock")},
		}
	}
	// On retry only index 2 remains and succeeds
	return nil
}

func TestBatchProcessor_IsolatesPoisonRowAndRetriesTransientOnly(t *testing.T) {
	sink := &partialFailSink{}
	bp := NewBatchProcessor(sink, BatchConfig{
		BatchSize:    10,
		BatchTimeout: 50 * time.Millisecond,
		MaxRetries:   2,
		RetryBackoff: time.Millisecond,
	})

	ack := newTrackingAck()
	evBody := []byte(`{"service":"auth","action":"user.login","target":{"type":"user","id":"u-1"}}`)
	batch := []amqp.Delivery{
		{Acknowledger: ack, DeliveryTag: 1, Body: evBody},
		{Acknowledger: ack, DeliveryTag: 2, Body: evBody},
		{Acknowledger: ack, DeliveryTag: 3, Body: evBody},
	}

	bp.ProcessBatch(context.Background(), batch)

	if sink.calls != 2 {
		t.Fatalf("expected 2 sink calls (1 initial + 1 retry for transient row), got %d", sink.calls)
	}
	if !ack.acked[1] || !ack.acked[3] {
		t.Fatalf("expected tags 1 and 3 to be Acked, got acked=%v", ack.acked)
	}
	if !ack.nacked[2] || ack.requeue[2] {
		t.Fatalf("expected poison tag 2 to be Nacked to DLQ (requeue=false), got nacked=%v requeue=%v", ack.nacked, ack.requeue)
	}
}

func TestBatchProcessor_RequeuesOnContextCancel(t *testing.T) {
	bp := NewBatchProcessor(&partialFailSink{}, BatchConfig{MaxRetries: 2, RetryBackoff: time.Millisecond})
	ack := newTrackingAck()
	evBody := []byte(`{"service":"auth","action":"user.login","target":{"type":"user","id":"u-1"}}`)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	bp.ProcessBatch(canceledCtx, []amqp.Delivery{
		{Acknowledger: ack, DeliveryTag: 9, Body: evBody},
	})

	if !ack.nacked[9] || !ack.requeue[9] {
		t.Fatalf("expected tag 9 to be Nacked with requeue=true on canceled context, got nacked=%v requeue=%v", ack.nacked, ack.requeue)
	}
}
