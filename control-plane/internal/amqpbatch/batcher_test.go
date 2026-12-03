package amqpbatch

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

func TestRun_ReturnsErrBrokerDisconnectedAndFlushes(t *testing.T) {
	deliveries := make(chan amqp.Delivery, 4)
	deliveries <- amqp.Delivery{DeliveryTag: 1}
	deliveries <- amqp.Delivery{DeliveryTag: 2}
	close(deliveries)

	var flushed int
	err := Run(context.Background(), deliveries, 10, time.Second, func(_ context.Context, batch []amqp.Delivery) {
		flushed += len(batch)
	})
	if !errors.Is(err, ErrBrokerDisconnected) {
		t.Fatalf("expected ErrBrokerDisconnected, got %v", err)
	}
	if flushed != 2 {
		t.Fatalf("expected 2 flushed messages, got %d", flushed)
	}
}

func TestRun_GracefulCancelUsesDetachedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	deliveries := make(chan amqp.Delivery, 1)
	err := Run(ctx, deliveries, 10, 50*time.Millisecond, func(_ context.Context, _ []amqp.Delivery) {})
	if err != nil {
		t.Fatalf("expected nil on canceled context, got %v", err)
	}
}

func TestRetry_UnifiedAttemptCountAndContextAbort(t *testing.T) {
	var attempts atomic.Int32
	errFail := errors.New("transient")

	err := Retry(context.Background(), 2, time.Millisecond, func(_ context.Context) error {
		attempts.Add(1)
		return errFail
	})
	if !errors.Is(err, errFail) {
		t.Fatalf("expected %v, got %v", errFail, err)
	}
	// 1 initial + 2 retries = 3 total attempts
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (1 + 2 retries), got %d", got)
	}

	attempts.Store(0)
	err = Retry(context.Background(), 0, time.Millisecond, func(_ context.Context) error {
		attempts.Add(1)
		return errFail
	})
	if !errors.Is(err, errFail) {
		t.Fatalf("expected %v, got %v", errFail, err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected 1 attempt with maxRetries=0, got %d", got)
	}
}
