package amqpbatch

import (
	"context"
	"errors"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

// ErrBrokerDisconnected is returned by Run when the RabbitMQ deliveries
// channel closes unexpectedly without caller context cancellation.
var ErrBrokerDisconnected = errors.New("amqpbatch: broker disconnected")

// Run collects RabbitMQ deliveries into slices up to batchSize or batchTimeout,
// invoking flush for each accumulated batch. On ctx cancellation it drains remaining
// deliveries using a 5-second detached context and returns nil. On unexpected
// channel closure it drains remaining deliveries and returns ErrBrokerDisconnected.
func Run(
	ctx context.Context,
	deliveries <-chan amqp.Delivery,
	batchSize int,
	batchTimeout time.Duration,
	flush func(flushCtx context.Context, batch []amqp.Delivery),
) error {
	if batchSize < 1 {
		batchSize = 1
	}
	if batchTimeout <= 0 {
		batchTimeout = 200 * time.Millisecond
	}

	batch := make([]amqp.Delivery, 0, batchSize)
	timer := time.NewTimer(batchTimeout)
	defer timer.Stop()

	doFlush := func() {
		if len(batch) == 0 {
			return
		}
		toProcess := make([]amqp.Delivery, len(batch))
		copy(toProcess, batch)
		batch = batch[:0]

		flushCtx := ctx
		var cancel context.CancelFunc
		if flushCtx.Err() != nil {
			flushCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		}
		flush(flushCtx, toProcess)
		if cancel != nil {
			cancel()
		}
	}

	for {
		select {
		case <-ctx.Done():
			doFlush()
			return nil
		case d, ok := <-deliveries:
			if !ok {
				doFlush()
				if ctx.Err() != nil {
					return nil
				}
				return ErrBrokerDisconnected
			}
			if len(batch) == 0 {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(batchTimeout)
			}
			batch = append(batch, d)
			if len(batch) >= batchSize {
				doFlush()
			}
		case <-timer.C:
			doFlush()
		}
	}
}

// Retry executes fn up to 1 + maxRetries times using exponential backoff between retries.
// Negative maxRetries defaults to 3 retries; maxRetries == 0 runs a single attempt.
func Retry(ctx context.Context, maxRetries int, baseBackoff time.Duration, fn func(context.Context) error) error {
	if maxRetries < 0 {
		maxRetries = 3
	}
	if baseBackoff <= 0 {
		baseBackoff = 100 * time.Millisecond
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			shift := min(attempt-1, 10)
			delay := baseBackoff * (1 << shift)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		lastErr = fn(ctx)
		if lastErr == nil {
			return nil
		}
	}
	return lastErr
}
