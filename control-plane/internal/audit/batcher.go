package audit

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/skxm03/kr0n-backend/control-plane/internal/amqpbatch"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
)

// ErrBrokerDisconnected is returned by BatchProcessor.Run when the RabbitMQ deliveries
// channel is closed prematurely without caller context cancellation.
var ErrBrokerDisconnected = amqpbatch.ErrBrokerDisconnected

// BatchConfig configures stateless batch accumulation and sink retry behavior.
type BatchConfig struct {
	BatchSize    int
	BatchTimeout time.Duration
	MaxRetries   int
	RetryBackoff time.Duration
}

// BatchProcessor statelessly collects RabbitMQ deliveries into batches, runs them through
// transformers, writes them to the configured Sink pipeline, and acknowledges deliveries.
type BatchProcessor struct {
	sink         Sink
	transformers []EventTransformer
	cfg          BatchConfig
}

// NewBatchProcessor creates a stateless BatchProcessor with sensible defaults.
func NewBatchProcessor(sink Sink, cfg BatchConfig, transformers ...EventTransformer) *BatchProcessor {
	if cfg.BatchSize < 1 {
		cfg.BatchSize = 100
	}
	if cfg.BatchTimeout <= 0 {
		cfg.BatchTimeout = 200 * time.Millisecond
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryBackoff <= 0 {
		cfg.RetryBackoff = 100 * time.Millisecond
	}
	return &BatchProcessor{
		sink:         sink,
		transformers: transformers,
		cfg:          cfg,
	}
}

// Run consumes deliveries until ctx is canceled or the deliveries channel closes,
// flushing a batch whenever BatchSize is reached or BatchTimeout elapses.
func (bp *BatchProcessor) Run(ctx context.Context, deliveries <-chan amqp.Delivery) error {
	return amqpbatch.Run(ctx, deliveries, bp.cfg.BatchSize, bp.cfg.BatchTimeout, bp.ProcessBatch)
}

// ProcessBatch validates and transforms each delivery in the batch, routes malformed/invalid
// messages directly to the DLQ, and persists valid events to the sink pipeline with retry backoff.
func (bp *BatchProcessor) ProcessBatch(ctx context.Context, batch []amqp.Delivery) {
	if len(batch) == 0 {
		return
	}

	validEvents := make([]pkgAudit.Event, 0, len(batch))
	validDeliveries := make([]amqp.Delivery, 0, len(batch))

	for i := range batch {
		msg := batch[i]
		var ev pkgAudit.Event
		if err := json.Unmarshal(msg.Body, &ev); err != nil {
			log.Printf("[audit-worker] rejecting malformed JSON message %q (routed to dlq): %v", msg.MessageId, err)
			_ = msg.Nack(false, false)
			continue
		}

		defaultSvc := msg.AppId
		if defaultSvc == "" {
			defaultSvc = "unknown"
		}
		ev.Normalize(defaultSvc)

		if err := ev.Validate(); err != nil {
			log.Printf("[audit-worker] rejecting invalid audit event %q (action=%q service=%q): %v",
				ev.ID, ev.Action, ev.Service, err)
			_ = msg.Nack(false, false)
			continue
		}

		rejected := false
		for _, tr := range bp.transformers {
			if tr == nil {
				continue
			}
			var err error
			ev, err = tr(ev)
			if err != nil {
				log.Printf("[audit-worker] transformer rejected audit event %q: %v", ev.ID, err)
				_ = msg.Nack(false, false)
				rejected = true
				break
			}
		}
		if rejected {
			continue
		}

		validEvents = append(validEvents, ev)
		validDeliveries = append(validDeliveries, msg)
	}

	if len(validEvents) == 0 {
		return
	}

	if bp.sink == nil {
		for i := range validDeliveries {
			_ = validDeliveries[i].Ack(false)
		}
		return
	}

	pendingEvents := validEvents
	pendingDeliveries := validDeliveries

	maxRetries := bp.cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 3
	}
	baseBackoff := bp.cfg.RetryBackoff
	if baseBackoff <= 0 {
		baseBackoff = 100 * time.Millisecond
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries && len(pendingEvents) > 0; attempt++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if attempt > 0 {
			shift := min(attempt-1, 10)
			timer := time.NewTimer(baseBackoff * (1 << shift))
			select {
			case <-ctx.Done():
				timer.Stop()
				lastErr = ctx.Err()
				goto finalize
			case <-timer.C:
			}
		}

		err := bp.sink.WriteBatch(ctx, pendingEvents)
		if err == nil {
			for i := range pendingDeliveries {
				_ = pendingDeliveries[i].Ack(false)
			}
			return
		}
		lastErr = err

		var batchErr *BatchWriteError
		if errors.As(err, &batchErr) {
			nextEvents := make([]pkgAudit.Event, 0, len(batchErr.Transient))
			nextDeliveries := make([]amqp.Delivery, 0, len(batchErr.Transient))

			for i := range pendingEvents {
				if pErr, isPerm := batchErr.Permanent[i]; isPerm {
					log.Printf("[audit-worker] permanent sink error for event %q (routed to dlq): %v", pendingEvents[i].ID, pErr)
					_ = pendingDeliveries[i].Nack(false, false)
				} else if _, isTrans := batchErr.Transient[i]; isTrans {
					nextEvents = append(nextEvents, pendingEvents[i])
					nextDeliveries = append(nextDeliveries, pendingDeliveries[i])
				} else {
					_ = pendingDeliveries[i].Ack(false)
				}
			}

			pendingEvents = nextEvents
			pendingDeliveries = nextDeliveries
			if len(pendingEvents) == 0 {
				return
			}
		}
	}

finalize:
	if len(pendingDeliveries) == 0 {
		return
	}

	if ctx.Err() != nil || errors.Is(lastErr, context.Canceled) || errors.Is(lastErr, context.DeadlineExceeded) {
		log.Printf("[audit-worker] context canceled/timed out flushing %d events (requeued): %v", len(pendingDeliveries), lastErr)
		for i := range pendingDeliveries {
			_ = pendingDeliveries[i].Nack(false, true)
		}
		return
	}

	log.Printf("[audit-worker] sink pipeline (%s) failed after %d retries for %d events (routed to dlq): %v",
		bp.sink.Name(), maxRetries, len(pendingDeliveries), lastErr)
	for i := range pendingDeliveries {
		_ = pendingDeliveries[i].Nack(false, false)
	}
}
