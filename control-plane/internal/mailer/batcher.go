package mailer

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/skxm03/kr0n-backend/control-plane/internal/amqpbatch"
	"github.com/skxm03/kr0n-backend/control-plane/internal/email"
)

// ErrBrokerDisconnected is returned by BatchProcessor.Run when the RabbitMQ deliveries
// channel closes unexpectedly without caller context cancellation.
var ErrBrokerDisconnected = amqpbatch.ErrBrokerDisconnected

// Dispatcher sends a rendered email over SMTP (or a test double).
type Dispatcher interface {
	DispatchMIME(ctx context.Context, recipient, subject, textBody, htmlBody string) error
}

// BatchConfig configures batch collection and concurrent goroutine dispatch.
type BatchConfig struct {
	BatchSize    int
	BatchTimeout time.Duration
	Workers      int
	MaxRetries   int
	RetryBackoff time.Duration
}

// BatchProcessor collects RabbitMQ deliveries into batches and dispatches them concurrently
// using a bounded pool of goroutines.
type BatchProcessor struct {
	engine     *Engine
	dispatcher Dispatcher
	cfg        BatchConfig
}

// NewBatchProcessor creates a BatchProcessor with sensible fallbacks if fields are zero.
func NewBatchProcessor(engine *Engine, dispatcher Dispatcher, cfg BatchConfig) *BatchProcessor {
	if cfg.BatchSize < 1 {
		cfg.BatchSize = 20
	}
	if cfg.BatchTimeout <= 0 {
		cfg.BatchTimeout = 200 * time.Millisecond
	}
	if cfg.Workers < 1 {
		cfg.Workers = 8
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryBackoff <= 0 {
		cfg.RetryBackoff = 100 * time.Millisecond
	}
	return &BatchProcessor{
		engine:     engine,
		dispatcher: dispatcher,
		cfg:        cfg,
	}
}

// Run consumes deliveries until ctx is canceled or the deliveries channel closes,
// flushing a batch whenever BatchSize is reached or BatchTimeout elapses.
func (bp *BatchProcessor) Run(ctx context.Context, deliveries <-chan amqp.Delivery) error {
	return amqpbatch.Run(ctx, deliveries, bp.cfg.BatchSize, bp.cfg.BatchTimeout, bp.ProcessBatch)
}

// ProcessBatch processes a slice of RabbitMQ deliveries concurrently using a bounded worker pool
// of goroutines.
func (bp *BatchProcessor) ProcessBatch(ctx context.Context, batch []amqp.Delivery) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, bp.cfg.Workers)

	for i := range batch {
		d := batch[i]
		wg.Add(1)
		sem <- struct{}{}
		go func(msg amqp.Delivery) {
			defer wg.Done()
			defer func() { <-sem }()
			bp.handleDelivery(ctx, msg)
		}(d)
	}

	wg.Wait()
}

func (bp *BatchProcessor) handleDelivery(ctx context.Context, msg amqp.Delivery) {
	if ctx.Err() != nil {
		// Shutdown or context canceled -> requeue rather than dropping to DLQ
		_ = msg.Nack(false, true)
		return
	}

	var job email.JobMessage
	if err := json.Unmarshal(msg.Body, &job); err != nil {
		log.Printf("[mailer] rejecting malformed JSON message %q: %v", msg.MessageId, err)
		_ = msg.Nack(false, false) // permanent validation error -> route to DLQ
		return
	}

	rendered, err := bp.engine.SanitizeAndRender(job)
	if err != nil {
		log.Printf("[mailer] rejecting invalid email job %q (type=%s): %v", job.ID, job.Type, err)
		_ = msg.Nack(false, false) // permanent validation error -> route to DLQ
		return
	}

	attempt := 0
	lastErr := amqpbatch.Retry(ctx, bp.cfg.MaxRetries, bp.cfg.RetryBackoff, func(rctx context.Context) error {
		attempt++
		err := bp.dispatcher.DispatchMIME(rctx, rendered.Recipient, rendered.Subject, rendered.TextBody, rendered.HTMLBody)
		if err != nil {
			log.Printf("[mailer] attempt %d failed to send email job %q to %s: %v", attempt, job.ID, rendered.Recipient, err)
		}
		return err
	})
	if lastErr == nil {
		_ = msg.Ack(false)
		return
	}
	if ctx.Err() != nil || errors.Is(lastErr, context.Canceled) || errors.Is(lastErr, context.DeadlineExceeded) {
		// Context canceled during retry loop -> requeue for another consumer
		_ = msg.Nack(false, true)
		return
	}

	// All retries exhausted -> route to DLQ
	log.Printf("[mailer] exhausted %d retries sending email job %q to %s (routed to dlq): %v", bp.cfg.MaxRetries, job.ID, rendered.Recipient, lastErr)
	_ = msg.Nack(false, false)
}
