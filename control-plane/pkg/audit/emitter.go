package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

var (
	// ErrEmitterClosed is returned when emitting to an emitter that has been shut down.
	ErrEmitterClosed = errors.New("audit: emitter is closed")

	// ErrBufferFull is returned when the non-blocking async buffer is full (fail-open).
	ErrBufferFull = errors.New("audit: async emitter buffer is full")
)

// Emitter publishes audit events to the downstream audit messaging infrastructure.
type Emitter interface {
	// Emit enqueues an audit event asynchronously without blocking the caller's request path.
	Emit(ctx context.Context, ev Event) error
	// EmitSync publishes an audit event synchronously and waits for broker transmission.
	EmitSync(ctx context.Context, ev Event) error
	// Close drains any buffered asynchronous events and releases underlying connections.
	Close() error
}

// Transport abstracts low-level message publication to support testing and custom brokers.
type Transport interface {
	Publish(ctx context.Context, exchange, routingKey string, msg amqp.Publishing) error
	Close() error
}

// EmitterConfig configures a RabbitMQ-backed audit Emitter.
type EmitterConfig struct {
	AMQPURL          string
	ServiceName      string
	ExchangeName     string
	QueueName        string
	RoutingKeyPrefix string
	BufferSize       int
	Workers          int
	PublishTimeout   time.Duration
	ShutdownTimeout  time.Duration
	MaxRetries       int
	RetryBackoff     time.Duration
	Transport        Transport // optional override for unit testing
	OnDrop           func(ev Event, err error)
}

func (c *EmitterConfig) setDefaults() {
	c.ServiceName = strings.TrimSpace(c.ServiceName)
	if c.ServiceName == "" {
		c.ServiceName = "unknown"
	}
	c.ExchangeName = strings.TrimSpace(c.ExchangeName)
	if c.ExchangeName == "" {
		c.ExchangeName = DefaultExchangeName
	}
	c.QueueName = strings.TrimSpace(c.QueueName)
	if c.QueueName == "" {
		c.QueueName = DefaultQueueName
	}
	c.RoutingKeyPrefix = strings.TrimSpace(c.RoutingKeyPrefix)
	if c.RoutingKeyPrefix == "" {
		c.RoutingKeyPrefix = DefaultRoutingKeyPrefix
	}
	if c.BufferSize <= 0 {
		c.BufferSize = 1024
	}
	if c.Workers <= 0 {
		c.Workers = 2
	}
	if c.PublishTimeout <= 0 {
		c.PublishTimeout = 5 * time.Second
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 5 * time.Second
	}
	if c.MaxRetries < 0 {
		c.MaxRetries = 3
	}
	if c.RetryBackoff <= 0 {
		c.RetryBackoff = 50 * time.Millisecond
	}
}

// RabbitMQEmitter is a thread-safe, resilient audit event producer with an asynchronous worker pool
// and automatic reconnection on connection/channel drops.
type RabbitMQEmitter struct {
	cfg        EmitterConfig
	transport  Transport
	queue      chan Event
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	closed     atomic.Bool
	closeOnce  sync.Once
	dropped    atomic.Uint64
}

// NewRabbitMQEmitter initializes a new audit event emitter connected to the audit RabbitMQ broker.
func NewRabbitMQEmitter(cfg EmitterConfig) (*RabbitMQEmitter, error) {
	cfg.setDefaults()

	transport := cfg.Transport
	if transport == nil {
		if strings.TrimSpace(cfg.AMQPURL) == "" {
			return nil, errors.New("audit: rabbitmq url is required")
		}
		rmqTransport, err := newAMQPTransport(cfg.AMQPURL, cfg.ExchangeName, cfg.QueueName, max(cfg.Workers*2, 4))
		if err != nil {
			return nil, err
		}
		transport = rmqTransport
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	e := &RabbitMQEmitter{
		cfg:        cfg,
		transport:  transport,
		queue:      make(chan Event, cfg.BufferSize),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
	}

	for i := 0; i < cfg.Workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}

	return e, nil
}

func (e *RabbitMQEmitter) worker() {
	defer e.wg.Done()
	for ev := range e.queue {
		if e.stopCtx.Err() != nil {
			e.recordDrop(ev, e.stopCtx.Err())
			continue
		}
		e.publishWithRetry(ev)
	}
}

func (e *RabbitMQEmitter) publishWithRetry(ev Event) {
	backoff := e.cfg.RetryBackoff
	var lastErr error

	for attempt := 0; attempt <= e.cfg.MaxRetries; attempt++ {
		if e.stopCtx.Err() != nil {
			lastErr = e.stopCtx.Err()
			break
		}
		if attempt > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-e.stopCtx.Done():
				timer.Stop()
				lastErr = e.stopCtx.Err()
				e.recordDrop(ev, lastErr)
				return
			case <-timer.C:
			}
			backoff *= 2
		}
		ctx, cancel := context.WithTimeout(e.stopCtx, e.cfg.PublishTimeout)
		lastErr = e.publish(ctx, ev)
		cancel()
		if lastErr == nil {
			return
		}
	}

	e.recordDrop(ev, lastErr)
}

func (e *RabbitMQEmitter) recordDrop(ev Event, err error) {
	count := e.dropped.Add(1)
	log.Printf("[audit-emitter] async publish error after %d retries (service=%s action=%s id=%s total_dropped=%d): %v",
		e.cfg.MaxRetries, ev.Service, ev.Action, ev.ID, count, err)
	if e.cfg.OnDrop != nil {
		e.cfg.OnDrop(ev, err)
	}
}

// Emit normalizes, validates, and enqueues the event into the non-blocking async buffer.
// If the buffer is full, it logs a warning, notifies OnDrop if set, and returns ErrBufferFull without blocking the caller.
func (e *RabbitMQEmitter) Emit(_ context.Context, ev Event) error {
	if e.closed.Load() {
		return ErrEmitterClosed
	}
	ev.Normalize(e.cfg.ServiceName)
	if err := ev.Validate(); err != nil {
		return err
	}

	select {
	case e.queue <- ev:
		return nil
	default:
		count := e.dropped.Add(1)
		log.Printf("[audit-emitter] warning: async buffer full, dropping audit event (service=%s action=%s total_dropped=%d)",
			ev.Service, ev.Action, count)
		if e.cfg.OnDrop != nil {
			e.cfg.OnDrop(ev, ErrBufferFull)
		}
		return ErrBufferFull
	}
}

// EmitSync normalizes, validates, and publishes the event synchronously to the broker.
func (e *RabbitMQEmitter) EmitSync(ctx context.Context, ev Event) error {
	if e.closed.Load() {
		return ErrEmitterClosed
	}
	ev.Normalize(e.cfg.ServiceName)
	if err := ev.Validate(); err != nil {
		return err
	}
	return e.publish(ctx, ev)
}

// DroppedCount returns the total number of async audit events dropped due to buffer saturation.
func (e *RabbitMQEmitter) DroppedCount() uint64 {
	return e.dropped.Load()
}

func (e *RabbitMQEmitter) publish(ctx context.Context, ev Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}

	pub := amqp.Publishing{
		ContentType:  "application/json",
		DeliveryMode: amqp.Persistent,
		MessageId:    ev.ID.String(),
		Timestamp:    ev.Timestamp,
		Type:         ev.Action,
		AppId:        ev.Service,
		Body:         body,
	}

	routingKey := ev.RoutingKey(e.cfg.RoutingKeyPrefix)
	return e.transport.Publish(ctx, e.cfg.ExchangeName, routingKey, pub)
}

// Close stops accepting new events, drains buffered events up to ShutdownTimeout, and closes the transport.
func (e *RabbitMQEmitter) Close() error {
	var closeErr error
	e.closeOnce.Do(func() {
		e.closed.Store(true)
		close(e.queue)

		done := make(chan struct{})
		go func() {
			e.wg.Wait()
			close(done)
		}()

		timer := time.NewTimer(e.cfg.ShutdownTimeout)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			e.stopCancel()
			<-done
		}
		e.stopCancel()

		if e.transport != nil {
			closeErr = e.transport.Close()
		}
	})
	return closeErr
}

// amqpTransport manages a shared AMQP connection and a pool of confirm-mode channels so
// concurrent workers and EmitSync publish and await broker confirmations without serializing.
type amqpTransport struct {
	mu           sync.Mutex
	amqpURL      string
	exchangeName string
	queueName    string
	conn         *amqp.Connection
	chPool       chan *amqp.Channel
	closed       bool
}

func newAMQPTransport(amqpURL, exchangeName, queueName string, poolSize int) (*amqpTransport, error) {
	if poolSize < 2 {
		poolSize = 4
	}
	t := &amqpTransport{
		amqpURL:      amqpURL,
		exchangeName: exchangeName,
		queueName:    queueName,
		chPool:       make(chan *amqp.Channel, poolSize),
	}
	if err := t.connectLocked(); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *amqpTransport) drainPoolLocked() {
	for {
		select {
		case ch := <-t.chPool:
			if ch != nil {
				_ = ch.Close()
			}
		default:
			return
		}
	}
}

func (t *amqpTransport) connectLocked() error {
	t.drainPoolLocked()
	if t.conn != nil {
		_ = t.conn.Close()
		t.conn = nil
	}

	conn, err := amqp.Dial(t.amqpURL)
	if err != nil {
		return fmt.Errorf("dial audit rabbitmq: %w", err)
	}
	ch, err := openConfirmChannel(conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if err := DeclareTopology(ch, t.exchangeName, t.queueName); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return err
	}

	t.conn = conn
	select {
	case t.chPool <- ch:
	default:
		_ = ch.Close()
	}
	return nil
}

func openConfirmChannel(conn *amqp.Connection) (*amqp.Channel, error) {
	ch, err := conn.Channel()
	if err != nil {
		return nil, fmt.Errorf("open audit rabbitmq channel: %w", err)
	}
	if err := ch.Confirm(false); err != nil {
		_ = ch.Close()
		return nil, fmt.Errorf("enable confirm mode on audit channel: %w", err)
	}
	return ch, nil
}

func (t *amqpTransport) acquireChannel() (*amqp.Channel, error) {
	// Fast path: reuse a healthy pooled channel without blocking on reconnect mutex.
	for {
		select {
		case ch := <-t.chPool:
			if ch != nil && !ch.IsClosed() {
				return ch, nil
			}
		default:
			goto openNew
		}
	}

openNew:
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrEmitterClosed
	}
	if t.conn == nil || t.conn.IsClosed() {
		if err := t.connectLocked(); err != nil {
			return nil, fmt.Errorf("reconnect audit rabbitmq: %w", err)
		}
	}
	return openConfirmChannel(t.conn)
}

func (t *amqpTransport) releaseChannel(ch *amqp.Channel) {
	if ch == nil || ch.IsClosed() {
		return
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		_ = ch.Close()
		return
	}
	select {
	case t.chPool <- ch:
	default:
		_ = ch.Close()
	}
}

func (t *amqpTransport) Publish(ctx context.Context, exchange, routingKey string, msg amqp.Publishing) error {
	ch, err := t.acquireChannel()
	if err != nil {
		return err
	}

	deferred, err := ch.PublishWithDeferredConfirmWithContext(ctx, exchange, routingKey, false, false, msg)
	if err != nil {
		_ = ch.Close()
		// Attempt one immediate reconnect in case the channel/connection dropped mid-flight.
		t.mu.Lock()
		reconnErr := t.connectLocked()
		t.mu.Unlock()
		if reconnErr != nil {
			return fmt.Errorf("publish audit event to %s (%s): %w", exchange, routingKey, err)
		}
		ch, err = t.acquireChannel()
		if err != nil {
			return fmt.Errorf("publish audit event to %s (%s): %w", exchange, routingKey, err)
		}
		deferred, err = ch.PublishWithDeferredConfirmWithContext(ctx, exchange, routingKey, false, false, msg)
		if err != nil {
			_ = ch.Close()
			return fmt.Errorf("publish audit event to %s (%s): %w", exchange, routingKey, err)
		}
	}

	if deferred != nil {
		ack, waitErr := deferred.WaitContext(ctx)
		if waitErr != nil {
			_ = ch.Close()
			return fmt.Errorf("wait broker confirmation for %s (%s): %w", exchange, routingKey, waitErr)
		}
		if !ack {
			t.releaseChannel(ch)
			return fmt.Errorf("broker nacked audit event to %s (%s)", exchange, routingKey)
		}
	}
	t.releaseChannel(ch)
	return nil
}

func (t *amqpTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	t.drainPoolLocked()
	if t.conn != nil {
		err := t.conn.Close()
		t.conn = nil
		return err
	}
	return nil
}

// MemoryEmitter records emitted events in memory for unit tests.
type MemoryEmitter struct {
	mu          sync.Mutex
	serviceName string
	events      []Event
	closed      bool
}

// NewMemoryEmitter creates an in-memory Emitter for testing.
func NewMemoryEmitter(serviceName string) *MemoryEmitter {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "test"
	}
	return &MemoryEmitter{serviceName: serviceName}
}

func (m *MemoryEmitter) Emit(_ context.Context, ev Event) error {
	return m.record(ev)
}

func (m *MemoryEmitter) EmitSync(_ context.Context, ev Event) error {
	return m.record(ev)
}

func (m *MemoryEmitter) record(ev Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrEmitterClosed
	}
	ev.Normalize(m.serviceName)
	if err := ev.Validate(); err != nil {
		return err
	}
	m.events = append(m.events, ev)
	return nil
}

func (m *MemoryEmitter) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Event, len(m.events))
	copy(out, m.events)
	return out
}

func (m *MemoryEmitter) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
