package mailer

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/skxm03/kr0n-backend/control-plane/internal/amqpbatch"
	"github.com/skxm03/kr0n-backend/control-plane/internal/email"
	"github.com/skxm03/kr0n-backend/control-plane/internal/mailer/config"
)

// App encapsulates the RabbitMQ consumer, template engine, SMTP dispatcher, and batch worker pool.
type App struct {
	cfg        *config.Config
	conn       *amqp.Connection
	ch         *amqp.Channel
	queueName  string
	batchSize  int
	processor  *BatchProcessor
	minBackoff time.Duration
	maxBackoff time.Duration
}

// NewApp wires the template engine, SMTP sender, RabbitMQ connection/channel, and batch processor.
func NewApp(cfg *config.Config) (*App, error) {
	engine, err := NewEngine()
	if err != nil {
		return nil, fmt.Errorf("init template engine: %w", err)
	}

	queueName := strings.TrimSpace(cfg.QueueName)
	if queueName == "" {
		queueName = email.DefaultQueueName
	}
	batchSize := cfg.BatchSize
	if batchSize < 1 {
		batchSize = 20
	}

	conn, ch, err := connectQueue(cfg.RabbitMQURL, queueName, batchSize)
	if err != nil {
		return nil, err
	}

	smtpSender := NewSMTPSender(SMTPConfig{
		Addr:     cfg.SMTPAddr,
		From:     cfg.SMTPFrom,
		Username: cfg.SMTPUsername,
		Password: cfg.SMTPPassword,
		Timeout:  cfg.SMTPTimeout,
	})

	processor := NewBatchProcessor(engine, smtpSender, BatchConfig{
		BatchSize:    batchSize,
		BatchTimeout: cfg.BatchTimeout,
		Workers:      cfg.BatchWorkers,
		MaxRetries:   cfg.MaxRetries,
		RetryBackoff: cfg.RetryBackoff,
	})

	return &App{
		cfg:        cfg,
		conn:       conn,
		ch:         ch,
		queueName:  queueName,
		batchSize:  batchSize,
		processor:  processor,
		minBackoff: 500 * time.Millisecond,
		maxBackoff: 15 * time.Second,
	}, nil
}

func connectQueue(rmqURL, queueName string, batchSize int) (*amqp.Connection, *amqp.Channel, error) {
	conn, err := amqp.Dial(rmqURL)
	if err != nil {
		return nil, nil, fmt.Errorf("dial rabbitmq: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("open rabbitmq channel: %w", err)
	}
	if err := email.DeclareQueues(ch, queueName); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return nil, nil, err
	}
	if err := ch.Qos(batchSize*2, 0, false); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("set rabbitmq qos: %w", err)
	}
	return conn, ch, nil
}

// Run starts consuming from RabbitMQ with automatic reconnect on broker drops until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	backoff := a.minBackoff
	conn, ch := a.conn, a.ch
	a.conn, a.ch = nil, nil

	defer func() {
		if ch != nil {
			_ = ch.Close()
		}
		if conn != nil {
			_ = conn.Close()
		}
	}()

	for {
		if ctx.Err() != nil {
			return nil
		}

		if conn == nil || ch == nil {
			var err error
			conn, ch, err = connectQueue(a.cfg.RabbitMQURL, a.queueName, a.batchSize)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				log.Printf("[mailer] connection error: %v (retrying in %s)", err, backoff)
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
					backoff = min(backoff*2, a.maxBackoff)
					continue
				}
			}
		}

		backoff = a.minBackoff
		deliveries, err := ch.Consume(
			a.queueName,
			"kr0n-mailer",
			false, // autoAck = false (manual Ack/Nack after batch goroutine processing)
			false, // exclusive
			false, // noLocal
			false, // noWait
			nil,
		)
		if err != nil {
			_ = ch.Close()
			_ = conn.Close()
			ch, conn = nil, nil
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("[mailer] consume error: %v (retrying in %s)", err, backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
				backoff = min(backoff*2, a.maxBackoff)
				continue
			}
		}

		log.Printf("mailer service consuming queue %q (batch_size=%d, workers=%d)", a.queueName, a.processor.cfg.BatchSize, a.processor.cfg.Workers)
		runErr := a.processor.Run(ctx, deliveries)
		_ = ch.Close()
		_ = conn.Close()
		ch, conn = nil, nil

		if runErr == nil || errors.Is(runErr, context.Canceled) {
			return nil
		}
		if errors.Is(runErr, amqpbatch.ErrBrokerDisconnected) {
			log.Printf("[mailer] warning: broker connection dropped, attempting reconnect in %s...", backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
				backoff = min(backoff*2, a.maxBackoff)
				continue
			}
		}
		return runErr
	}
}
