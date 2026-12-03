package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"
)

// DeclareQueues declares the dead-letter queue (<queue>.dlq) and the main durable email job queue
// configured to route rejected/expired messages into the DLQ.
func DeclareQueues(ch *amqp.Channel, queueName string) error {
	if strings.TrimSpace(queueName) == "" {
		queueName = DefaultQueueName
	}
	dlqName := queueName + ".dlq"
	if _, err := ch.QueueDeclare(
		dlqName,
		true,  // durable
		false, // autoDelete
		false, // exclusive
		false, // noWait
		nil,
	); err != nil {
		return fmt.Errorf("declare dlq %q: %w", dlqName, err)
	}

	args := amqp.Table{
		"x-dead-letter-exchange":    "",
		"x-dead-letter-routing-key": dlqName,
	}
	if _, err := ch.QueueDeclare(
		queueName,
		true,  // durable
		false, // autoDelete
		false, // exclusive
		false, // noWait
		args,
	); err != nil {
		return fmt.Errorf("declare queue %q: %w", queueName, err)
	}
	return nil
}

// RabbitMQSender publishes transactional email jobs to a RabbitMQ queue with publisher confirms
// and automatic reconnection on connection/channel drops.
type RabbitMQSender struct {
	mu        sync.Mutex
	amqpURL   string
	conn      *amqp.Connection
	ch        *amqp.Channel
	queueName string
	closed    bool
}

// NewRabbitMQSender dials RabbitMQ, enables publisher confirms, declares the durable email queue + DLQ, and returns a publisher.
func NewRabbitMQSender(amqpURL, queueName string) (*RabbitMQSender, error) {
	if strings.TrimSpace(amqpURL) == "" {
		return nil, errors.New("email: rabbitmq url is required")
	}
	if strings.TrimSpace(queueName) == "" {
		queueName = DefaultQueueName
	}

	s := &RabbitMQSender{
		amqpURL:   amqpURL,
		queueName: queueName,
	}
	if err := s.connectLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *RabbitMQSender) connectLocked() error {
	if s.ch != nil {
		_ = s.ch.Close()
		s.ch = nil
	}
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}

	conn, err := amqp.Dial(s.amqpURL)
	if err != nil {
		return fmt.Errorf("dial rabbitmq: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("open rabbitmq channel: %w", err)
	}
	if err := ch.Confirm(false); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return fmt.Errorf("enable rabbitmq publisher confirms: %w", err)
	}
	if err := DeclareQueues(ch, s.queueName); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return err
	}

	s.conn = conn
	s.ch = ch
	return nil
}

// Close closes the underlying AMQP channel and connection.
func (s *RabbitMQSender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var firstErr error
	if s.ch != nil {
		if err := s.ch.Close(); err != nil {
			firstErr = err
		}
		s.ch = nil
	}
	if s.conn != nil {
		if err := s.conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.conn = nil
	}
	return firstErr
}

// Enqueue publishes an arbitrary JobMessage to the configured RabbitMQ queue and awaits broker confirmation.
func (s *RabbitMQSender) Enqueue(ctx context.Context, job JobMessage) error {
	if job.ID == "" {
		job.ID = uuid.NewString()
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	body, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("marshal email job: %w", err)
	}

	pub := amqp.Publishing{
		ContentType:  "application/json",
		DeliveryMode: amqp.Persistent,
		MessageId:    job.ID,
		Timestamp:    job.CreatedAt,
		Body:         body,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("email: rabbitmq sender is closed")
	}
	if s.conn == nil || s.conn.IsClosed() || s.ch == nil || s.ch.IsClosed() {
		if err := s.connectLocked(); err != nil {
			return fmt.Errorf("reconnect email rabbitmq: %w", err)
		}
	}

	deferred, err := s.ch.PublishWithDeferredConfirmWithContext(ctx, "", s.queueName, false, false, pub)
	if err != nil {
		// Attempt one immediate reconnect if the channel/connection dropped mid-flight.
		if reconnErr := s.connectLocked(); reconnErr == nil {
			deferred, err = s.ch.PublishWithDeferredConfirmWithContext(ctx, "", s.queueName, false, false, pub)
		}
	}
	if err != nil {
		return fmt.Errorf("publish email job: %w", err)
	}
	if deferred != nil {
		ack, waitErr := deferred.WaitContext(ctx)
		if waitErr != nil {
			return fmt.Errorf("wait email broker confirmation: %w", waitErr)
		}
		if !ack {
			return errors.New("email: broker nacked published email job")
		}
	}
	return nil
}

// SendVerificationEmail enqueues a verify_email job.
func (s *RabbitMQSender) SendVerificationEmail(ctx context.Context, recipient, rawToken string) error {
	return s.Enqueue(ctx, JobMessage{
		Type:      TemplateVerifyEmail,
		Recipient: recipient,
		Data: map[string]string{
			"token": rawToken,
		},
	})
}

// SendPasswordResetEmail enqueues a password_reset job.
func (s *RabbitMQSender) SendPasswordResetEmail(ctx context.Context, recipient, rawToken string) error {
	return s.Enqueue(ctx, JobMessage{
		Type:      TemplatePasswordReset,
		Recipient: recipient,
		Data: map[string]string{
			"token": rawToken,
		},
	})
}

// SendOrgInviteEmail enqueues an org_invite job.
func (s *RabbitMQSender) SendOrgInviteEmail(ctx context.Context, recipient, orgName, roleID, rawToken string) error {
	return s.Enqueue(ctx, JobMessage{
		Type:      TemplateOrgInvite,
		Recipient: recipient,
		Data: map[string]string{
			"org_name": orgName,
			"role_id":  roleID,
			"token":    rawToken,
		},
	})
}
