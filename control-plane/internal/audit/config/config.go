package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"

	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
)

// Config holds environment configuration for the downstream audit consumer and internal query service.
type Config struct {
	Env                  string        `env:"KR0N_ENV" envDefault:"dev"`
	DatabaseURL          string        `env:"AUDIT_DATABASE_URL"`
	GRPCAddr             string        `env:"AUDIT_GRPC_ADDR" envDefault:"127.0.0.1:50055"`
	TLSCertFile          string        `env:"AUDIT_GRPC_TLS_CERT_FILE"`
	TLSKeyFile           string        `env:"AUDIT_GRPC_TLS_KEY_FILE"`
	ClientCAFile         string        `env:"AUDIT_GRPC_CLIENT_CA_FILE"`
	FallbackClientCAFile string        `env:"AUTH_GRPC_CLIENT_CA_FILE"`
	AllowedClients       []string      `env:"AUDIT_GRPC_ALLOWED_CLIENTS" envDefault:"auth,kr0n-auth"`
	AuditRabbitMQURL     string        `env:"AUDIT_RABBITMQ_URL"`
	FallbackRMQURL       string        `env:"RABBITMQ_URL"`
	ExchangeName         string        `env:"AUDIT_EXCHANGE_NAME"`
	QueueName            string        `env:"AUDIT_QUEUE_NAME"`
	BatchSize            int           `env:"AUDIT_BATCH_SIZE"`
	BatchTimeout         time.Duration `env:"AUDIT_BATCH_TIMEOUT"`
	MaxRetries           int           `env:"AUDIT_MAX_RETRIES"`
	RetryBackoff         time.Duration `env:"AUDIT_RETRY_BACKOFF"`
	Sinks                []string      `env:"AUDIT_SINKS" envSeparator:","`
}

// EffectiveClientCAFile returns AUDIT_GRPC_CLIENT_CA_FILE if set, falling back to AUTH_GRPC_CLIENT_CA_FILE.
func (c *Config) EffectiveClientCAFile() string {
	return grpcruntime.EffectiveClientCAFile(c.ClientCAFile, c.FallbackClientCAFile)
}

// EffectiveRabbitMQURL returns AUDIT_RABBITMQ_URL if set, falling back to RABBITMQ_URL.
func (c *Config) EffectiveRabbitMQURL() string {
	if url := strings.TrimSpace(c.AuditRabbitMQURL); url != "" {
		return url
	}
	return strings.TrimSpace(c.FallbackRMQURL)
}

// LoadConfig loads environment variables into Config.
func LoadConfig() (*Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse audit config environment variables: %w", err)
	}

	return &cfg, nil
}
