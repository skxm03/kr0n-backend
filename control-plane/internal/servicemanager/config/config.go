package config

import (
	"fmt"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"

	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
)

// Config holds configuration for the Service Manager microservice.
type Config struct {
	Env                  string   `env:"KR0N_ENV" envDefault:"dev"`
	DatabaseURL          string   `env:"SERVICEMANAGER_DATABASE_URL"`
	GRPCAddr             string   `env:"SERVICEMANAGER_GRPC_ADDR" envDefault:"127.0.0.1:50053"`
	AuthGRPCAddr         string   `env:"AUTH_GRPC_ADDR" envDefault:"127.0.0.1:50051"`
	AuthGRPCServerName   string   `env:"AUTH_GRPC_SERVER_NAME" envDefault:"auth.internal"`
	GitHubGRPCAddr        string   `env:"GITHUB_GRPC_ADDR" envDefault:"127.0.0.1:50052"`
	GitHubGRPCServerName  string   `env:"GITHUB_GRPC_SERVER_NAME" envDefault:"github.internal"`
	SecretsGRPCAddr       string   `env:"SECRETS_GRPC_ADDR" envDefault:"127.0.0.1:50054"`
	SecretsGRPCServerName string   `env:"SECRETS_GRPC_SERVER_NAME" envDefault:"secrets.internal"`
	AuditRabbitMQURL     string   `env:"AUDIT_RABBITMQ_URL"`
	AuditExchangeName    string   `env:"AUDIT_EXCHANGE_NAME" envDefault:"audit.events"`
	TLSCertFile          string   `env:"SERVICEMANAGER_GRPC_TLS_CERT_FILE"`
	TLSKeyFile           string   `env:"SERVICEMANAGER_GRPC_TLS_KEY_FILE"`
	ClientCAFile         string   `env:"SERVICEMANAGER_GRPC_CLIENT_CA_FILE"`
	FallbackClientCAFile string   `env:"AUTH_GRPC_CLIENT_CA_FILE"`
	AllowedClients       []string `env:"SERVICEMANAGER_GRPC_ALLOWED_CLIENTS" envDefault:"kr0n-gateway,gateway,kr0n-secrets,secrets"`
}

// EffectiveClientCAFile returns SERVICEMANAGER_GRPC_CLIENT_CA_FILE if set, falling back to AUTH_GRPC_CLIENT_CA_FILE.
func (c *Config) EffectiveClientCAFile() string {
	return grpcruntime.EffectiveClientCAFile(c.ClientCAFile, c.FallbackClientCAFile)
}

// LoadConfig parses environment variables into Config.
func LoadConfig() (*Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse servicemanager config environment variables: %w", err)
	}
	return &cfg, nil
}
