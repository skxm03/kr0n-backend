package config

import (
	"fmt"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"

	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
)

// Config holds configuration for the dedicated Secrets & Vault microservice.
type Config struct {
	Env                          string   `env:"KR0N_ENV" envDefault:"dev"`
	DatabaseURL                  string   `env:"SECRETS_DATABASE_URL"`
	GRPCAddr                     string   `env:"SECRETS_GRPC_ADDR" envDefault:"127.0.0.1:50054"`
	AuthGRPCAddr                 string   `env:"AUTH_GRPC_ADDR" envDefault:"127.0.0.1:50051"`
	AuthGRPCServerName           string   `env:"AUTH_GRPC_SERVER_NAME" envDefault:"auth.internal"`
	ServiceManagerGRPCAddr       string   `env:"SERVICEMANAGER_GRPC_ADDR" envDefault:"127.0.0.1:50053"`
	ServiceManagerGRPCServerName string   `env:"SERVICEMANAGER_GRPC_SERVER_NAME" envDefault:"servicemanager.internal"`
	AuditRabbitMQURL             string   `env:"AUDIT_RABBITMQ_URL"`
	AuditExchangeName            string   `env:"AUDIT_EXCHANGE_NAME" envDefault:"audit.events"`
	TLSCertFile                  string   `env:"SECRETS_GRPC_TLS_CERT_FILE"`
	TLSKeyFile                   string   `env:"SECRETS_GRPC_TLS_KEY_FILE"`
	ClientCAFile                 string   `env:"SECRETS_GRPC_CLIENT_CA_FILE"`
	FallbackClientCAFile         string   `env:"AUTH_GRPC_CLIENT_CA_FILE"`
	AllowedClients         []string `env:"SECRETS_GRPC_ALLOWED_CLIENTS" envDefault:"kr0n-gateway,gateway"`
	InternalAllowedClients []string `env:"SECRETS_INTERNAL_ALLOWED_CLIENTS" envDefault:"kr0n-runner,runner"`
	PurgeAllowedClients    []string `env:"SECRETS_PURGE_ALLOWED_CLIENTS" envDefault:"servicemanager,kr0n-servicemanager"`
	MasterKEKPath          string   `env:"SECRETS_MASTER_KEK_PATH" envDefault:"keys/kr0n-kek.key"`
	MasterKEKVersion       int      `env:"SECRETS_MASTER_KEK_VERSION" envDefault:"1"`
	PreviousKEKs           string   `env:"SECRETS_PREVIOUS_KEKS"`
}

// EffectiveClientCAFile returns SECRETS_GRPC_CLIENT_CA_FILE if set, falling back to AUTH_GRPC_CLIENT_CA_FILE.
func (c *Config) EffectiveClientCAFile() string {
	return grpcruntime.EffectiveClientCAFile(c.ClientCAFile, c.FallbackClientCAFile)
}

// LoadConfig parses environment variables into Config.
func LoadConfig() (*Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse secrets config environment variables: %w", err)
	}
	return &cfg, nil
}
