package config

import (
	"fmt"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

// Config encapsulates configuration for the GitHub microservice.
type Config struct {
	Env                string        `env:"KR0N_ENV" envDefault:"dev"`
	DatabaseURL        string        `env:"GITHUB_DATABASE_URL"`
	GRPCAddr           string        `env:"GITHUB_GRPC_ADDR" envDefault:"127.0.0.1:50052"`
	GRPCPort           string        `env:"GITHUB_GRPC_PORT" envDefault:"50052"`
	AuthGRPCAddr       string        `env:"AUTH_GRPC_ADDR" envDefault:"127.0.0.1:50051"`
	AuthGRPCServerName string        `env:"AUTH_GRPC_SERVER_NAME" envDefault:"auth.internal"`
	GitHubAPIURL       string        `env:"GITHUB_API_URL" envDefault:"https://api.github.com"`
	HTTPTimeout        time.Duration `env:"GITHUB_HTTP_TIMEOUT" envDefault:"5s"`
	CacheTTL           time.Duration `env:"GITHUB_CACHE_TTL" envDefault:"2m"`
	MaxResponseBytes   int64         `env:"GITHUB_MAX_RESPONSE_BYTES" envDefault:"4194304"`

	// GitHub App credentials
	GitHubAppID             string `env:"GITHUB_APP_ID"`
	GitHubAppSlug           string `env:"GITHUB_APP_SLUG"`
	GitHubAppPrivateKey     string `env:"GITHUB_APP_PRIVATE_KEY"`
	GitHubAppPrivateKeyPath string `env:"GITHUB_APP_PRIVATE_KEY_PATH"`
	GitHubAppStateSecret    string `env:"GITHUB_APP_STATE_SECRET"`
	GitHubWebhookSecret     string `env:"GITHUB_WEBHOOK_SECRET"`
	GitHubWebhookMaxBytes   int64  `env:"GITHUB_WEBHOOK_MAX_BYTES" envDefault:"262144"`

	// TLS / mTLS settings
	TLSEnabled            bool     `env:"GITHUB_TLS_ENABLED" envDefault:"false"`
	TLSCertFile           string   `env:"GITHUB_TLS_CERT_FILE"`
	TLSKeyFile            string   `env:"GITHUB_TLS_KEY_FILE"`
	TLSCAFile             string   `env:"GITHUB_TLS_CA_FILE"`
	TLSClientAuth         bool     `env:"GITHUB_TLS_CLIENT_AUTH" envDefault:"false"`
	AllowedClients        []string `env:"GITHUB_GRPC_ALLOWED_CLIENTS" envDefault:"kr0n-gateway,gateway,kr0n-servicemanager,servicemanager"`
	InsecureDevSkipVerify bool     `env:"GITHUB_INSECURE_DEV_SKIP_VERIFY" envDefault:"false"`

	// Audit settings
	AuditRabbitMQURL  string `env:"AUDIT_RABBITMQ_URL"`
	AuditExchangeName string `env:"AUDIT_EXCHANGE_NAME" envDefault:"audit.events"`
}

// EffectiveGRPCAddr returns GRPCAddr if configured, falling back to ":GRPCPort".
func (c *Config) EffectiveGRPCAddr() string {
	if c.GRPCAddr != "" {
		return c.GRPCAddr
	}
	return ":" + c.GRPCPort
}

// Load reads configuration from environment variables with production defaults.
func Load() (*Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse github config environment variables: %w", err)
	}

	if cfg.TLSEnabled {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, fmt.Errorf("GITHUB_TLS_ENABLED is true but GITHUB_TLS_CERT_FILE or GITHUB_TLS_KEY_FILE is missing")
		}
	}

	return &cfg, nil
}
