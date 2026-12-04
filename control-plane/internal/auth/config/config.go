package config

import (
	"fmt"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

// WebhookConfig holds GitHub webhook verification and payload limit settings.
type WebhookConfig struct {
	Secret   string
	MaxBytes int64
}

type Config struct {
	DatabaseURL                    string        `env:"AUTH_DATABASE_URL"`
	AuthGRPCAddr                   string        `env:"AUTH_GRPC_ADDR"`
	AuditGRPCAddr                  string        `env:"AUDIT_GRPC_ADDR" envDefault:"127.0.0.1:50055"`
	AuditGRPCServerName            string        `env:"AUDIT_GRPC_SERVER_NAME" envDefault:"audit.internal"`
	Env                            string        `env:"KR0N_ENV"`
	JWTPrivateKey                  string        `env:"JWT_PRIVATE_KEY"`
	JWTKeyID                       string        `env:"JWT_KEY_ID"`
	JWTIssuer                      string        `env:"JWT_ISSUER"`
	JWTAudience                    string        `env:"JWT_AUDIENCE"`
	AccessTokenLifetime            time.Duration `env:"ACCESS_TOKEN_LIFETIME"`
	RefreshTokenLifetime           time.Duration `env:"REFRESH_TOKEN_LIFETIME"`
	EmailVerificationTokenLifetime time.Duration `env:"EMAIL_VERIFICATION_TOKEN_LIFETIME"`
	PasswordResetTokenLifetime     time.Duration `env:"PASSWORD_RESET_TOKEN_LIFETIME"`
	RequireVerifiedEmail           bool          `env:"REQUIRE_VERIFIED_EMAIL"`
	RabbitMQURL                    string        `env:"RABBITMQ_URL"`
	EmailQueueName                 string        `env:"EMAIL_QUEUE_NAME"`
	AuditRabbitMQURL               string        `env:"AUDIT_RABBITMQ_URL"`
	AuditExchangeName              string        `env:"AUDIT_EXCHANGE_NAME"`
	GitHubClientID                 string        `env:"GITHUB_CLIENT_ID"`
	GitHubClientSecret             string        `env:"GITHUB_CLIENT_SECRET"`
	GitHubRedirectURL              string        `env:"GITHUB_REDIRECT_URL"`
	GoogleClientID                 string        `env:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret             string        `env:"GOOGLE_CLIENT_SECRET"`
	GoogleRedirectURL              string        `env:"GOOGLE_REDIRECT_URL"`
	GitHubAppID                    string        `env:"GITHUB_APP_ID"`
	GitHubAppSlug                  string        `env:"GITHUB_APP_SLUG"`
	GitHubAppPrivateKey            string        `env:"GITHUB_APP_PRIVATE_KEY"`
	GitHubAppPrivateKeyPath        string        `env:"GITHUB_APP_PRIVATE_KEY_PATH"`
	GitHubAppStateSecret           string        `env:"GITHUB_APP_STATE_SECRET"`
	GitHubWebhookSecret            string        `env:"GITHUB_WEBHOOK_SECRET"`
	GitHubWebhookMaxBytes          int64         `env:"GITHUB_WEBHOOK_MAX_BYTES" envDefault:"10485760"`
	AuthGRPCTLSCertFile            string        `env:"AUTH_GRPC_TLS_CERT_FILE"`
	AuthGRPCTLSKeyFile             string        `env:"AUTH_GRPC_TLS_KEY_FILE"`
	AuthGRPCClientCAFile           string        `env:"AUTH_GRPC_CLIENT_CA_FILE"`
	AuthGRPCAllowedClients         []string      `env:"AUTH_GRPC_ALLOWED_CLIENTS"`
}

func LoadConfig() (*Config, error) {
	_ = godotenv.Load()

	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse config environment variables: %w", err)
	}

	return &cfg, nil
}
