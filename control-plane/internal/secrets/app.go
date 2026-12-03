package secrets

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	secretsv1 "github.com/skxm03/kr0n-backend/control-plane/gen/secrets/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/crypto"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App encapsulates the dedicated Secrets & Vault gRPC microservice dependencies and lifecycle.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	auditEmitter pkgAudit.Emitter
	grpcServer   *grpc.Server
}

// NewApp wires the PostgreSQL pool, Master KEK KeyManager, RabbitMQ audit emitter, SecretsService, and gRPC server.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	dbPool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	auditEmitter, err := grpcruntime.InitAuditEmitter("secrets", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
	if err != nil {
		dbPool.Close()
		return nil, err
	}

	cleanup := func() {
		if auditEmitter != nil {
			_ = auditEmitter.Close()
		}
		dbPool.Close()
	}

	keyManager, err := crypto.NewKeyManagerFromPath(cfg.MasterKEKPath, cfg.MasterKEKVersion)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("load secrets master KEK (run 'make gen-kek' for local dev): %w", err)
	}

	secretsRepo := repository.NewPostgresSecretsRepository(dbPool)
	authorizer := service.NewLocalDBAuthorizer(dbPool)
	projectVerifier := service.NewLocalDBProjectVerifier(dbPool)
	vaultCipher := crypto.NewEnvelopeCipher(keyManager)
	secretsSvc := service.NewSecretsService(
		secretsRepo,
		vaultCipher,
		service.WithAuthorizer(authorizer),
		service.WithProjectVerifier(projectVerifier),
	)

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:    "secrets",
		Env:            cfg.Env,
		TLSCertFile:    cfg.TLSCertFile,
		TLSKeyFile:     cfg.TLSKeyFile,
		ClientCAFile:   cfg.EffectiveClientCAFile(),
		AllowedClients: cfg.AllowedClients,
	}, func(srv *grpc.Server, serviceAuthCfg grpcauth.ServiceAuthConfig) {
		grpcHandler := handlers.NewServer(
			secretsSvc,
			handlers.WithAuditEmitter(auditEmitter),
			handlers.WithServiceAuthConfig(serviceAuthCfg),
		)
		secretsv1.RegisterSecretsServiceServer(srv, grpcHandler)
		secretsv1.RegisterSecretsInternalServiceServer(srv, grpcHandler)
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	return &App{
		cfg:          cfg,
		dbPool:       dbPool,
		auditEmitter: auditEmitter,
		grpcServer:   grpcServer,
	}, nil
}

// Run starts the Secrets gRPC server and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	defer a.dbPool.Close()
	if a.auditEmitter != nil {
		defer a.auditEmitter.Close()
	}
	return grpcruntime.Serve(ctx, "secrets", a.cfg.GRPCAddr, a.grpcServer)
}
