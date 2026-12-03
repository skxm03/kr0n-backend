package servicemanager

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	servicemanagerv1 "github.com/skxm03/kr0n-backend/control-plane/gen/servicemanager/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App encapsulates the Service Manager gRPC microservice dependencies and lifecycle.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	auditEmitter pkgAudit.Emitter
	grpcServer   *grpc.Server
}

// NewApp wires the PostgreSQL pool, RabbitMQ audit emitter, ProjectService, and gRPC server.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	dbPool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	auditEmitter, err := grpcruntime.InitAuditEmitter("servicemanager", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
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

	projectRepo := repository.NewPostgresProjectRepository(dbPool)
	authorizer := service.NewLocalDBAuthorizer(dbPool)
	instVerifier := service.NewLocalDBInstallationVerifier(dbPool)
	projectSvc := service.NewProjectService(
		projectRepo,
		service.WithAuthorizer(authorizer),
		service.WithInstallationVerifier(instVerifier),
	)

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:    "servicemanager",
		Env:            cfg.Env,
		TLSCertFile:    cfg.TLSCertFile,
		TLSKeyFile:     cfg.TLSKeyFile,
		ClientCAFile:   cfg.EffectiveClientCAFile(),
		AllowedClients: cfg.AllowedClients,
	}, func(srv *grpc.Server, serviceAuthCfg grpcauth.ServiceAuthConfig) {
		grpcHandler := handlers.NewServer(
			projectSvc,
			handlers.WithAuditEmitter(auditEmitter),
			handlers.WithServiceAuthConfig(serviceAuthCfg),
		)
		servicemanagerv1.RegisterServiceManagerServiceServer(srv, grpcHandler)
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

// Run starts the Service Manager gRPC server and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	defer a.dbPool.Close()
	if a.auditEmitter != nil {
		defer a.auditEmitter.Close()
	}
	return grpcruntime.Serve(ctx, "servicemanager", a.cfg.GRPCAddr, a.grpcServer)
}
