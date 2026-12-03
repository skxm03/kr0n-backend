package servicemanager

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	githubv1 "github.com/skxm03/kr0n-backend/control-plane/gen/github/v1"
	secretsv1 "github.com/skxm03/kr0n-backend/control-plane/gen/secrets/v1"
	servicemanagerv1 "github.com/skxm03/kr0n-backend/control-plane/gen/servicemanager/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/authz"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App encapsulates the Service Manager gRPC microservice dependencies and lifecycle.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	authConn     *grpc.ClientConn
	githubConn   *grpc.ClientConn
	secretsConn  *grpc.ClientConn
	auditEmitter pkgAudit.Emitter
	grpcServer   *grpc.Server
}

// NewApp wires the PostgreSQL pool, upstream mTLS gRPC clients (Auth & GitHub), audit emitter, ProjectService, and gRPC server.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	dbPool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	tlsEnabled := cfg.TLSCertFile != "" && cfg.TLSKeyFile != ""
	caFile := cfg.EffectiveClientCAFile()

	authCreds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
		Enabled:    tlsEnabled,
		CertFile:   cfg.TLSCertFile,
		KeyFile:    cfg.TLSKeyFile,
		CAFile:     caFile,
		ServerName: cfg.AuthGRPCServerName,
	})
	if err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("build servicemanager auth dial creds: %w", err)
	}
	authConn, err := grpc.NewClient(cfg.AuthGRPCAddr, grpc.WithTransportCredentials(authCreds))
	if err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("dial auth service (%s): %w", cfg.AuthGRPCAddr, err)
	}

	ghCreds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
		Enabled:    tlsEnabled,
		CertFile:   cfg.TLSCertFile,
		KeyFile:    cfg.TLSKeyFile,
		CAFile:     caFile,
		ServerName: cfg.GitHubGRPCServerName,
	})
	if err != nil {
		_ = authConn.Close()
		dbPool.Close()
		return nil, fmt.Errorf("build servicemanager github dial creds: %w", err)
	}
	githubConn, err := grpc.NewClient(cfg.GitHubGRPCAddr, grpc.WithTransportCredentials(ghCreds))
	if err != nil {
		_ = authConn.Close()
		dbPool.Close()
		return nil, fmt.Errorf("dial github service (%s): %w", cfg.GitHubGRPCAddr, err)
	}

	var secretsConn *grpc.ClientConn
	var secretsPurger service.SecretsPurger
	if strings.TrimSpace(cfg.SecretsGRPCAddr) != "" {
		secCreds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
			Enabled:    tlsEnabled,
			CertFile:   cfg.TLSCertFile,
			KeyFile:    cfg.TLSKeyFile,
			CAFile:     caFile,
			ServerName: cfg.SecretsGRPCServerName,
		})
		if err != nil {
			_ = githubConn.Close()
			_ = authConn.Close()
			dbPool.Close()
			return nil, fmt.Errorf("build servicemanager secrets dial creds: %w", err)
		}
		secretsConn, err = grpc.NewClient(cfg.SecretsGRPCAddr, grpc.WithTransportCredentials(secCreds))
		if err != nil {
			_ = githubConn.Close()
			_ = authConn.Close()
			dbPool.Close()
			return nil, fmt.Errorf("dial secrets service (%s): %w", cfg.SecretsGRPCAddr, err)
		}
		secretsPurger = service.NewSecretsClientPurger(secretsv1.NewSecretsInternalServiceClient(secretsConn))
	}

	auditEmitter, err := grpcruntime.InitAuditEmitter("servicemanager", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
	if err != nil {
		if secretsConn != nil {
			_ = secretsConn.Close()
		}
		_ = githubConn.Close()
		_ = authConn.Close()
		dbPool.Close()
		return nil, err
	}

	cleanup := func() {
		if auditEmitter != nil {
			_ = auditEmitter.Close()
		}
		if secretsConn != nil {
			_ = secretsConn.Close()
		}
		_ = githubConn.Close()
		_ = authConn.Close()
		dbPool.Close()
	}

	projectRepo := repository.NewPostgresProjectRepository(dbPool)
	authorizer := authz.NewAuthClientAuthorizer(authv1.NewAuthServiceClient(authConn))
	instVerifier := service.NewGitHubClientInstallationVerifier(githubv1.NewGitHubInternalServiceClient(githubConn))
	projectSvc := service.NewProjectService(
		projectRepo,
		service.WithAuthorizer(authorizer),
		service.WithInstallationVerifier(instVerifier),
		service.WithSecretsPurger(secretsPurger),
	)

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:    "servicemanager",
		Env:            cfg.Env,
		TLSCertFile:    cfg.TLSCertFile,
		TLSKeyFile:     cfg.TLSKeyFile,
		ClientCAFile:   caFile,
		AllowedClients: cfg.AllowedClients,
	}, func(srv *grpc.Server, serviceAuthCfg grpcauth.ServiceAuthConfig) {
		grpcHandler := handlers.NewServer(
			projectSvc,
			handlers.WithAuditEmitter(auditEmitter),
			handlers.WithServiceAuthConfig(serviceAuthCfg),
		)
		servicemanagerv1.RegisterServiceManagerServiceServer(srv, grpcHandler)
		servicemanagerv1.RegisterServiceManagerInternalServiceServer(srv, grpcHandler)
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	return &App{
		cfg:          cfg,
		dbPool:       dbPool,
		authConn:     authConn,
		githubConn:   githubConn,
		secretsConn:  secretsConn,
		auditEmitter: auditEmitter,
		grpcServer:   grpcServer,
	}, nil
}

// Run starts the Service Manager gRPC server and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	defer a.dbPool.Close()
	if a.secretsConn != nil {
		defer func() { _ = a.secretsConn.Close() }()
	}
	if a.githubConn != nil {
		defer func() { _ = a.githubConn.Close() }()
	}
	if a.authConn != nil {
		defer func() { _ = a.authConn.Close() }()
	}
	if a.auditEmitter != nil {
		defer func() { _ = a.auditEmitter.Close() }()
	}
	return grpcruntime.Serve(ctx, "servicemanager", a.cfg.GRPCAddr, a.grpcServer)
}
