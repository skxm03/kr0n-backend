package github

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	githubv1 "github.com/skxm03/kr0n-backend/control-plane/gen/github/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/client"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/provider"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/service"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/webhook"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App manages the GitHub microservice lifecycle and dependencies.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	authConn     *grpc.ClientConn
	auditEmitter pkgAudit.Emitter
	grpcServer   *grpc.Server
}

type authAuthorizer struct {
	client authv1.AuthServiceClient
}

func (a *authAuthorizer) CheckPermission(ctx context.Context, caller *authv1.CallerPrincipal, orgID, permission string) (bool, error) {
	resp, err := a.client.CheckPermission(ctx, &authv1.CheckPermissionRequest{
		Caller:     caller,
		OrgId:      orgID,
		Permission: permission,
	})
	if err != nil {
		return false, err
	}
	return resp.GetAllowed(), nil
}

type auditEmitterAdapter struct {
	emitter pkgAudit.Emitter
}

func (a *auditEmitterAdapter) Record(ctx context.Context, orgID, action, resourceType, resourceID string, meta map[string]any) error {
	if a == nil || a.emitter == nil {
		return nil
	}
	var orgUUID *uuid.UUID
	if id, err := uuid.Parse(orgID); err == nil {
		orgUUID = &id
	}
	ev := pkgAudit.Event{
		Service:        "github",
		Action:         action,
		Status:         pkgAudit.StatusSuccess,
		OrganizationID: orgUUID,
		Actor: pkgAudit.Actor{
			Type: "system",
		},
		Target: pkgAudit.Target{
			Type: resourceType,
			ID:   resourceID,
		},
		Metadata:  meta,
		Timestamp: time.Now().UTC(),
	}
	ev.Normalize("github")
	return a.emitter.Emit(ctx, ev)
}

// NewApp initializes dependencies, Auth Service gRPC client, GitHub REST client, and gRPC server.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	creds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
		Enabled:            cfg.TLSEnabled,
		CertFile:           cfg.TLSCertFile,
		KeyFile:            cfg.TLSKeyFile,
		CAFile:             cfg.TLSCAFile,
		ServerName:         cfg.AuthGRPCServerName,
		InsecureSkipVerify: cfg.InsecureDevSkipVerify,
	})
	if err != nil {
		return nil, fmt.Errorf("build auth dial options: %w", err)
	}

	authConn, err := grpc.NewClient(cfg.AuthGRPCAddr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("dial auth service (%s): %w", cfg.AuthGRPCAddr, err)
	}

	var dbPool *pgxpool.Pool
	if cfg.DatabaseURL != "" {
		pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
		if err != nil {
			_ = authConn.Close()
			return nil, fmt.Errorf("connect github database pool: %w", err)
		}
		dbPool = pool
	}

	var instRepo repository.InstallationRepository
	if dbPool != nil {
		instRepo = repository.NewPostgresInstallationRepository(dbPool)
	}

	privKeyPEM := cfg.GitHubAppPrivateKey
	if privKeyPEM == "" {
		privKeyPEM = cfg.GitHubAppPrivateKeyPath
	}

	ghApp, err := provider.NewGitHubAppProvider(provider.GitHubAppConfig{
		AppID:         cfg.GitHubAppID,
		AppSlug:       cfg.GitHubAppSlug,
		PrivateKeyPEM: privKeyPEM,
		StateSecret:   cfg.GitHubAppStateSecret,
		APIURL:        cfg.GitHubAPIURL,
	})
	if err != nil {
		if dbPool != nil {
			dbPool.Close()
		}
		_ = authConn.Close()
		return nil, fmt.Errorf("configure github app provider: %w", err)
	}

	authClient := authv1.NewAuthServiceClient(authConn)
	authorizer := &authAuthorizer{client: authClient}

	var ghClientOpts []client.Option
	if cfg.HTTPTimeout > 0 {
		ghClientOpts = append(ghClientOpts, client.WithHTTPClient(&http.Client{Timeout: cfg.HTTPTimeout}))
	}
	ghClientOpts = append(ghClientOpts,
		client.WithCacheTTL(cfg.CacheTTL),
		client.WithMaxResponseBytes(cfg.MaxResponseBytes),
	)
	ghClient := client.NewHTTPClient(cfg.GitHubAPIURL, ghClientOpts...)

	svc := service.NewService(
		service.WithAuthorizer(authorizer),
		service.WithGitHubApp(ghApp),
		service.WithInstallationRepository(instRepo),
		service.WithGitHubClient(ghClient),
	)

	auditEmitter, err := grpcruntime.InitAuditEmitter("github", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
	if err != nil {
		if dbPool != nil {
			dbPool.Close()
		}
		_ = authConn.Close()
		return nil, err
	}

	cleanup := func() {
		if auditEmitter != nil {
			_ = auditEmitter.Close()
		}
		if dbPool != nil {
			dbPool.Close()
		}
		_ = authConn.Close()
	}

	webhookHandler := webhook.NewWebhookHandler(
		cfg.GitHubWebhookSecret,
		cfg.GitHubWebhookMaxBytes,
		svc,
		&auditEmitterAdapter{emitter: auditEmitter},
	)
	service.WithWebhookHandler(webhookHandler)(svc)

	handler := handlers.NewServer(svc, handlers.WithAuditEmitter(auditEmitter))

	var extraInterceptors []grpc.UnaryServerInterceptor
	if auditEmitter != nil {
		extraInterceptors = append(extraInterceptors, pkgAudit.UnaryServerInterceptor(auditEmitter, "github", nil))
	}

	var certFile, keyFile, clientCA string
	if cfg.TLSEnabled {
		certFile = cfg.TLSCertFile
		keyFile = cfg.TLSKeyFile
		clientCA = cfg.TLSCAFile
	}
	requireCert := cfg.TLSEnabled && cfg.TLSClientAuth

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:            "github",
		Env:                    cfg.Env,
		TLSCertFile:            certFile,
		TLSKeyFile:             keyFile,
		ClientCAFile:           clientCA,
		RequireClientCert:      &requireCert,
		AllowPlaintextTLSMode:  true,
		AllowedClients:         cfg.AllowedClients,
		ExtraUnaryInterceptors: extraInterceptors,
	}, func(srv *grpc.Server, _ grpcauth.ServiceAuthConfig) {
		githubv1.RegisterGitHubServiceServer(srv, handler)
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	return &App{
		cfg:          cfg,
		dbPool:       dbPool,
		authConn:     authConn,
		auditEmitter: auditEmitter,
		grpcServer:   grpcServer,
	}, nil
}

// Run listens and serves incoming gRPC traffic until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	defer a.authConn.Close()
	if a.dbPool != nil {
		defer a.dbPool.Close()
	}
	if a.auditEmitter != nil {
		defer a.auditEmitter.Close()
	}

	return grpcruntime.Serve(ctx, "github", a.cfg.EffectiveGRPCAddr(), a.grpcServer)
}
