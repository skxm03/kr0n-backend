package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	auditv1 "github.com/skxm03/kr0n-backend/control-plane/gen/audit/v1"
	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/jwtkeys"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/oauth"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/outbox"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/service"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/email"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App encapsulates the Auth gRPC service dependencies and lifecycle.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	auditConn    *grpc.ClientConn
	rmqSender    *email.RabbitMQSender
	auditEmitter pkgAudit.Emitter
	outboxWorker *outbox.Worker
	grpcServer   *grpc.Server
}

// NewApp wires repositories, domain services, and the gRPC server for the Auth service.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	dbPool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	var emailEnqueuer email.Enqueuer = email.NewLogSender(nil)
	var rmqSender *email.RabbitMQSender
	if cfg.RabbitMQURL != "" {
		rmqSender, err = email.NewRabbitMQSender(cfg.RabbitMQURL, cfg.EmailQueueName)
		if err != nil {
			dbPool.Close()
			return nil, fmt.Errorf("connect rabbitmq email sender: %w", err)
		}
		emailEnqueuer = rmqSender
	}

	outboxRepo := repository.NewPostgresOutboxRepository(dbPool)
	outboxPublisher := outbox.NewEmailPublisher(emailEnqueuer)
	outboxWorker := outbox.NewWorker(outboxRepo, outboxPublisher, outbox.DefaultConfig())

	auditEmitter, err := grpcruntime.InitAuditEmitter("auth", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
	if err != nil {
		if rmqSender != nil {
			_ = rmqSender.Close()
		}
		dbPool.Close()
		return nil, err
	}

	var auditConn *grpc.ClientConn
	var auditRepo repository.AuditRepository
	if strings.TrimSpace(cfg.AuditGRPCAddr) != "" {
		tlsEnabled := !grpcruntime.IsDev(cfg.Env) || cfg.AuthGRPCClientCAFile != ""
		auditCreds, credErr := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
			Enabled:    tlsEnabled,
			CertFile:   cfg.AuthGRPCTLSCertFile,
			KeyFile:    cfg.AuthGRPCTLSKeyFile,
			CAFile:     cfg.AuthGRPCClientCAFile,
			ServerName: cfg.AuditGRPCServerName,
		})
		if credErr != nil {
			if auditEmitter != nil {
				_ = auditEmitter.Close()
			}
			if rmqSender != nil {
				_ = rmqSender.Close()
			}
			dbPool.Close()
			return nil, fmt.Errorf("build auth audit dial creds: %w", credErr)
		}
		auditConn, err = grpc.NewClient(cfg.AuditGRPCAddr, grpc.WithTransportCredentials(auditCreds))
		if err != nil {
			if auditEmitter != nil {
				_ = auditEmitter.Close()
			}
			if rmqSender != nil {
				_ = rmqSender.Close()
			}
			dbPool.Close()
			return nil, fmt.Errorf("dial audit service (%s): %w", cfg.AuditGRPCAddr, err)
		}
		auditRepo = repository.NewGRPCAuditRepository(auditv1.NewAuditInternalServiceClient(auditConn))
	}
	auditService := service.NewAuditService(auditRepo, service.WithAuditEmitter(auditEmitter))

	cleanup := func() {
		if auditConn != nil {
			_ = auditConn.Close()
		}
		if auditEmitter != nil {
			_ = auditEmitter.Close()
		}
		if rmqSender != nil {
			_ = rmqSender.Close()
		}
		dbPool.Close()
	}

	userRepo := repository.NewPostgresUserRepository(dbPool)
	orgRepo := repository.NewPostgresOrgRepository(dbPool)
	sessionRepo := repository.NewPostgresSessionRepository(dbPool)
	txRunner := repository.NewPostgresTxRunner(dbPool)
	hasher := service.NewBcryptHasher(12)
	userService := service.NewUserService(
		userRepo,
		hasher,
		service.WithSessionRepository(sessionRepo),
		service.WithOrgProvisioner(orgRepo),
		service.WithTxRunner(txRunner),
		service.WithUserAuditRecorder(auditService),
		service.WithOutboxNotifier(outboxWorker),
		service.WithTokenLifetime(cfg.EmailVerificationTokenLifetime),
		service.WithPasswordResetTokenLifetime(cfg.PasswordResetTokenLifetime),
		service.WithRequireVerifiedEmail(cfg.RequireVerifiedEmail),
	)

	isDev := grpcruntime.IsDev(cfg.Env)

	var jwtPrivateKey ed25519.PrivateKey
	if cfg.JWTPrivateKey != "" {
		jwtPrivateKey, err = jwtkeys.ParsePrivateKey(cfg.JWTPrivateKey)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("invalid JWT_PRIVATE_KEY: %w", err)
		}
	} else if isDev {
		_, jwtPrivateKey, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("generate ephemeral dev jwt key: %w", err)
		}
		log.Println("auth: generated ephemeral in-memory Ed25519 key for local development (zero hardcoding)")
	} else {
		cleanup()
		return nil, errors.New("JWT_PRIVATE_KEY is mandatory when KR0N_ENV != dev")
	}

	jwtSigner, err := jwtkeys.NewSigner(jwtPrivateKey, cfg.JWTKeyID, cfg.JWTIssuer, cfg.JWTAudience, cfg.AccessTokenLifetime)
	if err != nil {
		cleanup()
		return nil, err
	}
	tokenIssuer := service.NewDefaultTokenIssuer(jwtSigner)
	sessionService := service.NewSessionService(
		userService,
		sessionRepo,
		tokenIssuer,
		cfg.RefreshTokenLifetime,
		service.WithSessionAuditRecorder(auditService),
	)

	githubOAuth := oauth.NewGitHubProvider(oauth.GitHubConfig{
		ClientID:     cfg.GitHubClientID,
		ClientSecret: cfg.GitHubClientSecret,
		RedirectURL:  cfg.GitHubRedirectURL,
	})

	googleOAuth := oauth.NewGoogleProvider(oauth.GoogleConfig{
		ClientID:     cfg.GoogleClientID,
		ClientSecret: cfg.GoogleClientSecret,
		RedirectURL:  cfg.GoogleRedirectURL,
	})

	orgService := service.NewOrgService(
		orgRepo,
		service.WithOrgOutboxNotifier(outboxWorker),
		service.WithOrgAuditRecorder(auditService),
	)

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:       "auth",
		Env:               cfg.Env,
		TLSCertFile:       cfg.AuthGRPCTLSCertFile,
		TLSKeyFile:        cfg.AuthGRPCTLSKeyFile,
		ClientCAFile:      cfg.AuthGRPCClientCAFile,
		AllowedClients:    cfg.AuthGRPCAllowedClients,
		IsProtectedMethod: handlers.IsProtectedMethod,
	}, func(srv *grpc.Server, serviceAuthConfig grpcauth.ServiceAuthConfig) {
		grpcHandler := handlers.NewServer(
			userService,
			sessionService,
			handlers.WithJWKS(jwtSigner.PublicJWK()),
			handlers.WithGitHubOAuth(githubOAuth),
			handlers.WithGoogleOAuth(googleOAuth),
			handlers.WithOrgService(orgService),
			handlers.WithAuditService(auditService),
			handlers.WithServiceAuthConfig(serviceAuthConfig),
		)
		authv1.RegisterAuthServiceServer(srv, grpcHandler)
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	return &App{
		cfg:          cfg,
		dbPool:       dbPool,
		auditConn:    auditConn,
		rmqSender:    rmqSender,
		auditEmitter: auditEmitter,
		outboxWorker: outboxWorker,
		grpcServer:   grpcServer,
	}, nil
}

// Run starts the gRPC server and outbox background worker, and blocks until ctx is canceled or the server fails.
func (a *App) Run(ctx context.Context) error {
	defer a.dbPool.Close()
	if a.auditConn != nil {
		defer func() { _ = a.auditConn.Close() }()
	}
	if a.rmqSender != nil {
		defer func() { _ = a.rmqSender.Close() }()
	}
	if a.auditEmitter != nil {
		defer func() { _ = a.auditEmitter.Close() }()
	}

	workerCtx, cancelWorker := context.WithCancel(ctx)
	var workerWG sync.WaitGroup
	defer workerWG.Wait()
	defer cancelWorker()

	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		log.Println("auth outbox background worker starting...")
		if err := a.outboxWorker.Start(workerCtx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("auth outbox background worker error: %v", err)
		}
		log.Println("auth outbox background worker stopped")
	}()

	return grpcruntime.Serve(ctx, "auth", a.cfg.AuthGRPCAddr, a.grpcServer)
}
