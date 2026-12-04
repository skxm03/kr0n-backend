package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	auditv1 "github.com/skxm03/kr0n-backend/control-plane/gen/audit/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/audit"
	"github.com/skxm03/kr0n-backend/control-plane/internal/audit/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/audit/sinks"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

func main() {
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("audit worker config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var sharedPool *pgxpool.Pool
	if strings.TrimSpace(cfg.DatabaseURL) != "" {
		sharedPool, err = database.NewPostgresPool(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf("connect audit postgres (%s): %v", "AUDIT_DATABASE_URL", err)
		}
	}

	buildSinks := func(ctx context.Context, cfg *config.Config) (audit.Sink, error) {
		requested := cfg.Sinks
		if len(requested) == 0 {
			requested = []string{"postgres", "logger"}
		}

		var primary []audit.Sink
		var auxiliary []audit.Sink

		cleanup := func() {
			for _, s := range primary {
				_ = s.Close()
			}
			for _, s := range auxiliary {
				_ = s.Close()
			}
		}

		for _, raw := range requested {
			name := strings.ToLower(strings.TrimSpace(raw))
			switch name {
			case "", "none":
				continue
			case "postgres", "postgresql", "db":
				if sharedPool == nil {
					cleanup()
					return nil, fmt.Errorf("AUDIT_DATABASE_URL is required when postgres audit sink is enabled")
				}
				primary = append(primary, sinks.NewPostgresSink(sharedPool, false))
			case "logger", "stdout", "log":
				auxiliary = append(auxiliary, sinks.NewLoggerSink(os.Stdout))
			default:
				cleanup()
				return nil, fmt.Errorf("unknown audit sink %q (supported: postgres, logger)", name)
			}
		}

		if len(primary) == 0 && len(auxiliary) == 0 {
			primary = append(primary, sinks.NewLoggerSink(os.Stdout))
		}

		return sinks.NewTieredMultiSink(primary, auxiliary), nil
	}

	var opts []audit.Option
	if sharedPool != nil && strings.TrimSpace(cfg.GRPCAddr) != "" {
		grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
			ServiceName:    "audit",
			Env:            cfg.Env,
			TLSCertFile:    cfg.TLSCertFile,
			TLSKeyFile:     cfg.TLSKeyFile,
			ClientCAFile:   cfg.EffectiveClientCAFile(),
			AllowedClients: cfg.AllowedClients,
		}, func(srv *grpc.Server, serviceAuthCfg grpcauth.ServiceAuthConfig) {
			queryRepo := audit.NewPostgresQueryRepository(sharedPool)
			auditv1.RegisterAuditInternalServiceServer(srv, audit.NewInternalServer(queryRepo, serviceAuthCfg))
		})
		if err != nil {
			sharedPool.Close()
			log.Fatalf("audit gRPC query server init error: %v", err)
		}
		opts = append(opts, audit.WithQueryServer(grpcServer, cfg.GRPCAddr, sharedPool))
	} else if sharedPool != nil {
		defer sharedPool.Close()
	}

	app, err := audit.NewApp(ctx, cfg, buildSinks, opts...)
	if err != nil {
		if sharedPool != nil {
			sharedPool.Close()
		}
		log.Fatalf("audit worker init error: %v", err)
	}

	if err := app.Run(ctx); err != nil {
		log.Fatalf("audit worker runtime error: %v", err)
	}
	log.Println("audit worker service stopped cleanly")
}
