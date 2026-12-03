package grpcruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

const defaultShutdownTimeout = 10 * time.Second

// IsDev reports whether env designates a local development environment.
func IsDev(env string) bool {
	return env == "dev" || env == "development"
}

// EffectiveClientCAFile returns primary if non-empty, otherwise fallback.
func EffectiveClientCAFile(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

// AuditConfig captures shared AMQP audit emitter environment settings.
type AuditConfig struct {
	AuditRabbitMQURL  string `env:"AUDIT_RABBITMQ_URL"`
	AuditExchangeName string `env:"AUDIT_EXCHANGE_NAME" envDefault:"audit.events"`
}

// InitAuditEmitter connects a RabbitMQ audit emitter when amqpURL is configured.
func InitAuditEmitter(serviceName, amqpURL, exchangeName string) (pkgAudit.Emitter, error) {
	if strings.TrimSpace(amqpURL) == "" {
		return nil, nil
	}
	emitter, err := pkgAudit.NewRabbitMQEmitter(pkgAudit.EmitterConfig{
		AMQPURL:      amqpURL,
		ServiceName:  serviceName,
		ExchangeName: exchangeName,
	})
	if err != nil {
		return nil, fmt.Errorf("connect %s audit rabbitmq emitter: %w", serviceName, err)
	}
	return emitter, nil
}

// ServerSpec parameterizes gRPC TLS, service-to-service mTLS auth, and interceptors.
type ServerSpec struct {
	ServiceName            string
	Env                    string
	TLSCertFile            string
	TLSKeyFile             string
	ClientCAFile           string
	AllowedClients         []string
	IsProtectedMethod      func(fullMethod string) bool
	ExtraUnaryInterceptors []grpc.UnaryServerInterceptor
	AllowPlaintextTLSMode  bool
	RequireClientCert      *bool
}

// ClientTLSConfig parameterizes outbound gRPC TLS/mTLS client credentials.
type ClientTLSConfig struct {
	Enabled            bool
	CertFile           string
	KeyFile            string
	CAFile             string
	ServerName         string
	InsecureSkipVerify bool
}

// NewServer builds a gRPC server with uniform TLS, ServiceAuthConfig, and unary interceptors,
// passing the resolved ServiceAuthConfig to register and returning the constructed *grpc.Server.
func NewServer(spec ServerSpec, register func(*grpc.Server, grpcauth.ServiceAuthConfig)) (*grpc.Server, grpcauth.ServiceAuthConfig, error) {
	isDev := IsDev(spec.Env)

	requireCert := !isDev || spec.ClientCAFile != ""
	if spec.RequireClientCert != nil {
		requireCert = *spec.RequireClientCert
	}

	serviceAuthCfg := grpcauth.ServiceAuthConfig{
		Enabled:            !isDev || spec.ClientCAFile != "",
		RequireClientCert:  requireCert,
		AllowedClientNames: spec.AllowedClients,
		AllowInsecureDev:   isDev && spec.ClientCAFile == "",
		IsProtectedMethod:  spec.IsProtectedMethod,
	}
	if spec.AllowPlaintextTLSMode && !requireCert {
		serviceAuthCfg.AllowInsecureDev = isDev
	}

	var serverOpts []grpc.ServerOption
	if spec.TLSCertFile != "" && spec.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(spec.TLSCertFile, spec.TLSKeyFile)
		if err != nil {
			return nil, grpcauth.ServiceAuthConfig{}, fmt.Errorf("load %s server cert/key: %w", spec.ServiceName, err)
		}
		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		if spec.ClientCAFile != "" {
			caPEM, err := os.ReadFile(spec.ClientCAFile)
			if err != nil {
				return nil, grpcauth.ServiceAuthConfig{}, fmt.Errorf("read client ca file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, grpcauth.ServiceAuthConfig{}, errors.New("failed to parse client ca cert: file contains no valid certificates")
			}
			tlsConfig.ClientCAs = pool
			if requireCert {
				tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
		serverOpts = append(serverOpts, grpc.Creds(credentials.NewTLS(tlsConfig)))
	} else if !isDev {
		return nil, grpcauth.ServiceAuthConfig{}, errors.New("plaintext gRPC is only allowed when KR0N_ENV=dev")
	}

	interceptors := make([]grpc.UnaryServerInterceptor, 0, 1+len(spec.ExtraUnaryInterceptors))
	interceptors = append(interceptors, grpcauth.NewServiceAuthInterceptor(serviceAuthCfg))
	interceptors = append(interceptors, spec.ExtraUnaryInterceptors...)
	serverOpts = append(serverOpts, grpc.ChainUnaryInterceptor(interceptors...))

	srv := grpc.NewServer(serverOpts...)
	if register != nil {
		register(srv, serviceAuthCfg)
	}
	return srv, serviceAuthCfg, nil
}

// Serve binds addr and serves srv until ctx cancels (gracefully stopping with a 10s deadline) or serve fails.
func Serve(ctx context.Context, serviceName, addr string, srv *grpc.Server) error {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s on %s: %w", serviceName, addr, err)
	}
	defer func() { _ = lis.Close() }()

	errChan := make(chan error, 1)
	go func() {
		log.Printf("%s gRPC service listening on %s", serviceName, addr)
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			errChan <- err
		}
		close(errChan)
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down %s gRPC service gracefully...", serviceName)
		stopped := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(stopped)
		}()

		timer := time.NewTimer(defaultShutdownTimeout)
		defer timer.Stop()
		select {
		case <-stopped:
			log.Printf("%s gRPC service stopped successfully", serviceName)
		case <-timer.C:
			log.Printf("%s gRPC graceful shutdown timed out, forcing stop", serviceName)
			srv.Stop()
		}
		return nil
	case err := <-errChan:
		return err
	}
}

// NewDialCredentials constructs transport credentials for internal mTLS or insecure dev gRPC dials.
func NewDialCredentials(cfg ClientTLSConfig) (credentials.TransportCredentials, error) {
	if !cfg.Enabled {
		return insecure.NewCredentials(), nil
	}
	tlsCfg := &tls.Config{
		ServerName:         cfg.ServerName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	if cfg.CAFile != "" {
		caPEM, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca cert file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("ca file contains no valid certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		clientCert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{clientCert}
	}
	return credentials.NewTLS(tlsCfg), nil
}
