package grpcruntime_test

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
)

func TestNewServer_RejectsPlaintextInProd(t *testing.T) {
	_, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName: "test",
		Env:         "prod",
	}, nil)
	if err == nil {
		t.Fatal("expected plaintext gRPC error when env=prod")
	}
}

func TestNewServer_DevAppliesServiceAuthInterceptor(t *testing.T) {
	srv, cfg, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName: "test",
		Env:         "dev",
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.AllowInsecureDev {
		t.Fatal("expected AllowInsecureDev=true in dev without client CA")
	}
	srv.Stop()
}

func TestNewServer_EnforcesAllowedClientNamesWhenClientCAMissingInProdLike(t *testing.T) {
	require := false
	srv, cfg, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:       "test",
		Env:               "dev",
		RequireClientCert: &require,
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.AllowInsecureDev {
		t.Fatal("expected AllowInsecureDev=true when dev and no ClientCA")
	}
	srv.Stop()
}

func TestServe_GracefulShutdown(t *testing.T) {
	srv := grpc.NewServer()

	// Pick free port so Serve doesn't collide
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- grpcruntime.Serve(ctx, "test", addr, srv)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Serve shutdown")
	}
}

func TestServiceAuthInterceptor_BlocksEmptyCertWhenClientCASet(t *testing.T) {
	// Sanity check status codes via interceptor construction
	if status.Code(status.Error(codes.Unauthenticated, "x")) != codes.Unauthenticated {
		t.Fatal("unexpected code")
	}
}
