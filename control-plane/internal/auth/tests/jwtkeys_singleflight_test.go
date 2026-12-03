package tests

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/jwtkeys"
)

type blockingJWKSProvider struct {
	started  chan struct{}
	release  chan struct{}
	calls    atomic.Int32
	failNext atomic.Bool
	jwks     []jwtkeys.JWK
}

func (p *blockingJWKSProvider) FetchJWKS(ctx context.Context) ([]jwtkeys.JWK, error) {
	p.calls.Add(1)
	if p.started != nil {
		select {
		case p.started <- struct{}{}:
		default:
		}
	}
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if p.failNext.Swap(false) {
		return nil, errors.New("transient jwks failure")
	}
	return p.jwks, nil
}

func TestVerifier_SingleflightDoesNotBlockKnownKeyAndRetriesAfterError(t *testing.T) {
	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	signer1, err := jwtkeys.NewSigner(priv1, "k1", "kr0n-auth", "kr0n-api", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := jwtkeys.NewSigner(priv2, "k2", "kr0n-auth", "kr0n-api", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	tok1, _, err := signer1.Sign(uuid.New(), uuid.New(), now)
	if err != nil {
		t.Fatal(err)
	}
	tok2, _, err := signer2.Sign(uuid.New(), uuid.New(), now)
	if err != nil {
		t.Fatal(err)
	}

	prov := &blockingJWKSProvider{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
		jwks:    []jwtkeys.JWK{signer2.PublicJWK()},
	}
	prov.failNext.Store(true)

	verifier, err := jwtkeys.NewVerifier(
		map[string]ed25519.PublicKey{"k1": priv1.Public().(ed25519.PublicKey)},
		"kr0n-auth",
		"kr0n-api",
		jwtkeys.WithKeySetProvider(prov, 30*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Start a refresh for unknown kid "k2" that blocks inside FetchJWKS.
	done := make(chan error, 1)
	go func() {
		_, verifyErr := verifier.VerifyContext(context.Background(), tok2, now)
		done <- verifyErr
	}()
	<-prov.started

	// Known kid "k1" must verify immediately without blocking on the in-flight FetchJWKS.
	verifyKnownDone := make(chan error, 1)
	go func() {
		_, verifyErr := verifier.VerifyContext(context.Background(), tok1, now)
		verifyKnownDone <- verifyErr
	}()
	select {
	case err := <-verifyKnownDone:
		if err != nil {
			t.Fatalf("known kid verification failed while refresh in flight: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("known kid verification stalled waiting on JWKS network refresh")
	}

	// Release the first (failing) fetch.
	close(prov.release)
	if err := <-done; err == nil {
		t.Fatal("expected first unknown-kid verification to fail on transient fetch error")
	}

	// Because the first fetch failed, lastRefresh must NOT have been advanced — immediate retry must succeed.
	prov.release = nil
	if _, err := verifier.VerifyContext(context.Background(), tok2, now); err != nil {
		t.Fatalf("expected immediate retry after failed JWKS fetch to succeed, got %v", err)
	}
	if prov.calls.Load() != 2 {
		t.Fatalf("expected 2 FetchJWKS calls (1 failed + 1 retry), got %d", prov.calls.Load())
	}
}
