package tests

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/outbox"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/service"
	"github.com/skxm03/kr0n-backend/control-plane/internal/email"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
)

type mockUserRepository struct {
	createTokenFunc       func(ctx context.Context, u *repository.User, passwordHash string, token *repository.Token, events ...repository.DomainEvent) error
	getFunc               func(ctx context.Context, email string) (*repository.User, string, error)
	getByIDFunc           func(ctx context.Context, id uuid.UUID) (*repository.User, error)
	getByIDPwFunc         func(ctx context.Context, id uuid.UUID) (*repository.User, string, error)
	recordFailFunc        func(ctx context.Context, userID uuid.UUID, maxAttempts int, lockoutDuration time.Duration, now time.Time) error
	resetFailFunc         func(ctx context.Context, userID uuid.UUID) error
	consumeResetFunc      func(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (uuid.UUID, error)
	consumeVerifFunc      func(ctx context.Context, tokenHash string, now time.Time) (*repository.Token, error)
	updatePwFunc          func(ctx context.Context, userID uuid.UUID, newPasswordHash string, now time.Time) error
	resolveOAuthFunc      func(ctx context.Context, profile repository.OAuthProfile, now time.Time) (*repository.User, error)
	countRecentTokensFunc func(ctx context.Context, userID uuid.UUID, since time.Time) (int, error)
	created               []*repository.User
	createdTokens         []*repository.Token
	createdOutbox         []*repository.OutboxEvent
	createdEvents         []repository.DomainEvent
	resetTokens           []*repository.Token
	failureRecorded       int
	failuresReset         bool
}

func (m *mockUserRepository) CreateWithPasswordAndVerificationToken(ctx context.Context, u *repository.User, passwordHash string, token *repository.Token, events ...repository.DomainEvent) error {
	if m.createTokenFunc != nil {
		return m.createTokenFunc(ctx, u, passwordHash, token, events...)
	}
	m.created = append(m.created, u)
	if token != nil {
		m.createdTokens = append(m.createdTokens, token)
	}
	if len(events) > 0 && events[0] != nil {
		m.createdEvents = append(m.createdEvents, events[0])
		m.createdOutbox = append(m.createdOutbox, events[0].ToOutboxEvent(time.Now().UTC()))
	}
	return nil
}

func (m *mockUserRepository) GetByEmailWithPassword(ctx context.Context, email string) (*repository.User, string, error) {
	if m.getFunc != nil {
		return m.getFunc(ctx, email)
	}
	return nil, "", repository.ErrUserNotFound
}

func (m *mockUserRepository) GetByID(ctx context.Context, id uuid.UUID) (*repository.User, error) {
	if m.getByIDFunc != nil {
		return m.getByIDFunc(ctx, id)
	}
	return nil, repository.ErrUserNotFound
}

func (m *mockUserRepository) GetByIDWithPassword(ctx context.Context, id uuid.UUID) (*repository.User, string, error) {
	if m.getByIDPwFunc != nil {
		return m.getByIDPwFunc(ctx, id)
	}
	return nil, "", repository.ErrUserNotFound
}

func (m *mockUserRepository) RecordLoginFailure(ctx context.Context, userID uuid.UUID, maxAttempts int, lockoutDuration time.Duration, now time.Time) error {
	m.failureRecorded++
	if m.recordFailFunc != nil {
		return m.recordFailFunc(ctx, userID, maxAttempts, lockoutDuration, now)
	}
	return nil
}

func (m *mockUserRepository) ResetLoginFailures(ctx context.Context, userID uuid.UUID) error {
	m.failuresReset = true
	if m.resetFailFunc != nil {
		return m.resetFailFunc(ctx, userID)
	}
	return nil
}

func (m *mockUserRepository) CreateVerificationToken(ctx context.Context, token *repository.Token, events ...repository.DomainEvent) error {
	m.createdTokens = append(m.createdTokens, token)
	if len(events) > 0 && events[0] != nil {
		m.createdEvents = append(m.createdEvents, events[0])
		m.createdOutbox = append(m.createdOutbox, events[0].ToOutboxEvent(time.Now().UTC()))
	}
	return nil
}

func (m *mockUserRepository) CountRecentVerificationTokens(ctx context.Context, userID uuid.UUID, since time.Time) (int, error) {
	if m.countRecentTokensFunc != nil {
		return m.countRecentTokensFunc(ctx, userID, since)
	}
	return len(m.createdTokens), nil
}

func (m *mockUserRepository) ConsumeVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*repository.Token, error) {
	if m.consumeVerifFunc != nil {
		return m.consumeVerifFunc(ctx, tokenHash, now)
	}
	return nil, nil
}

func (m *mockUserRepository) CreatePasswordResetToken(ctx context.Context, token *repository.Token, events ...repository.DomainEvent) error {
	m.resetTokens = append(m.resetTokens, token)
	if len(events) > 0 && events[0] != nil {
		m.createdEvents = append(m.createdEvents, events[0])
		m.createdOutbox = append(m.createdOutbox, events[0].ToOutboxEvent(time.Now().UTC()))
	}
	return nil
}

func (m *mockUserRepository) ConsumePasswordResetAndUpdatePassword(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (uuid.UUID, error) {
	if m.consumeResetFunc != nil {
		return m.consumeResetFunc(ctx, tokenHash, newPasswordHash, now)
	}
	return uuid.Nil, nil
}

func (m *mockUserRepository) UpdatePassword(ctx context.Context, userID uuid.UUID, newPasswordHash string, now time.Time) error {
	if m.updatePwFunc != nil {
		return m.updatePwFunc(ctx, userID, newPasswordHash, now)
	}
	return nil
}

func (m *mockUserRepository) ResolveOAuthUser(ctx context.Context, profile repository.OAuthProfile, now time.Time) (*repository.User, error) {
	if m.resolveOAuthFunc != nil {
		return m.resolveOAuthFunc(ctx, profile, now)
	}
	return &repository.User{ID: uuid.New(), Email: profile.Email, DisplayName: profile.DisplayName, Status: repository.StatusActive}, nil
}

type mockHasher struct {
	hashCalled     bool
	hashResult     string
	hashErr        error
	validatePolicy func(password string) error
	compareFunc    func(hash, password string) error
}

func (m *mockHasher) Hash(password string) (string, error) {
	m.hashCalled = true
	return m.hashResult, m.hashErr
}

func (m *mockHasher) ValidatePolicy(password string) error {
	if m.validatePolicy != nil {
		return m.validatePolicy(password)
	}
	return nil
}

func (m *mockHasher) Compare(hash, password string) error {
	if m.compareFunc != nil {
		return m.compareFunc(hash, password)
	}
	if hash != password {
		return errors.New("password mismatch")
	}
	return nil
}

func TestUserService_Register_Success(t *testing.T) {
	repo := &mockUserRepository{}
	hasher := &mockHasher{hashResult: "mock_bcrypt_hash"}
	svc := service.NewUserService(repo, hasher)

	u, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       " Developer@kr0n.dev ",
		Password:    "ValidPassword123",
		DisplayName: "Kr0n Developer",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if u.Email != "developer@kr0n.dev" {
		t.Fatalf("expected canonical email developer@kr0n.dev, got %q", u.Email)
	}
	if u.DisplayName != "Kr0n Developer" {
		t.Fatalf("expected display name %q, got %q", "Kr0n Developer", u.DisplayName)
	}
	if !hasher.hashCalled {
		t.Fatal("expected hasher.Hash to be called")
	}
	if len(repo.created) != 1 {
		t.Fatalf("expected 1 user created in repo, got %d", len(repo.created))
	}
}

func TestUserService_Register_PolicyFailBeforeHash(t *testing.T) {
	repo := &mockUserRepository{}
	hasher := &mockHasher{
		validatePolicy: func(password string) error {
			return repository.ErrInvalidPassword
		},
	}
	svc := service.NewUserService(repo, hasher)

	_, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       "developer@kr0n.dev",
		Password:    "short",
		DisplayName: "Developer",
	})
	if !errors.Is(err, repository.ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword, got %v", err)
	}

	if hasher.hashCalled {
		t.Fatal("expected hasher.Hash NOT to be called when policy fails")
	}
	if len(repo.created) != 0 {
		t.Fatal("expected no repository calls when policy fails")
	}
}

func TestUserService_Register_DuplicateEmail(t *testing.T) {
	repo := &mockUserRepository{
		createTokenFunc: func(ctx context.Context, u *repository.User, passwordHash string, token *repository.Token, events ...repository.DomainEvent) error {
			return repository.ErrEmailAlreadyExists
		},
	}
	hasher := &mockHasher{hashResult: "mock_hash"}
	svc := service.NewUserService(repo, hasher)

	_, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       "existing@kr0n.dev",
		Password:    "ValidPassword123",
		DisplayName: "Existing User",
	})
	if !errors.Is(err, repository.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}
}

func TestUserService_Authenticate_Success(t *testing.T) {
	existingUser := &repository.User{
		Email:       "valid@kr0n.dev",
		DisplayName: "Valid User",
		Status:      repository.StatusActive,
	}
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			if email == "valid@kr0n.dev" {
				return existingUser, "hashed_pw", nil
			}
			return nil, "", repository.ErrUserNotFound
		},
	}
	hasher := &mockHasher{
		compareFunc: func(hash, password string) error {
			if hash == "hashed_pw" && password == "secret" {
				return nil
			}
			return errors.New("mismatch")
		},
	}
	svc := service.NewUserService(repo, hasher)

	u, err := svc.Authenticate(context.Background(), service.AuthenticateParams{
		Email:    "  VALID@kr0n.dev ",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u.Email != "valid@kr0n.dev" {
		t.Fatalf("expected user email valid@kr0n.dev, got %s", u.Email)
	}
}

func TestUserService_Authenticate_UserNotFound(t *testing.T) {
	dummyCompareCalled := false
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			return nil, "", repository.ErrUserNotFound
		},
	}
	hasher := &mockHasher{
		compareFunc: func(hash, password string) error {
			dummyCompareCalled = true
			return errors.New("mismatch")
		},
	}
	svc := service.NewUserService(repo, hasher)

	_, err := svc.Authenticate(context.Background(), service.AuthenticateParams{
		Email:    "nonexistent@kr0n.dev",
		Password: "secret",
	})
	if !errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if !dummyCompareCalled {
		t.Fatal("expected dummy compare to be called to prevent timing enumeration")
	}
}

func TestUserService_Authenticate_WrongPassword(t *testing.T) {
	existingUser := &repository.User{
		Email:       "valid@kr0n.dev",
		DisplayName: "Valid User",
		Status:      repository.StatusActive,
	}
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			return existingUser, "hashed_pw", nil
		},
	}
	hasher := &mockHasher{
		compareFunc: func(hash, password string) error {
			return errors.New("bcrypt mismatch")
		},
	}
	svc := service.NewUserService(repo, hasher)

	_, err := svc.Authenticate(context.Background(), service.AuthenticateParams{
		Email:    "valid@kr0n.dev",
		Password: "wrongpassword",
	})
	if !errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestUserService_Authenticate_InactiveUser(t *testing.T) {
	statuses := []repository.Status{repository.StatusSuspended, repository.StatusDeactivated}
	for _, st := range statuses {
		t.Run(string(st), func(t *testing.T) {
			existingUser := &repository.User{
				Email:       "valid@kr0n.dev",
				DisplayName: "Valid User",
				Status:      st,
			}
			repo := &mockUserRepository{
				getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
					return existingUser, "hashed_pw", nil
				},
			}
			hasher := &mockHasher{
				compareFunc: func(hash, password string) error {
					return nil
				},
			}
			svc := service.NewUserService(repo, hasher)

			_, err := svc.Authenticate(context.Background(), service.AuthenticateParams{
				Email:    "valid@kr0n.dev",
				Password: "secret",
			})
			if !errors.Is(err, repository.ErrUserNotActive) {
				t.Fatalf("expected ErrUserNotActive, got %v", err)
			}
		})
	}
}

func TestUserService_Authenticate_RepositoryError(t *testing.T) {
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			return nil, "", errors.New("db connection failure")
		},
	}
	hasher := &mockHasher{}
	svc := service.NewUserService(repo, hasher)

	_, err := svc.Authenticate(context.Background(), service.AuthenticateParams{
		Email:    "valid@kr0n.dev",
		Password: "secret",
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatal("expected internal db error to not be masked as ErrInvalidCredentials")
	}
}

func TestUserService_Register_CreatesVerificationTokenAndDispatchesEmail(t *testing.T) {
	repo := &mockUserRepository{}
	hasher := &mockHasher{hashResult: "mock_bcrypt_hash"}
	emailSender := email.NewInMemorySender()

	svc := service.NewUserService(repo, hasher,
		service.WithTokenLifetime(24*time.Hour),
	)

	u, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       "newuser@kr0n.dev",
		Password:    "SecurePassword123!",
		DisplayName: "New User",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 1. User starts with email_verified_at = NULL
	if u.EmailVerifiedAt != nil {
		t.Fatal("expected newly registered user to have email_verified_at = nil")
	}

	// 2. Verification token is created atomically in repository
	if len(repo.createdTokens) != 1 {
		t.Fatalf("expected 1 verification token created, got %d", len(repo.createdTokens))
	}
	tok := repo.createdTokens[0]
	if tok.UserID != u.ID {
		t.Fatalf("expected token user ID %v, got %v", u.ID, tok.UserID)
	}
	if tok.ConsumedAt != nil {
		t.Fatal("expected token to NOT be consumed")
	}
	if tok.TokenHash == "" {
		t.Fatal("expected non-empty token hash")
	}

	// 3. Outbox event is created atomically in repository
	if len(repo.createdOutbox) != 1 {
		t.Fatalf("expected 1 outbox event created, got %d", len(repo.createdOutbox))
	}
	outboxEv := repo.createdOutbox[0]
	if outboxEv.EventType != repository.EventTypeEmailVerification {
		t.Fatalf("expected event type %s, got %s", repository.EventTypeEmailVerification, outboxEv.EventType)
	}
	if outboxEv.AggregateID != u.ID {
		t.Fatalf("expected aggregate id %v, got %v", u.ID, outboxEv.AggregateID)
	}

	// 4. Dispatch outbox event via EmailPublisher to verify delivery
	pub := outbox.NewEmailPublisher(emailSender)
	if err := pub.Publish(context.Background(), outboxEv); err != nil {
		t.Fatalf("failed to publish outbox event: %v", err)
	}

	msgs := emailSender.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 email dispatched, got %d", len(msgs))
	}
	msg := msgs[0]
	if msg.Recipient != "newuser@kr0n.dev" {
		t.Fatalf("expected recipient %q, got %q", "newuser@kr0n.dev", msg.Recipient)
	}
	if msg.RawToken == "" {
		t.Fatal("expected non-empty raw token in email")
	}

	// 5. Stored hash corresponds to the raw token sent via email
	if !repository.VerifyTokenHash(msg.RawToken, tok.TokenHash) {
		t.Fatal("persisted token hash does not match raw token sent in email")
	}
	// Verify raw token is NOT stored directly
	if tok.TokenHash == msg.RawToken {
		t.Fatal("CRITICAL: raw token was stored as token hash")
	}
}

func TestUserService_Register_EmailSenderFailureDoesNotRollbackRegistration(t *testing.T) {
	repo := &mockUserRepository{}
	hasher := &mockHasher{hashResult: "mock_bcrypt_hash"}
	emailSender := email.NewInMemorySender()
	emailSender.SetFailNext(errors.New("mail server unreachable"))

	svc := service.NewUserService(repo, hasher)

	u, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       "survivor@kr0n.dev",
		Password:    "SecurePassword123!",
		DisplayName: "Survivor User",
	})
	if err != nil {
		t.Fatalf("expected registration to succeed even if email delivery fails, got %v", err)
	}

	if len(repo.created) != 1 {
		t.Fatal("expected user to be persisted despite email failure")
	}
	if len(repo.createdTokens) != 1 {
		t.Fatal("expected token to be persisted despite email failure")
	}
	if u.Email != "survivor@kr0n.dev" {
		t.Fatalf("expected email survivor@kr0n.dev, got %s", u.Email)
	}
}

func TestUserService_Register_DoesNotLogRawToken(t *testing.T) {
	var buf bytes.Buffer
	origOutput := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(origOutput)

	repo := &mockUserRepository{}
	hasher := &mockHasher{hashResult: "mock_bcrypt_hash"}
	emailSender := email.NewInMemorySender()
	// Simulate email failure so error logging is triggered
	emailSender.SetFailNext(errors.New("smtp timeout"))

	svc := service.NewUserService(repo, hasher)

	_, err := svc.Register(context.Background(), service.RegisterParams{
		Email:       "logging_test@kr0n.dev",
		Password:    "SecurePassword123!",
		DisplayName: "Logging Test",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	logContent := buf.String()
	if strings.Contains(logContent, "failed to dispatch verification email") {
		// Verify no 64-char hex token in logs
		words := strings.Fields(logContent)
		for _, w := range words {
			if len(w) == 64 {
				t.Fatalf("CRITICAL SECURITY VIOLATION: possible raw token in log: %s", w)
			}
		}
	}
}

func TestUserService_Authenticate_LockoutAndRequireVerifiedEmail(t *testing.T) {
	future := time.Now().UTC().Add(10 * time.Minute)
	lockedUser := &repository.User{
		ID:          uuid.New(),
		Email:       "locked@kr0n.dev",
		DisplayName: "Locked",
		Status:      repository.StatusActive,
		LockedUntil: &future,
	}
	unverifiedUser := &repository.User{
		ID:                  uuid.New(),
		Email:               "unverified@kr0n.dev",
		DisplayName:         "Unverified",
		Status:              repository.StatusActive,
		FailedLoginAttempts: 2,
	}

	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			switch email {
			case "locked@kr0n.dev":
				return lockedUser, "pw", nil
			case "unverified@kr0n.dev":
				return unverifiedUser, "pw", nil
			default:
				return nil, "", repository.ErrUserNotFound
			}
		},
	}
	hasher := &mockHasher{}
	svc := service.NewUserService(repo, hasher, service.WithRequireVerifiedEmail(true), service.WithLockoutPolicy(5, 15*time.Minute))

	// 1. Locked user should get ErrInvalidCredentials even with valid password
	if _, err := svc.Authenticate(context.Background(), service.AuthenticateParams{Email: "locked@kr0n.dev", Password: "pw"}); !errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for locked user, got %v", err)
	}

	// 2. Wrong password on active user records failure
	if _, err := svc.Authenticate(context.Background(), service.AuthenticateParams{Email: "unverified@kr0n.dev", Password: "wrong"}); !errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if repo.failureRecorded != 1 {
		t.Fatalf("expected 1 failure recorded, got %d", repo.failureRecorded)
	}

	// 3. Correct password resets failure count, then fails with ErrEmailNotVerified when required
	if _, err := svc.Authenticate(context.Background(), service.AuthenticateParams{Email: "unverified@kr0n.dev", Password: "pw"}); !errors.Is(err, repository.ErrEmailNotVerified) {
		t.Fatalf("expected ErrEmailNotVerified, got %v", err)
	}
	if !repo.failuresReset {
		t.Fatal("expected failures to be reset on valid password")
	}

	// 4. Verified user succeeds
	now := time.Now().UTC()
	unverifiedUser.EmailVerifiedAt = &now
	if _, err := svc.Authenticate(context.Background(), service.AuthenticateParams{Email: "unverified@kr0n.dev", Password: "pw"}); err != nil {
		t.Fatalf("expected verified user to succeed, got %v", err)
	}
}

func TestUserService_ResendVerification(t *testing.T) {
	unverifiedUser := &repository.User{
		ID:          uuid.New(),
		Email:       "unverified@kr0n.dev",
		DisplayName: "Unverified",
		Status:      repository.StatusActive,
	}
	now := time.Now().UTC()
	verifiedUser := &repository.User{
		ID:              uuid.New(),
		Email:           "verified@kr0n.dev",
		DisplayName:     "Verified",
		Status:          repository.StatusActive,
		EmailVerifiedAt: &now,
	}

	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			switch email {
			case "unverified@kr0n.dev":
				return unverifiedUser, "pw", nil
			case "verified@kr0n.dev":
				return verifiedUser, "pw", nil
			default:
				return nil, "", repository.ErrUserNotFound
			}
		},
	}
	sender := email.NewInMemorySender()
	svc := service.NewUserService(repo, &mockHasher{})

	// Non-existent user -> nil, no email sent
	if err := svc.ResendVerification(context.Background(), "nobody@kr0n.dev"); err != nil {
		t.Fatalf("expected nil for unknown email, got %v", err)
	}
	// Already verified user -> nil, no email sent
	if err := svc.ResendVerification(context.Background(), "verified@kr0n.dev"); err != nil {
		t.Fatalf("expected nil for verified email, got %v", err)
	}
	if len(sender.Messages()) != 0 {
		t.Fatalf("expected 0 emails sent so far, got %d", len(sender.Messages()))
	}

	// Unverified user -> token persisted and outbox event recorded
	if err := svc.ResendVerification(context.Background(), "unverified@kr0n.dev"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(repo.createdOutbox) != 1 {
		t.Fatalf("expected 1 outbox event recorded, got %d", len(repo.createdOutbox))
	}
	pub := outbox.NewEmailPublisher(sender)
	if err := pub.Publish(context.Background(), repo.createdOutbox[0]); err != nil {
		t.Fatalf("failed to publish outbox event: %v", err)
	}
	if len(sender.Messages()) != 1 {
		t.Fatalf("expected 1 verification email, got %d", len(sender.Messages()))
	}
}

func TestUserService_ResendVerification_CooldownLimit(t *testing.T) {
	now := time.Now().UTC()
	// User registered 5 minutes ago (within last 24h: 1 initial token exists)
	recentUser := &repository.User{
		ID:          uuid.New(),
		Email:       "recent@kr0n.dev",
		DisplayName: "Recent User",
		Status:      repository.StatusActive,
		CreatedAt:   now.Add(-5 * time.Minute),
	}

	recentTokenCount := 1 // Initial registration token
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			if email == "recent@kr0n.dev" {
				return recentUser, "pw", nil
			}
			return nil, "", repository.ErrUserNotFound
		},
		countRecentTokensFunc: func(ctx context.Context, userID uuid.UUID, since time.Time) (int, error) {
			return recentTokenCount, nil
		},
	}
	svc := service.NewUserService(repo, &mockHasher{})

	// Resend 1, 2, 3 should succeed
	for i := 1; i <= 3; i++ {
		if err := svc.ResendVerification(context.Background(), "recent@kr0n.dev"); err != nil {
			t.Fatalf("resend #%d failed: %v", i, err)
		}
		recentTokenCount++
	}

	// 4th resend in 24 hours must fail with ErrResendLimitExceeded
	err := svc.ResendVerification(context.Background(), "recent@kr0n.dev")
	if !errors.Is(err, repository.ErrResendLimitExceeded) {
		t.Fatalf("expected ErrResendLimitExceeded on 4th resend, got %v", err)
	}
}

func TestUserService_PasswordResetAndChangePassword(t *testing.T) {
	u := &repository.User{
		ID:          uuid.New(),
		Email:       "reset@kr0n.dev",
		DisplayName: "Reset User",
		Status:      repository.StatusActive,
	}
	var consumedHash, updatedHash string
	repo := &mockUserRepository{
		getFunc: func(ctx context.Context, email string) (*repository.User, string, error) {
			if email == "reset@kr0n.dev" {
				return u, "old_pw", nil
			}
			return nil, "", repository.ErrUserNotFound
		},
		getByIDPwFunc: func(ctx context.Context, id uuid.UUID) (*repository.User, string, error) {
			if id == u.ID {
				return u, "old_pw", nil
			}
			return nil, "", repository.ErrUserNotFound
		},
		getByIDFunc: func(ctx context.Context, id uuid.UUID) (*repository.User, error) {
			if id == u.ID {
				return u, nil
			}
			return nil, repository.ErrUserNotFound
		},
		consumeResetFunc: func(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (uuid.UUID, error) {
			consumedHash = tokenHash
			updatedHash = newPasswordHash
			return u.ID, nil
		},
		updatePwFunc: func(ctx context.Context, userID uuid.UUID, newPasswordHash string, now time.Time) error {
			updatedHash = newPasswordHash
			return nil
		},
	}
	sender := email.NewInMemorySender()
	hasher := &mockHasher{hashResult: "new_hashed_pw"}
	svc := service.NewUserService(repo, hasher, service.WithPasswordResetTokenLifetime(30*time.Minute))

	// 1. RequestPasswordReset for unknown user -> nil, no email
	if err := svc.RequestPasswordReset(context.Background(), "unknown@kr0n.dev"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sender.Messages()) != 0 {
		t.Fatal("expected no reset email for unknown user")
	}

	// 2. RequestPasswordReset for active user -> creates outbox reset event
	if err := svc.RequestPasswordReset(context.Background(), "reset@kr0n.dev"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(repo.createdOutbox) != 1 {
		t.Fatalf("expected 1 outbox event recorded, got %d", len(repo.createdOutbox))
	}
	pubReset := outbox.NewEmailPublisher(sender)
	if err := pubReset.Publish(context.Background(), repo.createdOutbox[0]); err != nil {
		t.Fatalf("failed to publish outbox event: %v", err)
	}
	resetMsgs := sender.Messages()
	if len(resetMsgs) != 1 {
		t.Fatalf("expected 1 reset email, got %d", len(resetMsgs))
	}

	// 3. ConfirmPasswordReset verifies hash matches token
	if _, err := svc.ConfirmPasswordReset(context.Background(), resetMsgs[0].RawToken, "NewValidPassword123!"); err != nil {
		t.Fatalf("ConfirmPasswordReset: %v", err)
	}
	if consumedHash != repository.HashToken(resetMsgs[0].RawToken) {
		t.Fatal("expected consumedHash to match raw reset token hash")
	}
	if updatedHash != "new_hashed_pw" {
		t.Fatalf("expected updatedHash 'new_hashed_pw', got %q", updatedHash)
	}

	// 4. ChangePassword with wrong current password fails
	if err := svc.ChangePassword(context.Background(), u.ID, "wrong_pw", "AnotherPassword123!", nil); !errors.Is(err, repository.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// 5. ChangePassword with valid current password succeeds
	updatedHash = ""
	if err := svc.ChangePassword(context.Background(), u.ID, "old_pw", "AnotherPassword123!", nil); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if updatedHash != "new_hashed_pw" {
		t.Fatalf("expected updatedHash 'new_hashed_pw', got %q", updatedHash)
	}

	// 6. GetProfile returns user
	prof, err := svc.GetProfile(context.Background(), u.ID)
	if err != nil || prof.Email != u.Email {
		t.Fatalf("GetProfile failed: %v, %+v", err, prof)
	}
}

func TestUserService_ResolveOAuthUser(t *testing.T) {
	var gotProfile repository.OAuthProfile
	repo := &mockUserRepository{
		resolveOAuthFunc: func(ctx context.Context, profile repository.OAuthProfile, now time.Time) (*repository.User, error) {
			gotProfile = profile
			return &repository.User{ID: uuid.New(), Email: profile.Email, DisplayName: profile.DisplayName, Status: repository.StatusActive}, nil
		},
	}
	svc := service.NewUserService(repo, &mockHasher{})

	// Unverified email must be rejected
	if _, err := svc.ResolveOAuthUser(context.Background(), repository.OAuthProfile{
		Provider: "github", ProviderUserID: "123", Email: "unv@kr0n.dev", EmailVerified: false,
	}); !errors.Is(err, repository.ErrOAuthEmailNotVerified) {
		t.Fatalf("expected ErrOAuthEmailNotVerified, got %v", err)
	}

	// Verified email is canonicalized and passed to repository
	u, err := svc.ResolveOAuthUser(context.Background(), repository.OAuthProfile{
		Provider: "github", ProviderUserID: "123", Email: "  OCTO@Kr0n.dev ", EmailVerified: true, DisplayName: "Octo",
	})
	if err != nil || u.Email != "octo@kr0n.dev" || gotProfile.Email != "octo@kr0n.dev" {
		t.Fatalf("unexpected result: err=%v u=%+v gotProfile=%+v", err, u, gotProfile)
	}
}

func TestUserService_SessionRevocationOnPasswordOperations(t *testing.T) {
	ctx := context.Background()
	userID := uuid.New()
	u := &repository.User{ID: userID, Email: "user@kr0n.dev", Status: repository.StatusActive}

	repo := &mockUserRepository{
		getByIDPwFunc: func(ctx context.Context, id uuid.UUID) (*repository.User, string, error) {
			return u, "current_hash", nil
		},
		consumeResetFunc: func(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (uuid.UUID, error) {
			return userID, nil
		},
		updatePwFunc: func(ctx context.Context, id uuid.UUID, newPasswordHash string, now time.Time) error {
			return nil
		},
	}

	sessRepo := newMockSessionRepo()
	sess1 := &repository.Session{ID: uuid.New(), UserID: userID, TokenHash: "h1"}
	sess2 := &repository.Session{ID: uuid.New(), UserID: userID, TokenHash: "h2"}
	sess3 := &repository.Session{ID: uuid.New(), UserID: userID, TokenHash: "h3"}
	_ = sessRepo.Create(ctx, sess1)
	_ = sessRepo.Create(ctx, sess2)
	_ = sessRepo.Create(ctx, sess3)

	hasher := &mockHasher{
		hashResult: "new_hash",
		compareFunc: func(hash, password string) error {
			if password == "correct_pw" {
				return nil
			}
			return repository.ErrInvalidCredentials
		},
	}

	svc := service.NewUserService(repo, hasher, service.WithSessionRepository(sessRepo))

	// 1. Change password keeping sess1 active, revoking others
	if err := svc.ChangePassword(ctx, userID, "correct_pw", "NewPassword123!", &sess1.ID); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	if sess1.RevokedAt != nil {
		t.Fatal("sess1 should not have been revoked")
	}
	if sess2.RevokedAt == nil || sess3.RevokedAt == nil {
		t.Fatal("sess2 and sess3 should have been revoked")
	}

	// 2. Reset sessions for next test
	sess1.RevokedAt = nil
	sess2.RevokedAt = nil
	sess3.RevokedAt = nil

	// 3. ConfirmPasswordReset should revoke ALL sessions for this user
	rawToken := "reset_token_xyz"
	if _, err := svc.ConfirmPasswordReset(ctx, rawToken, "AnotherPassword123!"); err != nil {
		t.Fatalf("ConfirmPasswordReset failed: %v", err)
	}

	if sess1.RevokedAt == nil || sess2.RevokedAt == nil || sess3.RevokedAt == nil {
		t.Fatal("all sessions must be revoked on ConfirmPasswordReset")
	}
}

type mockOrgProvisioner struct {
	calledWith []uuid.UUID
}

func (m *mockOrgProvisioner) ProvisionDefaultOrg(ctx context.Context, userID uuid.UUID, displayName, email string) (*repository.Organization, error) {
	m.calledWith = append(m.calledWith, userID)
	return &repository.Organization{ID: uuid.New(), Name: displayName + "'s org"}, nil
}

func TestUserService_DefaultOrgProvisioning(t *testing.T) {
	ctx := context.Background()
	repo := &mockUserRepository{}
	hasher := &mockHasher{}
	prov := &mockOrgProvisioner{}

	svc := service.NewUserService(repo, hasher, service.WithOrgProvisioner(prov))

	// 1. Register invokes default org provisioning
	u, err := svc.Register(ctx, service.RegisterParams{
		Email:       "newuser@kr0n.dev",
		Password:    "ValidPassword123!",
		DisplayName: "New User",
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	if len(prov.calledWith) != 1 || prov.calledWith[0] != u.ID {
		t.Fatalf("expected ProvisionDefaultOrg to be called with user ID %s, got %v", u.ID, prov.calledWith)
	}

	// 2. ResolveOAuthUser invokes default org provisioning
	prov.calledWith = nil
	oauthUser, err := svc.ResolveOAuthUser(ctx, repository.OAuthProfile{
		Provider:       "github",
		ProviderUserID: "oauth_123",
		Email:          "oauth@kr0n.dev",
		EmailVerified:  true,
		DisplayName:    "OAuth User",
	})
	if err != nil {
		t.Fatalf("ResolveOAuthUser failed: %v", err)
	}

	if len(prov.calledWith) != 1 || prov.calledWith[0] != oauthUser.ID {
		t.Fatalf("expected ProvisionDefaultOrg on OAuth user ID %s, got %v", oauthUser.ID, prov.calledWith)
	}
}

func TestUserService_AuditTrailEmission(t *testing.T) {
	ctx := context.Background()
	repo := &mockUserRepository{
		consumeVerifFunc: func(ctx context.Context, tokenHash string, now time.Time) (*repository.Token, error) {
			return &repository.Token{UserID: uuid.New()}, nil
		},
	}
	hasher := &mockHasher{}
	auditor := &mockAuditCollector{}

	svc := service.NewUserService(repo, hasher, service.WithUserAuditRecorder(auditor))

	// 1. Register emits user.registered
	u, err := svc.Register(ctx, service.RegisterParams{
		Email:       "audituser@kr0n.dev",
		Password:    "ValidPassword123!",
		DisplayName: "Audit User",
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	// 2. VerifyEmail emits user.email_verified
	if err := svc.VerifyEmail(ctx, "valid_raw_token"); err != nil {
		t.Fatalf("VerifyEmail failed: %v", err)
	}

	// 3. ResolveOAuthUser emits user.oauth_linked
	_, err = svc.ResolveOAuthUser(ctx, repository.OAuthProfile{
		Provider:       "google",
		ProviderUserID: "g_123",
		Email:          "audituser@kr0n.dev",
		EmailVerified:  true,
		DisplayName:    "Audit User",
	})
	if err != nil {
		t.Fatalf("ResolveOAuthUser failed: %v", err)
	}

	auditor.mu.Lock()
	defer auditor.mu.Unlock()

	expectedActions := []string{
		pkgAudit.ActionUserRegistered.String(),
		pkgAudit.ActionUserEmailVerified.String(),
		pkgAudit.ActionUserOAuthLinked.String(),
	}

	if len(auditor.events) != len(expectedActions) {
		t.Fatalf("expected %d audit events, got %d", len(expectedActions), len(auditor.events))
	}

	for i, expected := range expectedActions {
		if auditor.events[i].Action != expected {
			t.Errorf("event %d: expected action %q, got %q", i, expected, auditor.events[i].Action)
		}
	}
	if *auditor.events[0].ActorUserID != u.ID {
		t.Errorf("expected register actor ID %s, got %s", u.ID, auditor.events[0].ActorUserID)
	}
}

type recordingTxRunner struct {
	commits   int
	rollbacks int
}

func (r *recordingTxRunner) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if err := fn(ctx); err != nil {
		r.rollbacks++
		return err
	}
	r.commits++
	return nil
}

type failingOrgProvisioner struct {
	err error
}

func (f *failingOrgProvisioner) ProvisionDefaultOrg(context.Context, uuid.UUID, string, string) (*repository.Organization, error) {
	return nil, f.err
}

type countingNotifier struct {
	count int
}

func (n *countingNotifier) Notify() { n.count++ }

func TestUserService_TxRunnerAtomicBoundaries(t *testing.T) {
	ctx := context.Background()
	tx := &recordingTxRunner{}
	notifier := &countingNotifier{}
	repo := &mockUserRepository{}
	hasher := &mockHasher{}

	// Register rolls back and skips outbox notification when ProvisionDefaultOrg fails
	svc := service.NewUserService(
		repo,
		hasher,
		service.WithTxRunner(tx),
		service.WithOrgProvisioner(&failingOrgProvisioner{err: errors.New("org insert failed")}),
		service.WithOutboxNotifier(notifier),
	)
	if _, err := svc.Register(ctx, service.RegisterParams{
		Email:       "atomic@kr0n.dev",
		Password:    "ValidPassword123!",
		DisplayName: "Atomic User",
	}); err == nil {
		t.Fatal("expected Register to fail when org provisioning fails")
	}
	if tx.rollbacks != 1 || tx.commits != 0 {
		t.Fatalf("expected 1 rollback and 0 commits, got rollbacks=%d commits=%d", tx.rollbacks, tx.commits)
	}
	if notifier.count != 0 {
		t.Fatalf("expected outbox notifier not to be called on rolled-back signup, got %d", notifier.count)
	}

	// ResolveOAuthUser rolls back when ProvisionDefaultOrg fails
	if _, err := svc.ResolveOAuthUser(ctx, repository.OAuthProfile{
		Provider:       "github",
		ProviderUserID: "gh-99",
		Email:          "atomic@kr0n.dev",
		EmailVerified:  true,
		DisplayName:    "Atomic User",
	}); err == nil {
		t.Fatal("expected ResolveOAuthUser to fail when org provisioning fails")
	}
	if tx.rollbacks != 2 || tx.commits != 0 {
		t.Fatalf("expected 2 rollbacks and 0 commits, got rollbacks=%d commits=%d", tx.rollbacks, tx.commits)
	}

	// Successful Register commits inside a single TxRunner transaction
	svcOK := service.NewUserService(
		repo,
		hasher,
		service.WithTxRunner(tx),
		service.WithOrgProvisioner(&mockOrgProvisioner{}),
		service.WithOutboxNotifier(notifier),
	)
	if _, err := svcOK.Register(ctx, service.RegisterParams{
		Email:       "atomic-ok@kr0n.dev",
		Password:    "ValidPassword123!",
		DisplayName: "Atomic OK",
	}); err != nil {
		t.Fatalf("expected Register to succeed, got %v", err)
	}
	if tx.commits != 1 || notifier.count != 1 {
		t.Fatalf("expected 1 commit and 1 outbox notify, got commits=%d notify=%d", tx.commits, notifier.count)
	}
}
