package service

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	githubv1 "github.com/skxm03/kr0n-backend/control-plane/gen/github/v1"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/authz"
)

// Authorizer evaluates whether caller principal p holds a permission in orgID.
type Authorizer = authz.Authorizer

// AuthClientAuthorizer evaluates permissions by calling AuthService.CheckPermission over gRPC.
type AuthClientAuthorizer = authz.AuthClientAuthorizer

// NewAuthClientAuthorizer creates an AuthClientAuthorizer backed by an AuthService gRPC client.
var NewAuthClientAuthorizer = authz.NewAuthClientAuthorizer

// LocalDBAuthorizer evaluates permissions directly against a Postgres pool (for single-DB test harnesses).
type LocalDBAuthorizer = authz.LocalDBAuthorizer

// NewLocalDBAuthorizer creates a LocalDBAuthorizer backed by a pgxpool.Pool.
var NewLocalDBAuthorizer = authz.NewLocalDBAuthorizer

// InstallationVerifier checks whether a GitHub installation is linked to orgID and active.
type InstallationVerifier interface {
	VerifyActiveOrgInstallation(ctx context.Context, orgID uuid.UUID, installationID int64) (bool, error)
}

// GitHubClientInstallationVerifier verifies GitHub installations via GitHubInternalService.VerifyOrgInstallation over mTLS gRPC.
type GitHubClientInstallationVerifier struct {
	client githubv1.GitHubInternalServiceClient
}

// NewGitHubClientInstallationVerifier creates a GitHubClientInstallationVerifier backed by a GitHubInternalService gRPC client.
func NewGitHubClientInstallationVerifier(client githubv1.GitHubInternalServiceClient) *GitHubClientInstallationVerifier {
	return &GitHubClientInstallationVerifier{client: client}
}

func (v *GitHubClientInstallationVerifier) VerifyActiveOrgInstallation(ctx context.Context, orgID uuid.UUID, installationID int64) (bool, error) {
	resp, err := v.client.VerifyOrgInstallation(ctx, &githubv1.VerifyOrgInstallationRequest{
		OrgId:          orgID.String(),
		InstallationId: installationID,
	})
	if err != nil {
		return false, err
	}
	return resp.GetActive(), nil
}

// LocalDBInstallationVerifier verifies installations against a Postgres pool (for testdb/monolith mode).
type LocalDBInstallationVerifier struct {
	pool *pgxpool.Pool
}

// NewLocalDBInstallationVerifier creates a LocalDBInstallationVerifier backed by a pgxpool.Pool.
func NewLocalDBInstallationVerifier(pool *pgxpool.Pool) *LocalDBInstallationVerifier {
	return &LocalDBInstallationVerifier{pool: pool}
}

func (v *LocalDBInstallationVerifier) VerifyActiveOrgInstallation(ctx context.Context, orgID uuid.UUID, installationID int64) (bool, error) {
	var exists bool
	err := v.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM github_installations
			WHERE organization_id = $1
			  AND installation_id = $2
			  AND status = 'active'
		);
	`, orgID, installationID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("verify active github installation: %w", err)
	}
	return exists, nil
}
