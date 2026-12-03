package service

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	servicemanagerv1 "github.com/skxm03/kr0n-backend/control-plane/gen/servicemanager/v1"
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

// ProjectVerifier verifies that a project exists and is owned by orgID.
type ProjectVerifier interface {
	VerifyProject(ctx context.Context, orgID, projectID uuid.UUID) (bool, error)
	ProjectExists(ctx context.Context, projectID uuid.UUID) (bool, error)
}

// ServiceManagerProjectVerifier verifies projects via ServiceManagerInternalService over mTLS gRPC.
type ServiceManagerProjectVerifier struct {
	client servicemanagerv1.ServiceManagerInternalServiceClient
}

// NewServiceManagerProjectVerifier creates a ServiceManagerProjectVerifier backed by a ServiceManagerInternalService gRPC client.
func NewServiceManagerProjectVerifier(client servicemanagerv1.ServiceManagerInternalServiceClient) *ServiceManagerProjectVerifier {
	return &ServiceManagerProjectVerifier{client: client}
}

func (v *ServiceManagerProjectVerifier) VerifyProject(ctx context.Context, orgID, projectID uuid.UUID) (bool, error) {
	resp, err := v.client.VerifyProject(ctx, &servicemanagerv1.VerifyProjectRequest{
		OrgId:     orgID.String(),
		ProjectId: projectID.String(),
	})
	if err != nil {
		return false, err
	}
	return resp.GetExists(), nil
}

func (v *ServiceManagerProjectVerifier) ProjectExists(ctx context.Context, projectID uuid.UUID) (bool, error) {
	resp, err := v.client.ProjectExists(ctx, &servicemanagerv1.ProjectExistsRequest{
		ProjectId: projectID.String(),
	})
	if err != nil {
		return false, err
	}
	return resp.GetExists(), nil
}

// LocalDBProjectVerifier verifies projects against a Postgres pool (for testdb/monolith mode).
type LocalDBProjectVerifier struct {
	pool *pgxpool.Pool
}

// NewLocalDBProjectVerifier creates a LocalDBProjectVerifier backed by a pgxpool.Pool.
func NewLocalDBProjectVerifier(pool *pgxpool.Pool) *LocalDBProjectVerifier {
	return &LocalDBProjectVerifier{pool: pool}
}

func (v *LocalDBProjectVerifier) VerifyProject(ctx context.Context, orgID, projectID uuid.UUID) (bool, error) {
	var exists bool
	err := v.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM projects
			WHERE organization_id = $1 AND id = $2
		);
	`, orgID, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("verify project: %w", err)
	}
	return exists, nil
}

func (v *LocalDBProjectVerifier) ProjectExists(ctx context.Context, projectID uuid.UUID) (bool, error) {
	var exists bool
	err := v.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM projects
			WHERE id = $1
		);
	`, projectID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check project exists: %w", err)
	}
	return exists, nil
}
