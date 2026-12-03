package tests

import (
	"context"
	"testing"

	"github.com/google/uuid"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	servicemanagerv1 "github.com/skxm03/kr0n-backend/control-plane/gen/servicemanager/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/domain"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
)

type captureProjectRepo struct {
	proj          *domain.Project
	getCalls      int
	lastMutation  repository.UpdateProjectMutation
	deletedID     uuid.UUID
}

func (r *captureProjectRepo) CreateProject(_ context.Context, p *domain.Project) (*domain.Project, error) {
	cp := *p
	r.proj = &cp
	return &cp, nil
}
func (r *captureProjectRepo) GetProject(_ context.Context, _, _ uuid.UUID) (*domain.Project, error) {
	r.getCalls++
	if r.proj == nil {
		return nil, domain.ErrProjectNotFound
	}
	cp := *r.proj
	return &cp, nil
}
func (r *captureProjectRepo) ListProjects(_ context.Context, _ uuid.UUID, _, _ int) ([]domain.Project, error) {
	return nil, nil
}
func (r *captureProjectRepo) UpdateProject(_ context.Context, mut repository.UpdateProjectMutation) (*domain.Project, error) {
	r.lastMutation = mut
	if r.proj == nil {
		return nil, domain.ErrProjectNotFound
	}
	if mut.Name != nil {
		r.proj.Name = *mut.Name
	}
	if mut.Description != nil {
		r.proj.Description = *mut.Description
	}
	if mut.ProductionBranch != nil {
		r.proj.ProductionBranch = *mut.ProductionBranch
	}
	if mut.RootDirectory != nil {
		r.proj.RootDirectory = *mut.RootDirectory
	}
	if mut.ApplicationPreset != nil {
		r.proj.ApplicationPreset = *mut.ApplicationPreset
	}
	r.proj.Revision++
	cp := *r.proj
	return &cp, nil
}
func (r *captureProjectRepo) UpdateBuildSettings(_ context.Context, _, _ uuid.UUID, _ int64, bs domain.BuildSettings) (*domain.Project, error) {
	r.proj.BuildSettings = bs
	r.proj.Revision++
	cp := *r.proj
	return &cp, nil
}
func (r *captureProjectRepo) DeleteProject(_ context.Context, _, projectID uuid.UUID) error {
	r.deletedID = projectID
	return nil
}
func (r *captureProjectRepo) VerifyProject(_ context.Context, _, _ uuid.UUID) (bool, error) {
	return true, nil
}
func (r *captureProjectRepo) ProjectExists(_ context.Context, _ uuid.UUID) (bool, error) {
	return true, nil
}

type allowAllSMAuthorizer struct{}

func (allowAllSMAuthorizer) CheckPermission(context.Context, domain.Principal, uuid.UUID, string) (bool, error) {
	return true, nil
}

type spySecretsPurger struct {
	purged []uuid.UUID
}

func (s *spySecretsPurger) PurgeProjectSecrets(_ context.Context, projectID uuid.UUID) error {
	s.purged = append(s.purged, projectID)
	return nil
}

func TestServiceManager_F06MutationsPresetsAuditAndPurge(t *testing.T) {
	ctx := context.Background()
	orgID := uuid.New()
	caller := &authv1.CallerPrincipal{UserId: uuid.NewString(), Kind: "session"}

	repo := &captureProjectRepo{}
	purger := &spySecretsPurger{}
	auditEmitter := pkgAudit.NewMemoryEmitter("servicemanager")

	svc := service.NewProjectService(
		repo,
		service.WithAuthorizer(allowAllSMAuthorizer{}),
		service.WithSecretsPurger(purger),
	)
	srv := handlers.NewServer(svc, handlers.WithAuditEmitter(auditEmitter))

	// 1. CreateProject with empty preset defaults to canonical "other"
	created, err := srv.CreateProject(ctx, &servicemanagerv1.CreateProjectRequest{
		Caller:               caller,
		OrgId:                orgID.String(),
		Name:                 "API Service",
		Description:          "Initial description",
		GithubInstallationId: 42,
		RepoOwner:            "acme",
		RepoName:             "api",
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if created.GetProject().GetApplicationPreset() != "other" {
		t.Fatalf("expected default preset 'other', got %q", created.GetProject().GetApplicationPreset())
	}

	// 2. UpdateProject clears description via explicit empty string, normalizes alias "go" -> "golang",
	// and does NOT perform a pre-TX GetProject read.
	emptyDesc := ""
	updated, err := srv.UpdateProject(ctx, &servicemanagerv1.UpdateProjectRequest{
		Caller:            caller,
		OrgId:             orgID.String(),
		ProjectId:         created.GetProject().GetId(),
		Description:       &emptyDesc,
		ApplicationPreset: "go",
	})
	if err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}
	if repo.getCalls != 0 {
		t.Fatalf("expected 0 pre-TX GetProject calls during UpdateProject, got %d", repo.getCalls)
	}
	if repo.lastMutation.Name != nil || repo.lastMutation.ProductionBranch != nil {
		t.Fatalf("unspecified fields must remain nil in partial UpdateProjectMutation: %+v", repo.lastMutation)
	}
	if updated.GetProject().GetDescription() != "" {
		t.Fatalf("expected description to be cleared, got %q", updated.GetProject().GetDescription())
	}
	if updated.GetProject().GetApplicationPreset() != "golang" {
		t.Fatalf("expected alias 'go' normalized to canonical 'golang', got %q", updated.GetProject().GetApplicationPreset())
	}

	// 3. UpdateProjectBuildSettings emits run_command_override in audit metadata
	if _, err := srv.UpdateProjectBuildSettings(ctx, &servicemanagerv1.UpdateProjectBuildSettingsRequest{
		Caller:    caller,
		OrgId:     orgID.String(),
		ProjectId: created.GetProject().GetId(),
		BuildSettings: &servicemanagerv1.BuildSettingsInput{
			RunCommand:         "./bin/api",
			RunCommandOverride: true,
		},
	}); err != nil {
		t.Fatalf("UpdateProjectBuildSettings: %v", err)
	}

	// 4. DeleteProject triggers SecretsPurger and includes slug in audit metadata
	if _, err := srv.DeleteProject(ctx, &servicemanagerv1.DeleteProjectRequest{
		Caller:    caller,
		OrgId:     orgID.String(),
		ProjectId: created.GetProject().GetId(),
	}); err != nil {
		t.Fatalf("DeleteProject: %v", err)
	}
	if len(purger.purged) != 1 || purger.purged[0].String() != created.GetProject().GetId() {
		t.Fatalf("expected SecretsPurger called for project %s, got %v", created.GetProject().GetId(), purger.purged)
	}

	events := auditEmitter.Events()
	var foundBS, foundDel bool
	for _, ev := range events {
		if ev.Action == pkgAudit.ActionProjectBuildSettingsUpdated.String() {
			foundBS = true
			if ev.Metadata["run_command_override"] != true {
				t.Fatalf("expected run_command_override=true in audit metadata, got %+v", ev.Metadata)
			}
		}
		if ev.Action == pkgAudit.ActionProjectDeleted.String() {
			foundDel = true
			if ev.Metadata["slug"] != created.GetProject().GetSlug() {
				t.Fatalf("expected deleted project slug %q in audit metadata, got %+v", created.GetProject().GetSlug(), ev.Metadata)
			}
		}
	}
	if !foundBS || !foundDel {
		t.Fatalf("missing expected audit events: foundBS=%v foundDel=%v", foundBS, foundDel)
	}
}
