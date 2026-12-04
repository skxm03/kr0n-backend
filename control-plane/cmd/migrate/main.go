package main

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"

	auditmigrations "github.com/skxm03/kr0n-backend/control-plane/internal/audit/migrations"
	authmigrations "github.com/skxm03/kr0n-backend/control-plane/internal/auth/migrations"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	githubmigrations "github.com/skxm03/kr0n-backend/control-plane/internal/github/migrations"
	secretsmigrations "github.com/skxm03/kr0n-backend/control-plane/internal/secrets/migrations"
	smmigrations "github.com/skxm03/kr0n-backend/control-plane/internal/servicemanager/migrations"
)

type migrationTarget struct {
	Name          string
	EnvVar        string
	ServiceURL    string
	PrivilegeMode string
	FS            fs.FS
}

func main() {
	_ = godotenv.Load()

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	service := "all"
	args := os.Args[1:]

	switch args[0] {
	case "auth", "audit", "servicemanager", "secrets", "github", "all":
		service = args[0]
		args = args[1:]
	case "bootstrap", "up", "down", "version", "force":
		// Default to "all" when service name is omitted.
	default:
		printUsage()
		os.Exit(1)
	}

	if len(args) < 1 {
		printUsage()
		os.Exit(1)
	}

	adminURL := strings.TrimSpace(os.Getenv("POSTGRES_ADMIN_URL"))
	if adminURL == "" {
		log.Fatal("POSTGRES_ADMIN_URL is required (e.g. postgres://kr0n_admin:...@localhost:5433/postgres?sslmode=disable)")
	}

	targets, err := resolveTargets(service)
	if err != nil {
		log.Fatalf("resolve migration targets: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cmd := args[0]
	for _, t := range targets {
		spec := database.ServiceDBSpec{
			Name:          t.Name,
			ServiceURL:    t.ServiceURL,
			PrivilegeMode: t.PrivilegeMode,
		}

		if cmd == "bootstrap" || cmd == "up" {
			log.Printf("==> Ensuring isolated DB & role for %s (mode: %s)", t.Name, t.PrivilegeMode)
			adminTargetURL, parsed, err := database.EnsureServiceDBAndRole(ctx, adminURL, spec)
			if err != nil {
				log.Fatalf("bootstrap database for %s: %v", t.Name, err)
			}
			if cmd == "bootstrap" {
				log.Printf("    ready: db=%s role=%s", parsed.DBName, parsed.Role)
				continue
			}

			log.Printf("==> Running %s migrations on db=%s (table: schema_migrations)", t.Name, parsed.DBName)
			if err := database.RunMigrationCLI(adminTargetURL, t.FS, args); err != nil {
				log.Fatalf("failed migration for %s: %v", t.Name, err)
			}

			// Extract admin role name from POSTGRES_ADMIN_URL and re-apply grants to cover newly created tables.
			adminParsed, err := database.ParseServiceDBURL(adminURL)
			if err != nil {
				log.Fatalf("parse admin URL for post-migration grants: %v", err)
			}
			if err := database.GrantPostMigrationPrivileges(ctx, adminTargetURL, adminParsed.Role, parsed.Role, t.PrivilegeMode); err != nil {
				log.Fatalf("grant post-migration privileges for %s: %v", t.Name, err)
			}
			continue
		}

		parsed, err := database.ParseServiceDBURL(t.ServiceURL)
		if err != nil {
			log.Fatalf("parse %s: %v", t.EnvVar, err)
		}
		adminTargetURL, err := database.AdminURLForDB(adminURL, parsed.DBName)
		if err != nil {
			log.Fatalf("build admin target URL for %s: %v", t.Name, err)
		}
		log.Printf("==> Executing %s on %s (db: %s)", cmd, t.Name, parsed.DBName)
		if err := database.RunMigrationCLI(adminTargetURL, t.FS, args); err != nil {
			log.Fatalf("failed migration command %s for %s: %v", cmd, t.Name, err)
		}
	}
}

func resolveTargets(service string) ([]migrationTarget, error) {
	allSpecs := []migrationTarget{
		{
			Name:          "auth",
			EnvVar:        "AUTH_DATABASE_URL",
			PrivilegeMode: database.PrivilegeModeDML,
			FS:            authmigrations.FS,
		},
		{
			Name:          "audit",
			EnvVar:        "AUDIT_DATABASE_URL",
			PrivilegeMode: database.PrivilegeModeAppendOnly,
			FS:            auditmigrations.FS,
		},
		{
			Name:          "github",
			EnvVar:        "GITHUB_DATABASE_URL",
			PrivilegeMode: database.PrivilegeModeDML,
			FS:            githubmigrations.FS,
		},
		{
			Name:          "servicemanager",
			EnvVar:        "SERVICEMANAGER_DATABASE_URL",
			PrivilegeMode: database.PrivilegeModeDML,
			FS:            smmigrations.FS,
		},
		{
			Name:          "secrets",
			EnvVar:        "SECRETS_DATABASE_URL",
			PrivilegeMode: database.PrivilegeModeDML,
			FS:            secretsmigrations.FS,
		},
	}

	var selected []migrationTarget
	for _, spec := range allSpecs {
		if service != "all" && spec.Name != service {
			continue
		}
		spec.ServiceURL = strings.TrimSpace(os.Getenv(spec.EnvVar))
		if spec.ServiceURL == "" {
			return nil, fmt.Errorf("%s is required for %s migrations", spec.EnvVar, spec.Name)
		}
		selected = append(selected, spec)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("unknown service %q", service)
	}
	return selected, nil
}

func printUsage() {
	fmt.Println(`Usage: migrate [service] <command> [arguments]

Services:
  all            Provision & migrate all 5 isolated microservice DBs (default if omitted)
  auth           kr0n_auth database
  audit          kr0n_audit database (append-only role)
  github         kr0n_github database
  servicemanager kr0n_servicemanager database
  secrets        kr0n_secrets database

Commands:
  bootstrap      Create missing databases, least-privilege roles, and grants (no DDL migrations)
  up             Bootstrap DBs/roles, apply all pending migrations as admin, and grant DML privileges
  down           Revert the most recent migration step
  version        Print current migration version and dirty status
  force <ver>    Set migration version cleanly and clear dirty state`)
}
