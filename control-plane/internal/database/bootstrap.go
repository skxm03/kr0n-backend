package database

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	// PrivilegeModeDML grants SELECT, INSERT, UPDATE, DELETE on tables and USAGE, SELECT on sequences.
	PrivilegeModeDML = "dml"
	// PrivilegeModeAppendOnly grants SELECT, INSERT only (no UPDATE/DELETE) for append-only audit logs.
	PrivilegeModeAppendOnly = "append_only"
)

var validPGIdent = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ServiceDBSpec describes one microservice's isolated PostgreSQL database and role.
type ServiceDBSpec struct {
	Name          string
	ServiceURL    string
	PrivilegeMode string // PrivilegeModeDML (default) or PrivilegeModeAppendOnly
}

// ParsedServiceDB holds the database name, role name, and password extracted from a service's *_DATABASE_URL.
type ParsedServiceDB struct {
	DBName   string
	Role     string
	Password string
}

// ParseServiceDBURL extracts and validates the database name, username (role), and password from a Postgres URL.
func ParseServiceDBURL(rawURL string) (ParsedServiceDB, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ParsedServiceDB{}, fmt.Errorf("database URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ParsedServiceDB{}, fmt.Errorf("parse database URL: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return ParsedServiceDB{}, fmt.Errorf("unsupported database URL scheme %q (expected postgres or postgresql)", u.Scheme)
	}

	dbName := strings.TrimPrefix(u.Path, "/")
	if !validPGIdent.MatchString(dbName) {
		return ParsedServiceDB{}, fmt.Errorf("invalid postgres database name %q (must match %s)", dbName, validPGIdent.String())
	}

	if u.User == nil {
		return ParsedServiceDB{}, fmt.Errorf("database URL for %q is missing user credentials", dbName)
	}
	role := u.User.Username()
	if !validPGIdent.MatchString(role) {
		return ParsedServiceDB{}, fmt.Errorf("invalid postgres role name %q (must match %s)", role, validPGIdent.String())
	}
	password, ok := u.User.Password()
	if !ok || password == "" {
		return ParsedServiceDB{}, fmt.Errorf("database URL for %q is missing a password for role %q", dbName, role)
	}

	return ParsedServiceDB{
		DBName:   dbName,
		Role:     role,
		Password: password,
	}, nil
}

// AdminURLForDB returns a copy of adminURL targeting targetDB (e.g. switching /postgres to /kr0n_auth).
func AdminURLForDB(adminURL, targetDB string) (string, error) {
	trimmed := strings.TrimSpace(adminURL)
	if trimmed == "" {
		return "", fmt.Errorf("POSTGRES_ADMIN_URL is empty")
	}
	if !validPGIdent.MatchString(targetDB) {
		return "", fmt.Errorf("invalid target database name %q", targetDB)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse POSTGRES_ADMIN_URL: %w", err)
	}
	u.Path = "/" + targetDB
	return u.String(), nil
}

func adminRoleFromURL(adminURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(adminURL))
	if err != nil {
		return "", fmt.Errorf("parse POSTGRES_ADMIN_URL: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return "", fmt.Errorf("POSTGRES_ADMIN_URL is missing admin username")
	}
	role := u.User.Username()
	if !validPGIdent.MatchString(role) {
		return "", fmt.Errorf("invalid admin role name %q", role)
	}
	return role, nil
}

func quoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// EnsureServiceDBAndRole connects with adminURL, idempotently creates the service's database and
// least-privilege role, locks down cross-DB PUBLIC access, configures default privileges, and
// returns the admin connection URL targeting the service's database for running DDL migrations.
func EnsureServiceDBAndRole(ctx context.Context, adminURL string, spec ServiceDBSpec) (string, ParsedServiceDB, error) {
	parsed, err := ParseServiceDBURL(spec.ServiceURL)
	if err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("service %q: %w", spec.Name, err)
	}
	adminRole, err := adminRoleFromURL(adminURL)
	if err != nil {
		return "", ParsedServiceDB{}, err
	}
	if parsed.Role == adminRole {
		return "", ParsedServiceDB{}, fmt.Errorf("service %q must not reuse admin role %q", spec.Name, adminRole)
	}

	adminConn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("connect with POSTGRES_ADMIN_URL: %w", err)
	}
	defer func() { _ = adminConn.Close(ctx) }()

	// 1. Idempotently create/update least-privilege login role.
	roleIdent := pgx.Identifier{parsed.Role}.Sanitize()
	roleSQL := fmt.Sprintf(`
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN
				EXECUTE format('CREATE ROLE %%I WITH LOGIN PASSWORD %%L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', %s, %s);
			ELSE
				EXECUTE format('ALTER ROLE %%I WITH LOGIN PASSWORD %%L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', %s, %s);
			END IF;
		END $$;
	`, quoteLiteral(parsed.Role), quoteLiteral(parsed.Role), quoteLiteral(parsed.Password), quoteLiteral(parsed.Role), quoteLiteral(parsed.Password))
	if _, err := adminConn.Exec(ctx, roleSQL); err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("ensure role %q: %w", parsed.Role, err)
	}

	// 2. Idempotently create database (CREATE DATABASE cannot run inside a transaction block).
	var dbExists bool
	if err := adminConn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)`, parsed.DBName).Scan(&dbExists); err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("check database %q existence: %w", parsed.DBName, err)
	}
	dbIdent := pgx.Identifier{parsed.DBName}.Sanitize()
	if !dbExists {
		if _, err := adminConn.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s OWNER %s`, dbIdent, pgx.Identifier{adminRole}.Sanitize())); err != nil {
			return "", ParsedServiceDB{}, fmt.Errorf("create database %q: %w", parsed.DBName, err)
		}
	}

	// 3. Lock down cross-database access: revoke PUBLIC, grant CONNECT only to this service's role.
	if _, err := adminConn.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON DATABASE %s FROM PUBLIC`, dbIdent)); err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("revoke public on database %q: %w", parsed.DBName, err)
	}
	if _, err := adminConn.Exec(ctx, fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s`, dbIdent, roleIdent)); err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("grant connect on database %q to %q: %w", parsed.DBName, parsed.Role, err)
	}

	adminTargetURL, err := AdminURLForDB(adminURL, parsed.DBName)
	if err != nil {
		return "", ParsedServiceDB{}, err
	}

	// 4. Configure schema privileges + ALTER DEFAULT PRIVILEGES on the target database.
	if err := GrantPostMigrationPrivileges(ctx, adminTargetURL, adminRole, parsed.Role, spec.PrivilegeMode); err != nil {
		return "", ParsedServiceDB{}, fmt.Errorf("grant privileges on %q: %w", parsed.DBName, err)
	}

	return adminTargetURL, parsed, nil
}

// GrantPostMigrationPrivileges ensures the least-privilege service role holds the exact intended
// table/sequence privileges on all existing and future objects in schema public (while preventing DDL).
func GrantPostMigrationPrivileges(ctx context.Context, adminTargetURL, adminRole, serviceRole, mode string) error {
	if mode == "" {
		mode = PrivilegeModeDML
	}
	conn, err := pgx.Connect(ctx, adminTargetURL)
	if err != nil {
		return fmt.Errorf("connect to target database as admin: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	roleIdent := pgx.Identifier{serviceRole}.Sanitize()
	adminIdent := pgx.Identifier{adminRole}.Sanitize()

	tablePrivs := "SELECT, INSERT, UPDATE, DELETE"
	if mode == PrivilegeModeAppendOnly {
		tablePrivs = "SELECT, INSERT"
	}

	stmts := []string{
		`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
		fmt.Sprintf(`GRANT USAGE ON SCHEMA public TO %s`, roleIdent),
		fmt.Sprintf(`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s`, roleIdent),
		fmt.Sprintf(`GRANT %s ON ALL TABLES IN SCHEMA public TO %s`, tablePrivs, roleIdent),
		fmt.Sprintf(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %s`, roleIdent),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA public REVOKE ALL ON TABLES FROM %s`, adminIdent, roleIdent),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA public GRANT %s ON TABLES TO %s`, adminIdent, tablePrivs, roleIdent),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %s`, adminIdent, roleIdent),
	}

	for _, stmt := range stmts {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("execute %q: %w", stmt, err)
		}
	}
	return nil
}
