package database

import "testing"

func TestParseServiceDBURL(t *testing.T) {
	parsed, err := ParseServiceDBURL("postgres://kr0n_auth:secret123@localhost:5433/kr0n_auth?sslmode=disable")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if parsed.DBName != "kr0n_auth" || parsed.Role != "kr0n_auth" || parsed.Password != "secret123" {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"wrong scheme", "mysql://u:p@localhost:3306/db"},
		{"missing password", "postgres://kr0n_auth@localhost:5433/kr0n_auth"},
		{"invalid db ident", "postgres://kr0n_auth:pw@localhost:5433/kr0n-auth;DROP"},
		{"invalid role ident", "postgres://Kr0nAdmin:pw@localhost:5433/kr0n_auth"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseServiceDBURL(tc.raw); err == nil {
				t.Fatalf("expected error for %q, got nil", tc.raw)
			}
		})
	}
}

func TestAdminURLForDB(t *testing.T) {
	got, err := AdminURLForDB("postgres://kr0n_admin:adminpw@localhost:5433/postgres?sslmode=disable", "kr0n_secrets")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "postgres://kr0n_admin:adminpw@localhost:5433/kr0n_secrets?sslmode=disable"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
