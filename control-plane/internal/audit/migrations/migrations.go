package migrations

import "embed"

// FS embeds all SQL migration files for the Audit microservice's isolated kr0n_audit database.
//
//go:embed *.sql
var FS embed.FS
