-- Append-only audit events owned exclusively by the Audit microservice (kr0n_audit database).
-- Note: The kr0n_audit application DB role only holds SELECT and INSERT privileges (no UPDATE/DELETE).
CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    organization_id UUID,
    actor_user_id UUID,
    actor_type TEXT NOT NULL DEFAULT 'user' CHECK (actor_type IN ('user', 'api_token', 'system')),
    action TEXT NOT NULL CHECK (LENGTH(TRIM(action)) >= 1),
    resource_type TEXT NOT NULL CHECK (LENGTH(TRIM(resource_type)) >= 1),
    resource_id TEXT,
    ip_address INET,
    user_agent TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_events_org_created_idx ON audit_events (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_actor_created_idx ON audit_events (actor_user_id, created_at DESC);
