-- Drop foreign keys from append-only audit_events so audit logs remain decoupled for
-- standalone database separation and retain unauthenticated/deleted-entity compliance events.
ALTER TABLE audit_events
    DROP CONSTRAINT IF EXISTS audit_events_organization_id_fkey,
    DROP CONSTRAINT IF EXISTS audit_events_actor_user_id_fkey;
