-- Drop legacy audit_events table from kr0n_auth now that the Audit microservice owns kr0n_audit.
DROP TABLE IF EXISTS audit_events;
