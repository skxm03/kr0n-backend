DROP INDEX IF EXISTS outbox_events_processing_lease_idx;

ALTER TABLE outbox_events
    DROP COLUMN IF EXISTS processing_started_at;
