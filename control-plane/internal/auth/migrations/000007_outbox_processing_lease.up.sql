-- Track when an outbox event entered 'processing' so stale-processing reaping uses the
-- claim lease timestamp instead of scheduled_at (preventing live backlog jobs from being reaped).
ALTER TABLE outbox_events
    ADD COLUMN IF NOT EXISTS processing_started_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS outbox_events_processing_lease_idx
    ON outbox_events (processing_started_at)
    WHERE status = 'processing';
