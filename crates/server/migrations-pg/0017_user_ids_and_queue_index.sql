-- PostgreSQL never reuses an identity value and already indexes
-- lower(username), so only the queue index of migrations/0017 applies.
-- The sweep for expired messages looks only at what is still queued.
CREATE INDEX idx_deliveries_queued ON deliveries(queued_at) WHERE delivered_at IS NULL;
