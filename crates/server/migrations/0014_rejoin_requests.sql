-- A device that refused a membership change it processed late (a commit or
-- welcome checked against the roster as it is now) drops its copy of the
-- group and asks to be welcomed again (decision 0020). Any member's sync
-- that sees a request replaces the device's leaf with a fresh one; the
-- commit that does so clears the request.
CREATE TABLE rejoin_requests (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    device_id       TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    requested_at    INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, device_id)
);
