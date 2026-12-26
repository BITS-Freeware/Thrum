-- The commits and messages each device sent in the last hour, by the SHA-256
-- of the conversation's id and the payload (decision 0029). A request that
-- reaches the server twice is answered with the id the first one got, even
-- after a commit took its epoch or the message was delivered and deleted.
CREATE TABLE recent_sends (
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    content_hash TEXT NOT NULL,
    message_id   TEXT NOT NULL,
    sent_at      INTEGER NOT NULL,
    PRIMARY KEY (device_id, content_hash)
);
CREATE INDEX idx_recent_sends_sent_at ON recent_sends(sent_at);
