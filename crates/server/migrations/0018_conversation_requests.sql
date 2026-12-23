-- Someone new to a user cannot put them in a conversation: the add waits
-- here until the user accepts or declines it (decision 0026). The person
-- who asked is the conversation's admin at that time; when their account
-- goes, so does the request.
CREATE TABLE conversation_requests (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_by    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_at    INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX idx_conversation_requests_user ON conversation_requests(user_id);
CREATE INDEX idx_conversation_requests_by ON conversation_requests(requested_by);
