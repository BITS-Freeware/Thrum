//! Users who already know each other, for the tests about something else.

/// Make every account registered so far known to every other, as if each had
/// once accepted a request of the others (decision 0026), so that adding one
/// makes them a member at once. Each account gets a conversation with all
/// the others that has no MLS group, which the clients pass over.
pub async fn introduce(db: &sqlx::AnyPool) {
    for statement in [
        "INSERT INTO conversations (id, created_at, name, owner_user_id)
         SELECT 'known-to-' || username, 0, '', id FROM users
         WHERE username <> '~departed' ON CONFLICT DO NOTHING",
        "INSERT INTO conversation_members (conversation_id, user_id, joined_at, join_seq)
         SELECT c.id, u.id, 0, u.id FROM conversations c, users u
         WHERE c.id LIKE 'known-to-%' AND u.username <> '~departed' ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(statement)
            .execute(db)
            .await
            .expect("introduce the accounts");
    }
}
