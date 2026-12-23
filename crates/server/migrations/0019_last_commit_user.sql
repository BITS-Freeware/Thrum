-- Who sent the last commit the server took. An admin who has to start a
-- conversation's group over (decision 0027) can see whose change it was.
ALTER TABLE conversations ADD COLUMN last_commit_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
