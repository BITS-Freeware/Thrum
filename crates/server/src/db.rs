//! Database connections and migrations.
//!
//! Two backends are supported, selected by the connection string:
//! SQLite (a filesystem path, optionally with a `sqlite://` prefix) and
//! PostgreSQL (a `postgres://` URL). Both run the same logical schema;
//! each backend has its own migration set because column types differ.
//!
//! Runtime SQL uses `$1`-style placeholders, which both backends accept
//! natively, and binding is positional, so every query runs unchanged on
//! either backend.

use sqlx::AnyPool;

/// Which backend a pool is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Embedded SQLite; catch-up ordering uses the rowid column.
    Sqlite,
    /// PostgreSQL; catch-up ordering uses identity columns (seq).
    Postgres,
}

/// Which migration directory to apply for a backend.
fn migrations(backend: Backend) -> sqlx::migrate::Migrator {
    match backend {
        // Compile-time embedded; same versions and order as SQLite's.
        Backend::Postgres => sqlx::migrate!("./migrations-pg"),
        Backend::Sqlite => sqlx::migrate!("./migrations"),
    }
}

/// Create a missing SQLite database file readable by its owner only. SQLite
/// gives the `-wal` and `-shm` files it creates the database file's mode,
/// so they stay private too. An existing file keeps the mode it has.
fn create_private_database(path: &std::path::Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Which backend `url` selects: a `postgres://` or `postgresql://` URL (in
/// any case) is PostgreSQL, anything else a SQLite file.
pub fn backend_of(url: &str) -> Backend {
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    if matches!(scheme.as_deref(), Some("postgres" | "postgresql")) {
        Backend::Postgres
    } else {
        Backend::Sqlite
    }
}

/// `url` with its password, in the userinfo or a `password=` query
/// parameter, replaced by `***`, so it can be logged.
pub fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let authority = match authority.rsplit_once('@') {
        Some((userinfo, host)) => match userinfo.split_once(':') {
            Some((user, _)) => format!("{user}:***@{host}"),
            None => format!("{userinfo}@{host}"),
        },
        None => authority.to_string(),
    };
    let tail = match tail.split_once('?') {
        Some((path, query)) => {
            let query: Vec<String> = query
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((key, _)) if key.eq_ignore_ascii_case("password") => format!("{key}=***"),
                    _ => pair.to_string(),
                })
                .collect();
            format!("{path}?{}", query.join("&"))
        }
        None => tail.to_string(),
    };
    format!("{scheme}://{authority}{tail}")
}

/// `text` (an error message about `url`) with `url`'s password removed
/// wherever it appears, as well as the URL itself.
pub fn scrub(text: &str, url: &str) -> String {
    let mut text = text.replace(url, &redact_url(url));
    let mut secrets = Vec::new();
    if let Some((_, rest)) = url.split_once("://") {
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        if let Some((userinfo, _)) = authority.rsplit_once('@')
            && let Some((_, password)) = userinfo.split_once(':')
        {
            secrets.push(password.to_string());
        }
    }
    if let Some((_, query)) = url.split_once('?') {
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=')
                && key.eq_ignore_ascii_case("password")
            {
                secrets.push(value.to_string());
            }
        }
    }
    for secret in secrets.into_iter().filter(|secret| !secret.is_empty()) {
        text = text.replace(&secret, "***");
    }
    text
}

/// Open (or create) the database described by `url` and apply migrations.
///
/// A plain path is a SQLite file; `postgres://` selects PostgreSQL.
pub async fn connect(url: &str) -> sqlx::Result<(AnyPool, Backend)> {
    sqlx::any::install_default_drivers();
    let backend = backend_of(url);

    // Build the connection URL the any layer will hand to the backend.
    // The SQLite driver treats everything after the scheme as a raw
    // filesystem path, so the URL must be `sqlite:///<abs path>?mode=rwc`
    // (empty authority); `mode=rwc` creates the file when missing. WAL is
    // then set once because it persists in the database file.
    let connect_url = match backend {
        Backend::Sqlite => {
            let raw = url
                .strip_prefix("sqlite://")
                .or_else(|| url.strip_prefix("sqlite:"))
                .unwrap_or(url);
            let (path, query) = match raw.split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (raw, None),
            };
            let absolute = std::path::Path::new(path);
            let absolute = if absolute.is_absolute() {
                absolute.to_path_buf()
            } else {
                std::env::current_dir().map_err(sqlx::Error::Io)?.join(path)
            };
            const PATH: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
                .add(b' ')
                .add(b'"')
                .add(b'#')
                .add(b'%')
                .add(b'<')
                .add(b'>')
                .add(b'?')
                .add(b'`')
                .add(b'{')
                .add(b'}');
            if query.is_none_or(|query| !query.contains("mode=")) {
                create_private_database(&absolute).map_err(sqlx::Error::Io)?;
            }
            let path_text = absolute.to_string_lossy().into_owned();
            let encoded = percent_encoding::utf8_percent_encode(&path_text, PATH);
            match query {
                Some(query) => format!("sqlite:///{encoded}?mode=rwc&{query}"),
                None => format!("sqlite:///{encoded}?mode=rwc"),
            }
        }
        // The scheme may be written in any case; the driver wants it lower.
        Backend::Postgres => match url.split_once("://") {
            Some((scheme, rest)) => format!("{}://{rest}", scheme.to_ascii_lowercase()),
            None => url.to_string(),
        },
    };

    // One plain connection first: an unreachable server fails here at once,
    // where the pool would keep retrying until its acquire timeout.
    if backend == Backend::Postgres {
        use sqlx::Connection;
        sqlx::AnyConnection::connect(&connect_url)
            .await?
            .close()
            .await?;
    }
    if backend == Backend::Sqlite {
        migrate_sqlite(&connect_url).await?;
    }
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(8)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                // Enforce REFERENCES and ON DELETE CASCADE as PostgreSQL
                // always does, whatever the driver's default is.
                if conn.backend_name() == "SQLite" {
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(&mut *conn)
                        .await?;
                    // Overwrite deleted content, so a deleted account's
                    // rows do not linger in free pages of the file.
                    sqlx::query("PRAGMA secure_delete = ON")
                        .execute(&mut *conn)
                        .await?;
                }
                Ok(())
            })
        })
        .connect(&connect_url)
        .await?;
    if backend == Backend::Postgres {
        migrations(backend).run(&pool).await?;
    }
    Ok((pool, backend))
}

/// Turn on WAL, which persists in the file, and apply SQLite's migrations
/// on a connection of their own with foreign keys off. A migration that
/// rebuilds a table drops the old one, and with foreign keys on that would
/// delete every row that references it. The setting cannot change inside a
/// transaction, and each migration runs in one, so it is set here. What the
/// foreign keys would have refused is checked at the end instead.
async fn migrate_sqlite(connect_url: &str) -> sqlx::Result<()> {
    use sqlx::Connection;
    let mut conn = sqlx::AnyConnection::connect(connect_url).await?;
    for pragma in [
        "PRAGMA journal_mode = WAL",
        "PRAGMA secure_delete = ON",
        "PRAGMA foreign_keys = OFF",
    ] {
        sqlx::query(pragma).execute(&mut conn).await?;
    }
    migrations(Backend::Sqlite).run(&mut conn).await?;
    let broken = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut conn)
        .await?
        .len();
    if broken > 0 {
        return Err(sqlx::Error::Protocol(format!(
            "the database has {broken} rows that reference a missing row"
        )));
    }
    conn.close().await
}

#[cfg(test)]
mod redaction_tests {
    use super::{redact_url, scrub};

    #[test]
    fn passwords_are_redacted() {
        assert_eq!(
            redact_url("postgres://thrum:s3cret@db:5432/thrum"),
            "postgres://thrum:***@db:5432/thrum"
        );
        assert_eq!(
            redact_url("postgres://db/thrum?user=thrum&password=s3cret&sslmode=require"),
            "postgres://db/thrum?user=thrum&password=***&sslmode=require"
        );
        assert_eq!(
            redact_url("postgres://thrum@db/thrum"),
            "postgres://thrum@db/thrum"
        );
        assert_eq!(redact_url("thrum.sqlite"), "thrum.sqlite");
        assert_eq!(redact_url("p://u:p@ss@h/d"), "p://u:***@h/d");
    }

    #[test]
    fn error_text_loses_the_password() {
        let url = "postgres://thrum:s3cret@db:5432/thrum";
        let text = format!("failed to open {url}: bad password s3cret");
        let clean = scrub(&text, url);
        assert!(!clean.contains("s3cret"), "{clean}");
        assert!(clean.contains("postgres://thrum:***@db:5432/thrum"));
    }
}

#[cfg(test)]
mod migration_tests {
    use super::{Backend, connect, migrations};
    use sqlx::AnyPool;

    /// Decision 0023: a database upgraded to the hybrid suite keeps no
    /// classical key package to hand out.
    #[tokio::test]
    async fn key_packages_from_before_the_hybrid_suite_are_dropped() {
        sqlx::any::install_default_drivers();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        let pool = AnyPool::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        let mut before = migrations(Backend::Sqlite);
        before.migrations = before
            .migrations
            .iter()
            .filter(|migration| migration.version < 16)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        before.run(&pool).await.unwrap();
        for statement in [
            "INSERT INTO users (username, password_hash, created_at) VALUES ('alice', 'x', 0)",
            "INSERT INTO devices (id, user_id, token_hash, created_at)
             SELECT 'd1', id, 'h', 0 FROM users WHERE username = 'alice'",
            "INSERT INTO key_packages (id, device_id, content, created_at) VALUES ('k1', 'd1', x'00', 0)",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        let devices_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;

        let (pool, _) = connect(path.to_str().unwrap()).await.unwrap();
        let packages: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM key_packages")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(packages, 0);
        let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(devices, devices_before, "accounts and devices stay");
    }

    /// Upgrading keeps every account and what belongs to it, although the
    /// users table is rebuilt, and an id is not given out twice after it.
    #[tokio::test]
    async fn the_users_table_is_rebuilt_without_losing_what_references_it() {
        sqlx::any::install_default_drivers();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        let pool = AnyPool::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        let mut before = migrations(Backend::Sqlite);
        before.migrations = before
            .migrations
            .iter()
            .filter(|migration| migration.version < 17)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        before.run(&pool).await.unwrap();
        for statement in [
            "INSERT INTO users (username, password_hash, created_at) VALUES ('alice', 'x', 7), ('bob', 'y', 8)",
            "INSERT INTO devices (id, user_id, token_hash, created_at)
             SELECT 'd-' || username, id, 'h-' || username, 0 FROM users WHERE username <> '~departed'",
            "INSERT INTO conversations (id, created_at, owner_user_id)
             SELECT 'c1', 0, id FROM users WHERE username = 'alice'",
            "INSERT INTO conversation_members (conversation_id, user_id, joined_at)
             SELECT 'c1', id, 0 FROM users WHERE username <> '~departed'",
            "INSERT INTO blocks (user_id, blocked_user_id, created_at)
             SELECT a.id, b.id, 0 FROM users a, users b WHERE a.username = 'bob' AND b.username = 'alice'",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        let summary = "SELECT group_concat(line, ' ') FROM (
             SELECT u.id || ':' || u.username || ':' || u.created_at || ':' || COALESCE(d.id, '-')
                    || ':' || (SELECT COUNT(*) FROM conversation_members m WHERE m.user_id = u.id)
                    || ':' || (SELECT COUNT(*) FROM blocks b WHERE b.user_id = u.id)
                    || ':' || (SELECT COUNT(*) FROM conversations c WHERE c.owner_user_id = u.id) AS line
             FROM users u LEFT JOIN devices d ON d.user_id = u.id ORDER BY u.id)";
        let old: String = sqlx::query_scalar(summary).fetch_one(&pool).await.unwrap();
        assert!(old.contains("alice:7:d-alice:1:0:1"), "{old}");
        pool.close().await;

        let (pool, _) = connect(path.to_str().unwrap()).await.unwrap();
        let new: String = sqlx::query_scalar(summary).fetch_one(&pool).await.unwrap();
        assert_eq!(new, old);

        // The references still point at the rebuilt table, and cascade.
        let newest: i64 =
            sqlx::query_scalar("DELETE FROM users WHERE username = 'bob' RETURNING id")
                .fetch_one(&pool)
                .await
                .unwrap();
        let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE id = 'd-bob'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(devices, 0);
        let next: i64 = sqlx::query_scalar(
            "INSERT INTO users (username, password_hash, created_at) VALUES ('carol', 'z', 9) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(next > newest, "id {newest} was given out again");
    }

    /// Decision 0009 item 4: name lookups seek on both backends.
    #[tokio::test]
    async fn a_name_lookup_uses_an_index() {
        let dir = tempfile::tempdir().unwrap();
        let (pool, _) = connect(dir.path().join("t.sqlite").to_str().unwrap())
            .await
            .unwrap();
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
            "EXPLAIN QUERY PLAN SELECT id FROM users WHERE lower(username) = lower($1)",
        )
        .bind("alice")
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(
            plan.iter()
                .any(|row| row.3.contains("idx_users_username_lower")),
            "{plan:?}"
        );
    }
}
