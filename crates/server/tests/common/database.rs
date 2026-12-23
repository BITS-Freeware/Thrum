//! A fresh database for one test, shared by the server's tests and the
//! command-line client's.

/// An empty database: a SQLite file in the test's directory, or, with
/// `THRUM_TEST_DB_URL` set, a new PostgreSQL database on that server, so
/// parallel tests cannot interfere. Dropping it drops that database.
pub struct TestDatabase {
    pub url: String,
    /// The server's own database, and the name of this one in it.
    on_server: Option<(String, String)>,
}

pub async fn test_database(dir: &std::path::Path) -> TestDatabase {
    let Ok(url) = std::env::var("THRUM_TEST_DB_URL") else {
        return TestDatabase {
            url: dir.join("test.sqlite").to_string_lossy().into_owned(),
            on_server: None,
        };
    };
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = url
        .rsplit_once('/')
        .map(|(_, db)| db.split('?').next().unwrap_or(db))
        .filter(|db| !db.is_empty())
        .unwrap_or("thrum_test")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>();
    let name = format!("{base}_{}_{}", std::process::id(), seq);
    let admin = swap_database(&url, "postgres");
    on_server(&admin, &format!("CREATE DATABASE \"{name}\""))
        .await
        .expect("create test database");
    TestDatabase {
        url: swap_database(&url, &name),
        on_server: Some((admin, name)),
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let Some((admin, name)) = self.on_server.take() else {
            return;
        };
        // On a thread of its own: this one may be running the test's tasks,
        // whose server may still be connected, hence FORCE.
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(on_server(
                    &admin,
                    &format!("DROP DATABASE \"{name}\" WITH (FORCE)"),
                ))
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("a test database was not dropped: {dropped:?}");
        }
    }
}

/// Run one statement on a connection of its own.
async fn on_server(admin: &str, statement: &str) -> Result<(), sqlx::Error> {
    use sqlx::Connection as _;
    sqlx::any::install_default_drivers();
    let mut connection = sqlx::AnyConnection::connect(admin).await?;
    sqlx::query(sqlx::AssertSqlSafe(statement.to_string()))
        .execute(&mut connection)
        .await?;
    connection.close().await
}

/// Replace the database name in a connection URL.
fn swap_database(url: &str, database: &str) -> String {
    let (scheme, rest) = url.split_once("://").expect("url scheme");
    let (hostpart, query) = match rest.split_once('?') {
        Some((host, query)) => (host, Some(query)),
        None => (rest, None),
    };
    let host = hostpart.split('/').next().unwrap_or(hostpart);
    match query {
        Some(query) => format!("{scheme}://{host}/{database}?{query}"),
        None => format!("{scheme}://{host}/{database}"),
    }
}
