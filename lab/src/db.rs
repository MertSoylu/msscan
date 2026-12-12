//! In-memory SQLite database shared by the SQL injection routes.

use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, ToSql};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

pub type Rows = Vec<Vec<String>>;

impl Db {
    pub fn open() -> Self {
        let conn = Connection::open_in_memory().expect("open sqlite");
        conn.execute_batch(
            "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
             INSERT INTO products VALUES (1, 'Lab Widget', 9.99), (2, 'Lab Gadget', 19.5), (3, 'Lab Gizmo', 4.25);
             CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT);
             INSERT INTO users VALUES (1, 'alice', 'alice@lab.test'), (2, 'bob', 'bob@lab.test');
             CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
             INSERT INTO articles VALUES (1, 'Hello', 'First post in the lab.'), (2, 'Second', 'Another post.');",
        )
        .expect("schema");
        // MySQL-style SLEEP(n) so time-based payloads can be tested.
        conn.create_scalar_function("sleep", 1, FunctionFlags::SQLITE_UTF8, |ctx| {
            let secs: f64 = ctx.get(0)?;
            std::thread::sleep(std::time::Duration::from_secs_f64(secs.clamp(0.0, 10.0)));
            Ok(0i64)
        })
        .expect("sleep function");
        Db(Arc::new(Mutex::new(conn)))
    }

    /// Run `sql` with string parameters; returns rows as strings.
    pub fn query(&self, sql: &str, params: &[&str]) -> Result<Rows, String> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        let cols = stmt.column_count();
        let params: Vec<&dyn ToSql> = params.iter().map(|p| p as &dyn ToSql).collect();
        let rows = stmt
            .query_map(params.as_slice(), |row| {
                (0..cols)
                    .map(|i| {
                        row.get_ref(i).map(|v| match v {
                            rusqlite::types::ValueRef::Null => String::new(),
                            rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                            rusqlite::types::ValueRef::Real(f) => f.to_string(),
                            rusqlite::types::ValueRef::Text(t) => {
                                String::from_utf8_lossy(t).into_owned()
                            }
                            rusqlite::types::ValueRef::Blob(_) => "<blob>".into(),
                        })
                    })
                    .collect::<Result<Vec<String>, _>>()
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Rows, _>>().map_err(|e| e.to_string())
    }

    /// Like [`Db::query`], on a blocking thread (SLEEP blocks).
    pub async fn run(&self, sql: String, params: Vec<String>) -> Result<Rows, String> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = params.iter().map(String::as_str).collect();
            db.query(&sql, &refs)
        })
        .await
        .map_err(|e| e.to_string())?
    }
}
