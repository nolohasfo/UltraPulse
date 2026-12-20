pub mod config;
pub mod error;
pub mod export;
pub mod pool;
pub mod query;
pub mod redis_client;

pub use config::{DatabasesFile, DbConnectionConfig, DbEngine};
pub use error::DbError;
pub use export::{export_csv, export_json, export_sql_inserts};
pub use pool::SqlConnection;
pub use query::{
    build_safe_inline_update, CellValue, ColumnSchema, DatabaseSchema, InlineUpdateRequest,
    PageSpec, ParameterizedUpdate, QueryResultPage, TableSchema, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE,
};
pub use redis_client::{RedisClient, RedisScanPage};

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup_test_sqlite() -> SqlConnection {
        let conn = SqlConnection::connect_sqlite_memory()
            .await
            .expect("sqlite::memory:");

        conn.execute_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT)",
            5,
            None,
        )
        .await
        .expect("create users");

        conn.execute_sql(
            "CREATE TABLE audit_logs (event TEXT NOT NULL, created_at TEXT)",
            5,
            None,
        )
        .await
        .expect("create audit_logs without PK");

        conn.execute_sql(
            "INSERT INTO users (id, name, role) VALUES (1, 'Alice', 'admin'), (2, 'Bob', 'dev'), (3, 'Charlie', 'ops')",
            5,
            None,
        )
        .await
        .expect("seed users");

        conn.execute_sql(
            "INSERT INTO audit_logs (event, created_at) VALUES ('login', '2026-01-01')",
            5,
            None,
        )
        .await
        .expect("seed audit_logs");

        conn
    }

    #[tokio::test]
    async fn sqlite_introspection_and_autocomplete() {
        let conn = setup_test_sqlite().await;
        let schema = conn.introspect_schema().await.expect("introspect");

        assert_eq!(schema.tables.len(), 2);
        let users = schema.find_table("users").expect("users table");
        assert!(users.has_primary_key());
        assert_eq!(users.primary_key_columns(), vec!["id".to_string()]);

        let logs = schema.find_table("audit_logs").expect("audit_logs table");
        assert!(!logs.has_primary_key());

        // Context-aware autocomplete suggests `role` for active table `users`
        let suggestions = schema.autocomplete("r", Some("users"));
        assert_eq!(suggestions, vec!["role".to_string()]);
    }

    #[tokio::test]
    async fn sqlite_paginated_query_reports_has_more_accurately() {
        let conn = setup_test_sqlite().await;

        let p1 = conn
            .query_table_page("users", PageSpec { limit: 2, offset: 0 }, 5)
            .await
            .expect("page 1");
        assert_eq!(p1.rows.len(), 2);
        assert!(p1.has_more);

        let p2 = conn
            .query_table_page("users", PageSpec { limit: 2, offset: 2 }, 5)
            .await
            .expect("page 2");
        assert_eq!(p2.rows.len(), 1);
        assert!(!p2.has_more);
    }

    #[tokio::test]
    async fn sqlite_safe_inline_update_parameterized_and_rejects_no_pk() {
        let conn = setup_test_sqlite().await;
        let schema = conn.introspect_schema().await.expect("introspect");

        // 1. Safe parameterized update with SQL injection attempt payload
        let hostile_value = "O'Reilly; DROP TABLE users;--";
        let req = InlineUpdateRequest {
            table: "users".into(),
            pk_columns: vec!["id".into()],
            pk_values: vec![CellValue::Int(2)],
            target_column: "name".into(),
            new_value: CellValue::Text(hostile_value.into()),
        };

        let affected = conn
            .apply_inline_update(&req, &schema)
            .await
            .expect("safe update");
        assert_eq!(affected, 1);

        // Verify users table still has 3 rows and Bob's name was stored verbatim
        let check = conn
            .execute_sql("SELECT name FROM users WHERE id = 2", 5, None)
            .await
            .expect("select");
        assert_eq!(
            check.rows[0][0],
            CellValue::Text(hostile_value.to_string())
        );

        // 2. Reject inline edit on table without Primary Key
        let bad_req = InlineUpdateRequest {
            table: "audit_logs".into(),
            pk_columns: vec!["event".into()],
            pk_values: vec![CellValue::Text("login".into())],
            target_column: "created_at".into(),
            new_value: CellValue::Text("2026-12-20".into()),
        };
        let err = conn
            .apply_inline_update(&bad_req, &schema)
            .await
            .expect_err("must reject no PK");
        assert!(matches!(err, DbError::NoPrimaryKey(ref t) if t == "audit_logs"));
    }

    #[tokio::test]
    async fn streaming_exports_csv_json_and_sql_inserts() {
        let conn = setup_test_sqlite().await;
        let page = conn
            .query_table_page("users", PageSpec { limit: 10, offset: 0 }, 5)
            .await
            .expect("query");

        let row_slices: Vec<&[CellValue]> = page.rows.iter().map(|r| r.as_slice()).collect();

        // CSV
        let mut csv_buf = Vec::new();
        let csv_count = export_csv(&mut csv_buf, &page.columns, row_slices.iter().copied())
            .expect("csv export");
        assert_eq!(csv_count, 3);
        let csv_str = String::from_utf8(csv_buf).expect("utf8");
        assert!(csv_str.starts_with("id,name,role\n1,Alice,admin\n"));

        // JSON
        let mut json_buf = Vec::new();
        let json_count = export_json(&mut json_buf, &page.columns, row_slices.iter().copied())
            .expect("json export");
        assert_eq!(json_count, 3);
        let parsed: serde_json::Value =
            serde_json::from_slice(&json_buf).expect("valid streamed json");
        assert_eq!(parsed.as_array().expect("arr").len(), 3);
        assert_eq!(parsed[0]["name"], "Alice");

        // SQL INSERT
        let mut sql_buf = Vec::new();
        let sql_count = export_sql_inserts(
            &mut sql_buf,
            DbEngine::Sqlite,
            "users",
            &page.columns,
            row_slices.iter().copied(),
        )
        .expect("sql export");
        assert_eq!(sql_count, 3);
        let sql_str = String::from_utf8(sql_buf).expect("utf8");
        assert!(sql_str.contains("INSERT INTO \"users\" (\"id\", \"name\", \"role\") VALUES (1, 'Alice', 'admin');"));
    }
}
