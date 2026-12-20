use crate::config::{DbConnectionConfig, DbEngine};
use crate::error::DbError;
use crate::query::{
    build_safe_inline_update, CellValue, ColumnSchema, DatabaseSchema, InlineUpdateRequest,
    PageSpec, QueryResultPage, TableSchema,
};
use sqlx::{
    mysql::{MySqlPoolOptions, MySqlRow},
    postgres::{PgPoolOptions, PgRow},
    sqlite::{SqlitePoolOptions, SqliteRow},
    Column, MySqlPool, PgPool, Row, SqlitePool, TypeInfo, ValueRef,
};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use ultrapulse_core::LocalVault;

pub enum SqlConnection {
    Postgres(PgPool),
    MySql(MySqlPool),
    Sqlite(SqlitePool),
}

impl SqlConnection {
    pub fn engine(&self) -> DbEngine {
        match self {
            Self::Postgres(_) => DbEngine::Postgres,
            Self::MySql(_) => DbEngine::MySql,
            Self::Sqlite(_) => DbEngine::Sqlite,
        }
    }

    pub async fn connect_sqlite_memory() -> Result<Self, DbError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        Ok(Self::Sqlite(pool))
    }

    pub async fn connect(
        cfg: &DbConnectionConfig,
        vault: Option<&LocalVault>,
        connect_timeout_secs: u64,
    ) -> Result<Self, DbError> {
        let password = match &cfg.password_ref {
            Some(sref) => {
                let v = vault.ok_or(ultrapulse_core::VaultError::Locked)?;
                Some(v.resolve(sref)?.expose().to_string())
            }
            None => None,
        };

        let timeout = Duration::from_secs(connect_timeout_secs.max(1));
        match cfg.engine {
            DbEngine::Sqlite => {
                let url = if cfg.database.starts_with("sqlite:") {
                    cfg.database.clone()
                } else {
                    format!("sqlite://{}?mode=rwc", cfg.database)
                };
                let pool = SqlitePoolOptions::new()
                    .acquire_timeout(timeout)
                    .max_connections(4)
                    .connect(&url)
                    .await?;
                Ok(Self::Sqlite(pool))
            }
            DbEngine::Postgres => {
                let host = cfg.host.as_deref().unwrap_or("127.0.0.1");
                let port = cfg.port.unwrap_or(5432);
                let user = cfg.username.as_deref().unwrap_or("postgres");
                let pass = password.as_deref().unwrap_or("");
                let url = format!("postgres://{}:{}@{}:{}/{}", user, pass, host, port, cfg.database);
                let pool = PgPoolOptions::new()
                    .acquire_timeout(timeout)
                    .max_connections(8)
                    .connect(&url)
                    .await?;
                Ok(Self::Postgres(pool))
            }
            DbEngine::MySql => {
                let host = cfg.host.as_deref().unwrap_or("127.0.0.1");
                let port = cfg.port.unwrap_or(3306);
                let user = cfg.username.as_deref().unwrap_or("root");
                let pass = password.as_deref().unwrap_or("");
                let url = format!("mysql://{}:{}@{}:{}/{}", user, pass, host, port, cfg.database);
                let pool = MySqlPoolOptions::new()
                    .acquire_timeout(timeout)
                    .max_connections(8)
                    .connect(&url)
                    .await?;
                Ok(Self::MySql(pool))
            }
            DbEngine::Redis => Err(DbError::UnsupportedEngine(
                "use RedisClient for Redis connections".into(),
            )),
        }
    }

    /// Introspects tables, columns, nullability, and Primary Key columns across SQL engines.
    pub async fn introspect_schema(&self) -> Result<DatabaseSchema, DbError> {
        match self {
            Self::Sqlite(pool) => {
                let table_rows = sqlx::query(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .fetch_all(pool)
                .await?;

                let mut tables = Vec::with_capacity(table_rows.len());
                for tr in table_rows {
                    let name: String = tr.try_get("name")?;
                    let quoted = DbEngine::Sqlite.quote_ident(&name)?;
                    let pragma = format!("PRAGMA table_info({})", quoted);
                    let col_rows = sqlx::query(&pragma).fetch_all(pool).await?;
                    let mut columns = Vec::with_capacity(col_rows.len());
                    for cr in col_rows {
                        let col_name: String = cr.try_get("name")?;
                        let data_type: String = cr.try_get("type")?;
                        let notnull: i64 = cr.try_get("notnull")?;
                        let pk: i64 = cr.try_get("pk")?;
                        columns.push(ColumnSchema {
                            name: col_name,
                            data_type,
                            nullable: notnull == 0,
                            is_primary_key: pk > 0,
                        });
                    }
                    tables.push(TableSchema { name, columns });
                }
                Ok(DatabaseSchema { tables })
            }
            Self::Postgres(pool) => {
                let rows = sqlx::query(
                    r#"
                    SELECT c.table_name, c.column_name, c.data_type, c.is_nullable,
                           EXISTS (
                             SELECT 1 FROM information_schema.table_constraints tc
                             JOIN information_schema.key_column_usage kcu
                               ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
                             WHERE tc.constraint_type = 'PRIMARY KEY'
                               AND tc.table_schema = c.table_schema
                               AND tc.table_name = c.table_name
                               AND kcu.column_name = c.column_name
                           ) AS is_pk
                    FROM information_schema.columns c
                    WHERE c.table_schema = 'public'
                    ORDER BY c.table_name, c.ordinal_position
                    "#,
                )
                .fetch_all(pool)
                .await?;

                Ok(group_schema_rows_pg(rows)?)
            }
            Self::MySql(pool) => {
                let rows = sqlx::query(
                    r#"
                    SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY
                    FROM information_schema.COLUMNS
                    WHERE TABLE_SCHEMA = DATABASE()
                    ORDER BY TABLE_NAME, ORDINAL_POSITION
                    "#,
                )
                .fetch_all(pool)
                .await?;

                Ok(group_schema_rows_mysql(rows)?)
            }
        }
    }

    /// Executes an arbitrary SQL query with timeout and optional cancellation signal.
    pub async fn execute_sql(
        &self,
        sql: &str,
        timeout_secs: u64,
        mut cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<QueryResultPage, DbError> {
        let start = Instant::now();
        let timeout_dur = Duration::from_secs(timeout_secs.max(1));

        let exec_fut = async {
            match self {
                Self::Sqlite(pool) => {
                    let trimmed = sql.trim_start().to_ascii_uppercase();
                    if trimmed.starts_with("SELECT") || trimmed.starts_with("PRAGMA") || trimmed.starts_with("WITH") {
                        let rows = sqlx::query(sql).fetch_all(pool).await?;
                        Ok::<QueryResultPage, DbError>(sqlite_rows_to_page(rows, start.elapsed().as_secs_f64() * 1000.0, false))
                    } else {
                        let res = sqlx::query(sql).execute(pool).await?;
                        Ok(QueryResultPage {
                            columns: vec![],
                            rows: vec![],
                            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                            rows_affected: res.rows_affected(),
                            has_more: false,
                        })
                    }
                }
                Self::Postgres(pool) => {
                    let trimmed = sql.trim_start().to_ascii_uppercase();
                    if trimmed.starts_with("SELECT") || trimmed.starts_with("WITH") || trimmed.starts_with("SHOW") {
                        let rows = sqlx::query(sql).fetch_all(pool).await?;
                        Ok(pg_rows_to_page(rows, start.elapsed().as_secs_f64() * 1000.0, false))
                    } else {
                        let res = sqlx::query(sql).execute(pool).await?;
                        Ok(QueryResultPage {
                            columns: vec![],
                            rows: vec![],
                            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                            rows_affected: res.rows_affected(),
                            has_more: false,
                        })
                    }
                }
                Self::MySql(pool) => {
                    let trimmed = sql.trim_start().to_ascii_uppercase();
                    if trimmed.starts_with("SELECT") || trimmed.starts_with("WITH") || trimmed.starts_with("SHOW") {
                        let rows = sqlx::query(sql).fetch_all(pool).await?;
                        Ok(mysql_rows_to_page(rows, start.elapsed().as_secs_f64() * 1000.0, false))
                    } else {
                        let res = sqlx::query(sql).execute(pool).await?;
                        Ok(QueryResultPage {
                            columns: vec![],
                            rows: vec![],
                            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                            rows_affected: res.rows_affected(),
                            has_more: false,
                        })
                    }
                }
            }
        };

        if let Some(ref mut rx) = cancel_rx {
            if *rx.borrow() {
                return Err(DbError::QueryCancelled);
            }
            let cancel_wait = async {
                loop {
                    if rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    if *rx.borrow() {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = cancel_wait => Err(DbError::QueryCancelled),
                res = tokio::time::timeout(timeout_dur, exec_fut) => {
                    res.map_err(|_| DbError::QueryTimeout { timeout_secs })?
                }
            }
        } else {
            tokio::time::timeout(timeout_dur, exec_fut)
                .await
                .map_err(|_| DbError::QueryTimeout { timeout_secs })?
        }
    }

    /// Paginated table browser query (`LIMIT (page+1) OFFSET offset` to compute exact `has_more`).
    pub async fn query_table_page(
        &self,
        table: &str,
        page: PageSpec,
        timeout_secs: u64,
    ) -> Result<QueryResultPage, DbError> {
        let engine = self.engine();
        let q_table = engine.quote_ident(table)?;
        let limit = page.clamped_limit();
        let fetch_limit = limit + 1;
        let sql = format!(
            "SELECT * FROM {} LIMIT {} OFFSET {}",
            q_table, fetch_limit, page.offset
        );
        let mut res = self.execute_sql(&sql, timeout_secs, None).await?;
        if res.rows.len() > limit as usize {
            res.rows.truncate(limit as usize);
            res.has_more = true;
        }
        Ok(res)
    }

    /// Executes a strictly parameterized inline cell update, rejecting tables without a Primary Key.
    pub async fn apply_inline_update(
        &self,
        req: &InlineUpdateRequest,
        schema: &DatabaseSchema,
    ) -> Result<u64, DbError> {
        let tbl_schema = schema.find_table(&req.table);
        let param_update = build_safe_inline_update(self.engine(), req, tbl_schema)?;

        match self {
            Self::Sqlite(pool) => {
                let mut q = sqlx::query(&param_update.sql);
                for val in &param_update.binds {
                    q = bind_sqlite(q, val);
                }
                Ok(q.execute(pool).await?.rows_affected())
            }
            Self::Postgres(pool) => {
                let mut q = sqlx::query(&param_update.sql);
                for val in &param_update.binds {
                    q = bind_pg(q, val);
                }
                Ok(q.execute(pool).await?.rows_affected())
            }
            Self::MySql(pool) => {
                let mut q = sqlx::query(&param_update.sql);
                for val in &param_update.binds {
                    q = bind_mysql(q, val);
                }
                Ok(q.execute(pool).await?.rows_affected())
            }
        }
    }
}

fn bind_sqlite<'a>(
    q: sqlx::query::Query<'a, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'a>>,
    val: &'a CellValue,
) -> sqlx::query::Query<'a, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'a>> {
    match val {
        CellValue::Null => q.bind(Option::<String>::None),
        CellValue::Bool(b) => q.bind(*b),
        CellValue::Int(i) => q.bind(*i),
        CellValue::Float(f) => q.bind(*f),
        CellValue::Text(s) => q.bind(s.as_str()),
        CellValue::BytesHex(h) => q.bind(h.as_str()),
    }
}

fn bind_pg<'a>(
    q: sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments>,
    val: &'a CellValue,
) -> sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments> {
    match val {
        CellValue::Null => q.bind(Option::<String>::None),
        CellValue::Bool(b) => q.bind(*b),
        CellValue::Int(i) => q.bind(*i),
        CellValue::Float(f) => q.bind(*f),
        CellValue::Text(s) => q.bind(s.as_str()),
        CellValue::BytesHex(h) => q.bind(h.as_str()),
    }
}

fn bind_mysql<'a>(
    q: sqlx::query::Query<'a, sqlx::MySql, sqlx::mysql::MySqlArguments>,
    val: &'a CellValue,
) -> sqlx::query::Query<'a, sqlx::MySql, sqlx::mysql::MySqlArguments> {
    match val {
        CellValue::Null => q.bind(Option::<String>::None),
        CellValue::Bool(b) => q.bind(*b),
        CellValue::Int(i) => q.bind(*i),
        CellValue::Float(f) => q.bind(*f),
        CellValue::Text(s) => q.bind(s.as_str()),
        CellValue::BytesHex(h) => q.bind(h.as_str()),
    }
}

fn sqlite_rows_to_page(rows: Vec<SqliteRow>, elapsed_ms: f64, has_more: bool) -> QueryResultPage {
    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_string()).collect())
        .unwrap_or_default();

    let mut out_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cells = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let is_null = row.try_get_raw(i).map(|v| v.is_null()).unwrap_or(true);
            if is_null {
                cells.push(CellValue::Null);
            } else if let Ok(v) = row.try_get::<i64, _>(i) {
                cells.push(CellValue::Int(v));
            } else if let Ok(v) = row.try_get::<f64, _>(i) {
                cells.push(CellValue::Float(v));
            } else if let Ok(v) = row.try_get::<String, _>(i) {
                cells.push(CellValue::Text(v));
            } else if let Ok(v) = row.try_get::<Vec<u8>, _>(i) {
                let hex: String = v.iter().map(|b| format!("{:02x}", b)).collect();
                cells.push(CellValue::BytesHex(hex));
            } else {
                cells.push(CellValue::Null);
            }
        }
        out_rows.push(cells);
    }

    QueryResultPage {
        columns,
        rows: out_rows,
        elapsed_ms,
        rows_affected: 0,
        has_more,
    }
}

fn pg_rows_to_page(rows: Vec<PgRow>, elapsed_ms: f64, has_more: bool) -> QueryResultPage {
    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_string()).collect())
        .unwrap_or_default();

    let mut out_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cells = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let is_null = row.try_get_raw(i).map(|v| v.is_null()).unwrap_or(true);
            if is_null {
                cells.push(CellValue::Null);
                continue;
            }
            let type_name = row.column(i).type_info().name();
            let cell = match type_name {
                "BOOL" => row.try_get::<bool, _>(i).map(CellValue::Bool).unwrap_or(CellValue::Null),
                "INT2" | "INT4" | "INT8" => row.try_get::<i64, _>(i).map(CellValue::Int).unwrap_or(CellValue::Null),
                "FLOAT4" | "FLOAT8" => row.try_get::<f64, _>(i).map(CellValue::Float).unwrap_or(CellValue::Null),
                _ => row.try_get::<String, _>(i).map(CellValue::Text).unwrap_or(CellValue::Null),
            };
            cells.push(cell);
        }
        out_rows.push(cells);
    }

    QueryResultPage {
        columns,
        rows: out_rows,
        elapsed_ms,
        rows_affected: 0,
        has_more,
    }
}

fn mysql_rows_to_page(rows: Vec<MySqlRow>, elapsed_ms: f64, has_more: bool) -> QueryResultPage {
    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_string()).collect())
        .unwrap_or_default();

    let mut out_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut cells = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let is_null = row.try_get_raw(i).map(|v| v.is_null()).unwrap_or(true);
            if is_null {
                cells.push(CellValue::Null);
            } else if let Ok(v) = row.try_get::<i64, _>(i) {
                cells.push(CellValue::Int(v));
            } else if let Ok(v) = row.try_get::<f64, _>(i) {
                cells.push(CellValue::Float(v));
            } else if let Ok(v) = row.try_get::<String, _>(i) {
                cells.push(CellValue::Text(v));
            } else {
                cells.push(CellValue::Null);
            }
        }
        out_rows.push(cells);
    }

    QueryResultPage {
        columns,
        rows: out_rows,
        elapsed_ms,
        rows_affected: 0,
        has_more,
    }
}

fn group_schema_rows_pg(rows: Vec<PgRow>) -> Result<DatabaseSchema, DbError> {
    let mut tables: Vec<TableSchema> = Vec::new();
    for r in rows {
        let tname: String = r.try_get("table_name")?;
        let col = ColumnSchema {
            name: r.try_get("column_name")?,
            data_type: r.try_get("data_type")?,
            nullable: r.try_get::<String, _>("is_nullable")? == "YES",
            is_primary_key: r.try_get::<bool, _>("is_pk")?,
        };
        if let Some(last) = tables.last_mut().filter(|t| t.name == tname) {
            last.columns.push(col);
        } else {
            tables.push(TableSchema {
                name: tname,
                columns: vec![col],
            });
        }
    }
    Ok(DatabaseSchema { tables })
}

fn group_schema_rows_mysql(rows: Vec<MySqlRow>) -> Result<DatabaseSchema, DbError> {
    let mut tables: Vec<TableSchema> = Vec::new();
    for r in rows {
        let tname: String = r.try_get("TABLE_NAME")?;
        let col = ColumnSchema {
            name: r.try_get("COLUMN_NAME")?,
            data_type: r.try_get("DATA_TYPE")?,
            nullable: r.try_get::<String, _>("IS_NULLABLE")? == "YES",
            is_primary_key: r.try_get::<String, _>("COLUMN_KEY")? == "PRI",
        };
        if let Some(last) = tables.last_mut().filter(|t| t.name == tname) {
            last.columns.push(col);
        } else {
            tables.push(TableSchema {
                name: tname,
                columns: vec![col],
            });
        }
    }
    Ok(DatabaseSchema { tables })
}
