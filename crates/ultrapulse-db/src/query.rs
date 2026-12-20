use crate::config::DbEngine;
use crate::error::DbError;
use serde::{Deserialize, Serialize};

pub const DEFAULT_PAGE_SIZE: u32 = 100;
pub const MAX_PAGE_SIZE: u32 = 1_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PageSpec {
    pub limit: u32,
    pub offset: u64,
}

impl Default for PageSpec {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_SIZE,
            offset: 0,
        }
    }
}

impl PageSpec {
    pub fn clamped_limit(&self) -> u32 {
        self.limit.clamp(1, MAX_PAGE_SIZE)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum CellValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    BytesHex(String),
}

impl CellValue {
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => "NULL".into(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::Text(s) => s.clone(),
            Self::BytesHex(h) => format!("0x{}", h),
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Int(i) => serde_json::Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::Text(s) => serde_json::Value::String(s.clone()),
            Self::BytesHex(h) => serde_json::Value::String(format!("0x{}", h)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub is_primary_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnSchema>,
}

impl TableSchema {
    pub fn primary_key_columns(&self) -> Vec<String> {
        self.columns
            .iter()
            .filter(|c| c.is_primary_key)
            .map(|c| c.name.clone())
            .collect()
    }

    pub fn has_primary_key(&self) -> bool {
        self.columns.iter().any(|c| c.is_primary_key)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DatabaseSchema {
    pub tables: Vec<TableSchema>,
}

impl DatabaseSchema {
    pub fn find_table(&self, name: &str) -> Option<&TableSchema> {
        self.tables
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(name))
    }

    /// Context-aware SQL autocomplete returning matching table names and columns.
    pub fn autocomplete(&self, prefix: &str, active_table: Option<&str>) -> Vec<String> {
        let p = prefix.trim().to_ascii_lowercase();
        let mut results = Vec::new();

        if let Some(tbl_name) = active_table {
            if let Some(tbl) = self.find_table(tbl_name) {
                for col in &tbl.columns {
                    if p.is_empty() || col.name.to_ascii_lowercase().starts_with(&p) {
                        results.push(col.name.clone());
                    }
                }
            }
        }

        for tbl in &self.tables {
            if p.is_empty() || tbl.name.to_ascii_lowercase().starts_with(&p) {
                if !results.contains(&tbl.name) {
                    results.push(tbl.name.clone());
                }
            }
        }
        results
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResultPage {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<CellValue>>,
    pub elapsed_ms: f64,
    pub rows_affected: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineUpdateRequest {
    pub table: String,
    pub pk_columns: Vec<String>,
    pub pk_values: Vec<CellValue>,
    pub target_column: String,
    pub new_value: CellValue,
}

#[derive(Debug, Clone)]
pub struct ParameterizedUpdate {
    pub sql: String,
    pub binds: Vec<CellValue>,
}

/// Builds a strictly parameterized SQL `UPDATE` with dialect-quoted identifiers.
/// Rejects tables with no Primary Key (`DbError::NoPrimaryKey`) to prevent unsafe bulk updates.
pub fn build_safe_inline_update(
    engine: DbEngine,
    req: &InlineUpdateRequest,
    schema: Option<&TableSchema>,
) -> Result<ParameterizedUpdate, DbError> {
    if let Some(tbl) = schema {
        if !tbl.has_primary_key() {
            return Err(DbError::NoPrimaryKey(req.table.clone()));
        }
    }

    if req.pk_columns.is_empty() {
        return Err(DbError::NoPrimaryKey(req.table.clone()));
    }
    if req.pk_columns.len() != req.pk_values.len() {
        return Err(DbError::InvalidUpdate(
            "pk_columns length does not match pk_values length".into(),
        ));
    }

    let q_table = engine.quote_ident(&req.table)?;
    let q_target = engine.quote_ident(&req.target_column)?;

    let mut binds = Vec::with_capacity(1 + req.pk_values.len());
    binds.push(req.new_value.clone());

    let set_ph = engine.placeholder(1);
    let mut where_clauses = Vec::with_capacity(req.pk_columns.len());
    for (idx, (pk_col, pk_val)) in req.pk_columns.iter().zip(req.pk_values.iter()).enumerate() {
        let q_pk = engine.quote_ident(pk_col)?;
        let ph = engine.placeholder(idx + 2);
        where_clauses.push(format!("{} = {}", q_pk, ph));
        binds.push(pk_val.clone());
    }

    let sql = format!(
        "UPDATE {} SET {} = {} WHERE {}",
        q_table,
        q_target,
        set_ph,
        where_clauses.join(" AND ")
    );

    Ok(ParameterizedUpdate { sql, binds })
}
