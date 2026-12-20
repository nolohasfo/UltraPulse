use crate::config::DbEngine;
use crate::error::DbError;
use crate::query::CellValue;
use std::io::{BufWriter, Write};

/// Streams rows as RFC 4180 CSV into `BufWriter<W>` with O(1) extra memory.
pub fn export_csv<'a, W, I>(
    writer: W,
    columns: &[String],
    rows: I,
) -> Result<u64, DbError>
where
    W: Write,
    I: IntoIterator<Item = &'a [CellValue]>,
{
    let mut bw = BufWriter::new(writer);
    for (i, col) in columns.iter().enumerate() {
        if i > 0 {
            bw.write_all(b",")?;
        }
        write_csv_field(&mut bw, col)?;
    }
    bw.write_all(b"\n")?;

    let mut count = 0u64;
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                bw.write_all(b",")?;
            }
            match cell {
                CellValue::Null => {}
                other => write_csv_field(&mut bw, &other.to_display_string())?,
            }
        }
        bw.write_all(b"\n")?;
        count += 1;
    }

    bw.flush()?;
    Ok(count)
}

fn write_csv_field<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
    let needs_quote = s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r');
    if !needs_quote {
        w.write_all(s.as_bytes())
    } else {
        w.write_all(b"\"")?;
        for ch in s.chars() {
            if ch == '"' {
                w.write_all(b"\"\"")?;
            } else {
                write!(w, "{}", ch)?;
            }
        }
        w.write_all(b"\"")
    }
}

/// Streams rows as a JSON array into `BufWriter<W>` without buffering the entire dataset in RAM.
pub fn export_json<'a, W, I>(
    writer: W,
    columns: &[String],
    rows: I,
) -> Result<u64, DbError>
where
    W: Write,
    I: IntoIterator<Item = &'a [CellValue]>,
{
    let mut bw = BufWriter::new(writer);
    bw.write_all(b"[\n")?;

    let mut count = 0u64;
    for row in rows {
        if count > 0 {
            bw.write_all(b",\n")?;
        }
        let mut obj = serde_json::Map::with_capacity(columns.len());
        for (col, cell) in columns.iter().zip(row.iter()) {
            obj.insert(col.clone(), cell.to_json_value());
        }
        bw.write_all(b"  ")?;
        serde_json::to_writer(&mut bw, &serde_json::Value::Object(obj))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        count += 1;
    }

    bw.write_all(b"\n]\n")?;
    bw.flush()?;
    Ok(count)
}

/// Streams properly quoted SQL `INSERT` statements into `BufWriter<W>`.
pub fn export_sql_inserts<'a, W, I>(
    writer: W,
    engine: DbEngine,
    table: &str,
    columns: &[String],
    rows: I,
) -> Result<u64, DbError>
where
    W: Write,
    I: IntoIterator<Item = &'a [CellValue]>,
{
    let q_table = engine.quote_ident(table)?;
    let q_cols: Vec<String> = columns
        .iter()
        .map(|c| engine.quote_ident(c))
        .collect::<Result<_, _>>()?;
    let cols_joined = q_cols.join(", ");

    let mut bw = BufWriter::new(writer);
    let mut count = 0u64;

    for row in rows {
        write!(bw, "INSERT INTO {} ({}) VALUES (", q_table, cols_joined)?;
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                bw.write_all(b", ")?;
            }
            match cell {
                CellValue::Null => bw.write_all(b"NULL")?,
                CellValue::Bool(b) => write!(bw, "{}", if *b { "TRUE" } else { "FALSE" })?,
                CellValue::Int(v) => write!(bw, "{}", v)?,
                CellValue::Float(v) => write!(bw, "{}", v)?,
                CellValue::Text(s) => write!(bw, "'{}'", s.replace('\'', "''"))?,
                CellValue::BytesHex(h) => write!(bw, "X'{}'", h)?,
            }
        }
        bw.write_all(b");\n")?;
        count += 1;
    }

    bw.flush()?;
    Ok(count)
}
