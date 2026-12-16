//! Pure-Rust, dialect-aware schema migration DSL inspired by Entity Framework's `MigrationBuilder`.
//!
//! Write migrations once as compile-checked `.rs` modules; render deterministic SQL for
//! [`SqlDialect::Sqlite`] and [`SqlDialect::Postgres`] with strict identifier validation and
//! zero external dependencies.

use core::fmt::{self, Write};
use std::collections::BTreeMap;

use crate::error::CoreError;

const MAX_IDENTIFIER_LEN: usize = 63;

/// Target SQL dialect for rendering migration statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    /// SQLite 3 (primary verified offline-first target).
    Sqlite,
    /// PostgreSQL (aligned dialect for future server deployments).
    Postgres,
}

/// Abstract cross-dialect column type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColumnType {
    /// Binary byte buffer (`BLOB` on SQLite, `BYTEA` on PostgreSQL).
    Blob,
    /// 64-bit integer (`INTEGER` on SQLite, `BIGINT` on PostgreSQL).
    Int64,
    /// 32-bit integer (`INTEGER` on SQLite and PostgreSQL).
    Int32,
    /// Boolean flag (`INTEGER` on SQLite, `BOOLEAN` on PostgreSQL).
    Bool,
    /// UTF-8 text string (`TEXT` on SQLite and PostgreSQL).
    Text,
}

impl ColumnType {
    const fn render(self, dialect: SqlDialect) -> &'static str {
        match (self, dialect) {
            (Self::Blob, SqlDialect::Sqlite) => "BLOB",
            (Self::Blob, SqlDialect::Postgres) => "BYTEA",
            (Self::Int64 | Self::Int32 | Self::Bool, SqlDialect::Sqlite)
            | (Self::Int32, SqlDialect::Postgres) => "INTEGER",
            (Self::Int64, SqlDialect::Postgres) => "BIGINT",
            (Self::Bool, SqlDialect::Postgres) => "BOOLEAN",
            (Self::Text, SqlDialect::Sqlite | SqlDialect::Postgres) => "TEXT",
        }
    }
}

/// Foreign key `ON DELETE` referential action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnDelete {
    /// Database default (`NO ACTION`).
    NoAction,
    /// Prevent deletion while child rows exist (`RESTRICT`).
    Restrict,
    /// Delete child rows automatically (`CASCADE`).
    Cascade,
    /// Nullify child foreign key (`SET NULL`).
    SetNull,
}

impl OnDelete {
    const fn render(self) -> &'static str {
        match self {
            Self::NoAction => "NO ACTION",
            Self::Restrict => "RESTRICT",
            Self::Cascade => "CASCADE",
            Self::SetNull => "SET NULL",
        }
    }
}

/// Static column default value rendered safely per dialect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultValue {
    /// Integer literal default.
    Int(i64),
    /// Boolean literal default (`0`/`1` on SQLite, `FALSE`/`TRUE` on PostgreSQL).
    Bool(bool),
    /// Single-quoted UTF-8 text literal default.
    Text(&'static str),
}

impl DefaultValue {
    fn render(&self, dialect: SqlDialect) -> String {
        match (self, dialect) {
            (Self::Int(v), _) => v.to_string(),
            (Self::Bool(b), SqlDialect::Sqlite) => if *b { "1" } else { "0" }.to_owned(),
            (Self::Bool(b), SqlDialect::Postgres) => if *b { "TRUE" } else { "FALSE" }.to_owned(),
            (Self::Text(s), _) => {
                let escaped = s.replace('\'', "''");
                format!("'{escaped}'")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForeignKeyRef {
    table: String,
    column: String,
    on_delete: OnDelete,
}

/// Fluent builder defining a single table column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnBuilder {
    name: String,
    col_type: ColumnType,
    primary_key: bool,
    not_null: bool,
    unique: bool,
    default: Option<DefaultValue>,
    references: Option<ForeignKeyRef>,
}

impl ColumnBuilder {
    fn new(name: impl Into<String>, col_type: ColumnType) -> Self {
        Self {
            name: name.into(),
            col_type,
            primary_key: false,
            not_null: false,
            unique: false,
            default: None,
            references: None,
        }
    }

    /// Marks this column as the table's single-column `PRIMARY KEY` (implies `NOT NULL`).
    pub const fn primary_key(&mut self) -> &mut Self {
        self.primary_key = true;
        self.not_null = true;
        self
    }

    /// Marks this column `NOT NULL`.
    pub const fn not_null(&mut self) -> &mut Self {
        self.not_null = true;
        self
    }

    /// Explicitly marks this column nullable.
    pub const fn nullable(&mut self) -> &mut Self {
        self.not_null = false;
        self
    }

    /// Adds a single-column `UNIQUE` constraint.
    pub const fn unique(&mut self) -> &mut Self {
        self.unique = true;
        self
    }

    /// Sets an integer default literal.
    pub fn default_int(&mut self, value: i64) -> &mut Self {
        self.default = Some(DefaultValue::Int(value));
        self
    }

    /// Sets a boolean default literal (rendered natively per dialect).
    pub fn default_bool(&mut self, value: bool) -> &mut Self {
        self.default = Some(DefaultValue::Bool(value));
        self
    }

    /// Sets a text default literal.
    pub fn default_text(&mut self, value: &'static str) -> &mut Self {
        self.default = Some(DefaultValue::Text(value));
        self
    }

    /// Declares a foreign key constraint referencing `table(column)`.
    pub fn references(
        &mut self,
        table: impl Into<String>,
        column: impl Into<String>,
        on_delete: OnDelete,
    ) -> &mut Self {
        self.references = Some(ForeignKeyRef {
            table: table.into(),
            column: column.into(),
            on_delete,
        });
        self
    }

    fn render(&self, dialect: SqlDialect) -> Result<String, CoreError> {
        validate_identifier(&self.name)?;
        let mut sql = format!("{} {}", self.name, self.col_type.render(dialect));
        if self.primary_key {
            sql.push_str(" PRIMARY KEY");
        }
        if self.not_null {
            sql.push_str(" NOT NULL");
        }
        if self.unique {
            sql.push_str(" UNIQUE");
        }
        if let Some(def) = &self.default {
            let _ = write!(sql, " DEFAULT {}", def.render(dialect));
        }
        if let Some(fk) = &self.references {
            validate_identifier(&fk.table)?;
            validate_identifier(&fk.column)?;
            let _ = write!(
                sql,
                " REFERENCES {}({}) ON DELETE {}",
                fk.table,
                fk.column,
                fk.on_delete.render()
            );
        }
        Ok(sql)
    }
}

/// Fluent builder defining columns and table-level constraints inside `create_table`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TableBuilder {
    columns: Vec<ColumnBuilder>,
    composite_pk: Vec<String>,
    unique_constraints: Vec<Vec<String>>,
}

impl TableBuilder {
    /// Adds a binary (`BLOB` / `BYTEA`) column.
    pub fn blob(&mut self, name: impl Into<String>) -> &mut ColumnBuilder {
        self.push_col(name, ColumnType::Blob)
    }

    /// Adds a 64-bit integer (`INTEGER` / `BIGINT`) column.
    pub fn int64(&mut self, name: impl Into<String>) -> &mut ColumnBuilder {
        self.push_col(name, ColumnType::Int64)
    }

    /// Adds a 32-bit integer (`INTEGER`) column.
    pub fn int32(&mut self, name: impl Into<String>) -> &mut ColumnBuilder {
        self.push_col(name, ColumnType::Int32)
    }

    /// Adds a boolean (`INTEGER` / `BOOLEAN`) column.
    pub fn bool(&mut self, name: impl Into<String>) -> &mut ColumnBuilder {
        self.push_col(name, ColumnType::Bool)
    }

    /// Adds a UTF-8 `TEXT` column.
    pub fn text(&mut self, name: impl Into<String>) -> &mut ColumnBuilder {
        self.push_col(name, ColumnType::Text)
    }

    /// Declares a composite `PRIMARY KEY (col1, col2, ...)`.
    pub fn primary_key(&mut self, columns: &[&str]) -> &mut Self {
        self.composite_pk = columns.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Declares a composite `UNIQUE (col1, col2, ...)` constraint.
    pub fn unique(&mut self, columns: &[&str]) -> &mut Self {
        self.unique_constraints
            .push(columns.iter().map(|s| (*s).to_owned()).collect());
        self
    }

    fn push_col(&mut self, name: impl Into<String>, col_type: ColumnType) -> &mut ColumnBuilder {
        self.columns.push(ColumnBuilder::new(name, col_type));
        // `columns` was just pushed to, so `len() - 1` is always a valid index.
        let idx = self.columns.len() - 1;
        &mut self.columns[idx]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MigrationOp {
    CreateTable {
        name: String,
        table: TableBuilder,
    },
    DropTable {
        name: String,
    },
    RenameTable {
        from: String,
        to: String,
    },
    AddColumn {
        table: String,
        column: ColumnBuilder,
    },
    DropColumn {
        table: String,
        column: String,
    },
    RenameColumn {
        table: String,
        from: String,
        to: String,
    },
    CreateIndex {
        name: String,
        table: String,
        columns: Vec<String>,
        unique: bool,
    },
    DropIndex {
        name: String,
    },
}

/// Ordered collection of schema operations compiled deterministically to SQL.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationBuilder {
    ops: Vec<MigrationOp>,
}

impl MigrationBuilder {
    /// Creates an empty `MigrationBuilder`.
    pub const fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// Defines a `CREATE TABLE IF NOT EXISTS` operation.
    pub fn create_table(
        &mut self,
        name: impl Into<String>,
        configure: impl FnOnce(&mut TableBuilder),
    ) -> &mut Self {
        let mut table = TableBuilder::default();
        configure(&mut table);
        self.ops.push(MigrationOp::CreateTable {
            name: name.into(),
            table,
        });
        self
    }

    /// Defines a `DROP TABLE IF EXISTS` operation (commonly used in `down()`).
    pub fn drop_table(&mut self, name: impl Into<String>) -> &mut Self {
        self.ops.push(MigrationOp::DropTable { name: name.into() });
        self
    }

    /// Defines an `ALTER TABLE ... RENAME TO ...` operation.
    pub fn rename_table(&mut self, from: impl Into<String>, to: impl Into<String>) -> &mut Self {
        self.ops.push(MigrationOp::RenameTable {
            from: from.into(),
            to: to.into(),
        });
        self
    }

    /// Defines an `ALTER TABLE ... ADD COLUMN ...` operation.
    pub fn add_column(
        &mut self,
        table: impl Into<String>,
        column_name: impl Into<String>,
        col_type: ColumnType,
        configure: impl FnOnce(&mut ColumnBuilder),
    ) -> &mut Self {
        let mut column = ColumnBuilder::new(column_name, col_type);
        configure(&mut column);
        self.ops.push(MigrationOp::AddColumn {
            table: table.into(),
            column,
        });
        self
    }

    /// Defines an `ALTER TABLE ... DROP COLUMN ...` operation.
    pub fn drop_column(
        &mut self,
        table: impl Into<String>,
        column: impl Into<String>,
    ) -> &mut Self {
        self.ops.push(MigrationOp::DropColumn {
            table: table.into(),
            column: column.into(),
        });
        self
    }

    /// Defines an `ALTER TABLE ... RENAME COLUMN ... TO ...` operation.
    pub fn rename_column(
        &mut self,
        table: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
    ) -> &mut Self {
        self.ops.push(MigrationOp::RenameColumn {
            table: table.into(),
            from: from.into(),
            to: to.into(),
        });
        self
    }

    /// Defines a `CREATE INDEX IF NOT EXISTS` operation.
    pub fn create_index(
        &mut self,
        index_name: impl Into<String>,
        table: impl Into<String>,
        columns: &[&str],
    ) -> &mut Self {
        self.ops.push(MigrationOp::CreateIndex {
            name: index_name.into(),
            table: table.into(),
            columns: columns.iter().map(|s| (*s).to_owned()).collect(),
            unique: false,
        });
        self
    }

    /// Defines a `CREATE UNIQUE INDEX IF NOT EXISTS` operation.
    pub fn create_unique_index(
        &mut self,
        index_name: impl Into<String>,
        table: impl Into<String>,
        columns: &[&str],
    ) -> &mut Self {
        self.ops.push(MigrationOp::CreateIndex {
            name: index_name.into(),
            table: table.into(),
            columns: columns.iter().map(|s| (*s).to_owned()).collect(),
            unique: true,
        });
        self
    }

    /// Defines a `DROP INDEX IF EXISTS` operation.
    pub fn drop_index(&mut self, index_name: impl Into<String>) -> &mut Self {
        self.ops.push(MigrationOp::DropIndex {
            name: index_name.into(),
        });
        self
    }

    /// Compiles all recorded operations into deterministic SQL for `dialect`.
    pub fn render(&self, dialect: SqlDialect) -> Result<String, CoreError> {
        let mut script = String::new();
        for op in &self.ops {
            let stmt = render_op(op, dialect)?;
            script.push_str(&stmt);
            script.push_str(";\n");
        }
        Ok(script)
    }
}

/// Declarative pure-Rust migration unit owned by a library or application component.
#[derive(Clone, Copy)]
pub struct MigrationSpec {
    /// Monotonic 1-based migration version within its owning component.
    pub version: u32,
    /// Human-readable migration name (e.g., `"m0001_init"`).
    pub name: &'static str,
    /// Forward schema migration function.
    pub up: fn(&mut MigrationBuilder),
    /// Optional rollback migration function (mirrors Entity Framework's `Down`).
    pub down: Option<fn(&mut MigrationBuilder)>,
}

impl MigrationSpec {
    /// Renders the canonical forward SQL script for `dialect`.
    pub fn render_up(&self, dialect: SqlDialect) -> Result<String, CoreError> {
        let mut builder = MigrationBuilder::new();
        (self.up)(&mut builder);
        builder.render(dialect)
    }

    /// Renders the canonical rollback SQL script for `dialect`, if `down` is defined.
    pub fn render_down(&self, dialect: SqlDialect) -> Result<Option<String>, CoreError> {
        let Some(down_fn) = self.down else {
            return Ok(None);
        };
        let mut builder = MigrationBuilder::new();
        down_fn(&mut builder);
        builder.render(dialect).map(Some)
    }
}

/// Execution status of a single migration inspected against a live database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationStatus {
    /// Migration has not yet been applied to the target database.
    Pending,
    /// Migration is applied and its stored `BLAKE3` checksum matches the current code.
    Applied,
    /// Migration version is recorded in `_cantus_migrations`, but its rendered DDL differs
    /// from the stored checksum (schema drift / post-commit edit).
    ChecksumMismatch,
}

/// Diagnostic status entry returned by read-only migration inspection (`inspect_migrations`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Owning component name (e.g., `"cantus-clef"`, `"cantus-cadence"`, `"app-todo"`).
    pub component: String,
    /// Migration version number.
    pub version: u32,
    /// Human-readable migration name.
    pub name: &'static str,
    /// Observed status against the database.
    pub status: MigrationStatus,
}

impl fmt::Display for MigrationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self.status {
            MigrationStatus::Pending => "PENDING",
            MigrationStatus::Applied => "APPLIED",
            MigrationStatus::ChecksumMismatch => "DRIFT",
        };
        write!(
            f,
            "[{tag}] {} v{} ({})",
            self.component, self.version, self.name
        )
    }
}

/// Snapshot description of a single table column derived by replaying migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSnapshot {
    /// Column name.
    pub name: String,
    /// Abstract cross-dialect column type.
    pub col_type: ColumnType,
    /// Whether this column is a single-column primary key.
    pub primary_key: bool,
    /// Whether this column forbids `NULL`.
    pub not_null: bool,
    /// Whether this column has a single-column `UNIQUE` constraint.
    pub unique: bool,
    /// Foreign-key target `(table, column, on_delete)`, if any.
    pub references: Option<(String, String, OnDelete)>,
}

/// Snapshot description of a single table derived by replaying migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSnapshot {
    /// Table name.
    pub name: String,
    /// Ordered columns currently present in the table.
    pub columns: Vec<ColumnSnapshot>,
    /// Composite primary key columns (empty when using a single-column primary key).
    pub composite_pk: Vec<String>,
    /// Composite unique constraints.
    pub unique_constraints: Vec<Vec<String>>,
}

/// Snapshot description of a secondary index derived by replaying migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSnapshot {
    /// Index name.
    pub name: String,
    /// Target table name.
    pub table: String,
    /// Indexed columns in order.
    pub columns: Vec<String>,
    /// Whether the index enforces uniqueness.
    pub unique: bool,
}

/// Lightweight Entity Framework-style `ModelSnapshot` computed directly from pure-Rust
/// [`MigrationSpec`]s without needing a live database connection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SchemaSnapshot {
    tables: BTreeMap<String, TableSnapshot>,
    indexes: BTreeMap<String, IndexSnapshot>,
}

impl SchemaSnapshot {
    /// Replays `specs` in order to produce the exact current table and index schema.
    pub fn from_migrations(specs: &[MigrationSpec]) -> Result<Self, CoreError> {
        let mut snapshot = Self::default();
        for spec in specs {
            let mut builder = MigrationBuilder::new();
            (spec.up)(&mut builder);
            for op in builder.ops {
                snapshot.apply_op(op)?;
            }
        }
        Ok(snapshot)
    }

    /// Returns all active tables keyed by table name.
    pub const fn tables(&self) -> &BTreeMap<String, TableSnapshot> {
        &self.tables
    }

    /// Returns all active secondary indexes keyed by index name.
    pub const fn indexes(&self) -> &BTreeMap<String, IndexSnapshot> {
        &self.indexes
    }

    fn apply_create_table(&mut self, name: String, table: TableBuilder) -> Result<(), CoreError> {
        validate_identifier(&name)?;
        let mut columns = Vec::with_capacity(table.columns.len());
        for col in table.columns {
            validate_identifier(&col.name)?;
            let fk = match col.references {
                Some(r) => {
                    validate_identifier(&r.table)?;
                    validate_identifier(&r.column)?;
                    Some((r.table, r.column, r.on_delete))
                }
                None => None,
            };
            columns.push(ColumnSnapshot {
                name: col.name,
                col_type: col.col_type,
                primary_key: col.primary_key,
                not_null: col.not_null,
                unique: col.unique,
                references: fk,
            });
        }
        self.tables.insert(
            name.clone(),
            TableSnapshot {
                name,
                columns,
                composite_pk: table.composite_pk,
                unique_constraints: table.unique_constraints,
            },
        );
        Ok(())
    }

    fn apply_op(&mut self, op: MigrationOp) -> Result<(), CoreError> {
        match op {
            MigrationOp::CreateTable { name, table } => self.apply_create_table(name, table)?,
            MigrationOp::DropTable { name } => {
                validate_identifier(&name)?;
                self.tables.remove(&name);
                self.indexes.retain(|_, idx| idx.table != name);
            }
            MigrationOp::RenameTable { from, to } => {
                validate_identifier(&from)?;
                validate_identifier(&to)?;
                if let Some(mut tbl) = self.tables.remove(&from) {
                    tbl.name.clone_from(&to);
                    self.tables.insert(to.clone(), tbl);
                }
                for idx in self.indexes.values_mut() {
                    if idx.table == from {
                        idx.table.clone_from(&to);
                    }
                }
            }
            MigrationOp::AddColumn { table, column } => {
                validate_identifier(&table)?;
                validate_identifier(&column.name)?;
                if let Some(tbl) = self.tables.get_mut(&table) {
                    let fk = column.references.map(|r| (r.table, r.column, r.on_delete));
                    tbl.columns.push(ColumnSnapshot {
                        name: column.name,
                        col_type: column.col_type,
                        primary_key: column.primary_key,
                        not_null: column.not_null,
                        unique: column.unique,
                        references: fk,
                    });
                }
            }
            MigrationOp::DropColumn { table, column } => {
                validate_identifier(&table)?;
                validate_identifier(&column)?;
                if let Some(tbl) = self.tables.get_mut(&table) {
                    tbl.columns.retain(|c| c.name != column);
                }
            }
            MigrationOp::RenameColumn { table, from, to } => {
                validate_identifier(&table)?;
                validate_identifier(&from)?;
                validate_identifier(&to)?;
                if let Some(tbl) = self.tables.get_mut(&table) {
                    for col in &mut tbl.columns {
                        if col.name == from {
                            col.name.clone_from(&to);
                        }
                    }
                }
                for idx in self.indexes.values_mut() {
                    if idx.table == table {
                        for c in &mut idx.columns {
                            if *c == from {
                                c.clone_from(&to);
                            }
                        }
                    }
                }
            }
            MigrationOp::CreateIndex {
                name,
                table,
                columns,
                unique,
            } => {
                validate_identifier(&name)?;
                validate_identifier(&table)?;
                for c in &columns {
                    validate_identifier(c)?;
                }
                self.indexes.insert(
                    name.clone(),
                    IndexSnapshot {
                        name,
                        table,
                        columns,
                        unique,
                    },
                );
            }
            MigrationOp::DropIndex { name } => {
                validate_identifier(&name)?;
                self.indexes.remove(&name);
            }
        }
        Ok(())
    }
}

impl fmt::Display for SchemaSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for tbl in self.tables.values() {
            writeln!(f, "TABLE {}", tbl.name)?;
            for col in &tbl.columns {
                let nullability = if col.not_null { "NOT NULL" } else { "NULL" };
                let pk = if col.primary_key { " PK" } else { "" };
                write!(f, "  - {}: {:?} {nullability}{pk}", col.name, col.col_type)?;
                if let Some((ref_t, ref_c, on_del)) = &col.references {
                    write!(f, " -> {ref_t}({ref_c}) [{}]", on_del.render())?;
                }
                writeln!(f)?;
            }
            if !tbl.composite_pk.is_empty() {
                writeln!(f, "  PRIMARY KEY ({})", tbl.composite_pk.join(", "))?;
            }
            for uniq in &tbl.unique_constraints {
                writeln!(f, "  UNIQUE ({})", uniq.join(", "))?;
            }
        }
        for idx in self.indexes.values() {
            let kind = if idx.unique { "UNIQUE INDEX" } else { "INDEX" };
            writeln!(
                f,
                "{kind} {} ON {} ({})",
                idx.name,
                idx.table,
                idx.columns.join(", ")
            )?;
        }
        Ok(())
    }
}

/// Validates a SQL identifier (`[A-Za-z_][A-Za-z0-9_]*`, max 63 chars) to prevent malformed or
/// injectable DDL output.
pub fn validate_identifier(ident: &str) -> Result<(), CoreError> {
    if ident.is_empty() || ident.len() > MAX_IDENTIFIER_LEN {
        return Err(CoreError::InvalidIdentifier(ident.to_owned()));
    }
    let bytes = ident.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(CoreError::InvalidIdentifier(ident.to_owned()));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CoreError::InvalidIdentifier(ident.to_owned()));
    }
    Ok(())
}

/// Returns the canonical DDL that creates the shared component-namespaced `_cantus_migrations` table.
pub const fn migration_history_table_sql(dialect: SqlDialect) -> &'static str {
    match dialect {
        SqlDialect::Sqlite => {
            "CREATE TABLE IF NOT EXISTS _cantus_migrations (
                component TEXT NOT NULL,
                version   INTEGER NOT NULL,
                name      TEXT NOT NULL,
                checksum  BLOB NOT NULL,
                PRIMARY KEY (component, version)
            );"
        }
        SqlDialect::Postgres => {
            "CREATE TABLE IF NOT EXISTS _cantus_migrations (
                component TEXT NOT NULL,
                version   INTEGER NOT NULL,
                name      TEXT NOT NULL,
                checksum  BYTEA NOT NULL,
                PRIMARY KEY (component, version)
            );"
        }
    }
}

fn validate_column_list(cols: &[String]) -> Result<String, CoreError> {
    if cols.is_empty() {
        return Err(CoreError::InvalidIdentifier(String::new()));
    }
    for col in cols {
        validate_identifier(col)?;
    }
    Ok(cols.join(", "))
}

fn render_op(op: &MigrationOp, dialect: SqlDialect) -> Result<String, CoreError> {
    match op {
        MigrationOp::CreateTable { name, table } => {
            validate_identifier(name)?;
            let mut defs =
                Vec::with_capacity(table.columns.len() + table.unique_constraints.len() + 1);
            for col in &table.columns {
                defs.push(format!("    {}", col.render(dialect)?));
            }
            if !table.composite_pk.is_empty() {
                let cols = validate_column_list(&table.composite_pk)?;
                defs.push(format!("    PRIMARY KEY ({cols})"));
            }
            for uniq in &table.unique_constraints {
                let cols = validate_column_list(uniq)?;
                defs.push(format!("    UNIQUE ({cols})"));
            }
            Ok(format!(
                "CREATE TABLE IF NOT EXISTS {name} (\n{}\n)",
                defs.join(",\n")
            ))
        }
        MigrationOp::DropTable { name } => {
            validate_identifier(name)?;
            Ok(format!("DROP TABLE IF EXISTS {name}"))
        }
        MigrationOp::RenameTable { from, to } => {
            validate_identifier(from)?;
            validate_identifier(to)?;
            Ok(format!("ALTER TABLE {from} RENAME TO {to}"))
        }
        MigrationOp::AddColumn { table, column } => {
            validate_identifier(table)?;
            Ok(format!(
                "ALTER TABLE {table} ADD COLUMN {}",
                column.render(dialect)?
            ))
        }
        MigrationOp::DropColumn { table, column } => {
            validate_identifier(table)?;
            validate_identifier(column)?;
            Ok(format!("ALTER TABLE {table} DROP COLUMN {column}"))
        }
        MigrationOp::RenameColumn { table, from, to } => {
            validate_identifier(table)?;
            validate_identifier(from)?;
            validate_identifier(to)?;
            Ok(format!("ALTER TABLE {table} RENAME COLUMN {from} TO {to}"))
        }
        MigrationOp::CreateIndex {
            name,
            table,
            columns,
            unique,
        } => {
            validate_identifier(name)?;
            validate_identifier(table)?;
            let cols = validate_column_list(columns)?;
            let uniq = if *unique { "UNIQUE " } else { "" };
            Ok(format!(
                "CREATE {uniq}INDEX IF NOT EXISTS {name} ON {table} ({cols})"
            ))
        }
        MigrationOp::DropIndex { name } => {
            validate_identifier(name)?;
            Ok(format!("DROP INDEX IF EXISTS {name}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_up(m: &mut MigrationBuilder) {
        m.create_table("app_tasks", |t| {
            t.blob("task_id").primary_key();
            t.text("title").not_null();
            t.bool("completed").not_null().default_bool(false);
            t.int64("updated_at_ms").not_null();
        });
        m.create_index("idx_app_tasks_updated", "app_tasks", &["updated_at_ms"]);
    }

    #[test]
    fn renders_sqlite_and_postgres_dialects() -> Result<(), CoreError> {
        let spec = MigrationSpec {
            version: 1,
            name: "m0001_tasks",
            up: sample_up,
            down: Some(|m| {
                m.drop_index("idx_app_tasks_updated");
                m.drop_table("app_tasks");
            }),
        };

        let sqlite = spec.render_up(SqlDialect::Sqlite)?;
        assert!(sqlite.contains("task_id BLOB PRIMARY KEY NOT NULL"));
        assert!(sqlite.contains("completed INTEGER NOT NULL DEFAULT 0"));
        assert!(sqlite.contains("updated_at_ms INTEGER NOT NULL"));

        let postgres = spec.render_up(SqlDialect::Postgres)?;
        assert!(postgres.contains("task_id BYTEA PRIMARY KEY NOT NULL"));
        assert!(postgres.contains("completed BOOLEAN NOT NULL DEFAULT FALSE"));
        assert!(postgres.contains("updated_at_ms BIGINT NOT NULL"));

        let down = spec.render_down(SqlDialect::Sqlite)?;
        assert!(down.is_some_and(|s| s.contains("DROP TABLE IF EXISTS app_tasks")));
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_injectable_identifiers() {
        let mut m = MigrationBuilder::new();
        m.drop_table("users; DROP TABLE secrets");
        assert!(matches!(
            m.render(SqlDialect::Sqlite),
            Err(CoreError::InvalidIdentifier(_))
        ));
    }

    #[test]
    fn schema_snapshot_replays_multi_step_schema_evolution() -> Result<(), CoreError> {
        const SPECS: &[MigrationSpec] = &[
            MigrationSpec {
                version: 1,
                name: "m0001_init",
                up: sample_up,
                down: None,
            },
            MigrationSpec {
                version: 2,
                name: "m0002_evolve",
                up: |m| {
                    m.add_column("app_tasks", "trashed_at_hlc", ColumnType::Blob, |c| {
                        c.nullable();
                    });
                    m.rename_column("app_tasks", "title", "summary");
                    m.drop_column("app_tasks", "completed");
                    m.rename_table("app_tasks", "todo_tasks");
                },
                down: None,
            },
        ];

        let snap = SchemaSnapshot::from_migrations(SPECS)?;
        assert!(!snap.tables().contains_key("app_tasks"));
        let tbl = snap
            .tables()
            .get("todo_tasks")
            .ok_or_else(|| CoreError::InvalidIdentifier("todo_tasks".to_owned()))?;
        let col_names: Vec<&str> = tbl.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            col_names,
            vec!["task_id", "summary", "updated_at_ms", "trashed_at_hlc"]
        );

        let idx = snap
            .indexes()
            .get("idx_app_tasks_updated")
            .ok_or_else(|| CoreError::InvalidIdentifier("idx_app_tasks_updated".to_owned()))?;
        assert_eq!(idx.table, "todo_tasks");

        let rendered = snap.to_string();
        assert!(rendered.contains("TABLE todo_tasks"));
        assert!(rendered.contains("trashed_at_hlc: Blob NULL"));
        Ok(())
    }
}
