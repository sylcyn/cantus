//! Typed entity mapping (`CantusEntity`), `FieldValue` conversions, and the zero-dependency
//! [`cantus_entity!`](crate::cantus_entity!) declarative macro for strongly-typed collection ergonomics.

use cantus_tonic::{DeviceId, GroupId, OctaveId, OpusId, RecordId, UserId};

use crate::domain::record::{ConflictPolicy, FieldConflict, FieldValue, RecordState};
use crate::domain::text_crdt::TextCrdt;
use crate::error::CadenceError;

/// Converts a Rust value into a canonical CRDT [`FieldValue`].
pub trait IntoFieldValue {
    /// Converts `self` into a [`FieldValue`].
    fn into_field_value(self) -> FieldValue;
}

impl IntoFieldValue for FieldValue {
    fn into_field_value(self) -> FieldValue {
        self
    }
}

impl IntoFieldValue for bool {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bool(self)
    }
}

impl IntoFieldValue for i64 {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Int64(self)
    }
}

impl IntoFieldValue for i32 {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Int64(i64::from(self))
    }
}

impl IntoFieldValue for u32 {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Int64(i64::from(self))
    }
}

impl IntoFieldValue for u64 {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Int64(self.min(i64::MAX.cast_unsigned()).cast_signed())
    }
}

impl IntoFieldValue for f64 {
    fn into_field_value(self) -> FieldValue {
        FieldValue::from_f64(self)
    }
}

impl IntoFieldValue for Vec<String> {
    fn into_field_value(self) -> FieldValue {
        FieldValue::TextList(self)
    }
}

impl IntoFieldValue for RecordId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for UserId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for GroupId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for OpusId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for OctaveId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for DeviceId {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.as_bytes().to_vec())
    }
}

impl IntoFieldValue for String {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Text(self)
    }
}

impl IntoFieldValue for &str {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Text(self.to_owned())
    }
}

impl IntoFieldValue for Vec<u8> {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self)
    }
}

impl IntoFieldValue for &[u8] {
    fn into_field_value(self) -> FieldValue {
        FieldValue::Bytes(self.to_vec())
    }
}

impl<T: IntoFieldValue> IntoFieldValue for Option<T> {
    fn into_field_value(self) -> FieldValue {
        match self {
            Some(v) => v.into_field_value(),
            None => FieldValue::Null,
        }
    }
}

/// Extracts a strongly-typed Rust value from a [`FieldValue`] inside a decrypted [`RecordState`].
pub trait FromFieldValue: Sized {
    /// Converts a stored [`FieldValue`] into `Self`.
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError>;

    /// Value returned when a field is absent from `RecordState::fields` (defaults to
    /// [`CadenceError::MissingField`], overridden by `Option<T>` to return `Ok(None)`).
    fn from_missing_field(field: &str) -> Result<Self, CadenceError> {
        Err(CadenceError::MissingField(field.to_owned()))
    }
}

impl FromFieldValue for FieldValue {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(val.clone())
    }
}

impl FromFieldValue for bool {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Bool(b) => Ok(*b),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for i64 {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Int64(v) => Ok(*v),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for i32 {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Int64(v) => Self::try_from(*v).map_err(|_| CadenceError::FieldTypeMismatch),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for u64 {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Int64(v) if *v >= 0 => Ok(v.cast_unsigned()),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for f64 {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        val.as_f64().ok_or(CadenceError::FieldTypeMismatch)
    }
}

impl FromFieldValue for Vec<String> {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::TextList(items) => Ok(items.clone()),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

fn bytes_to_id16(val: &FieldValue) -> Result<[u8; 16], CadenceError> {
    match val {
        FieldValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| CadenceError::FieldTypeMismatch),
        _ => Err(CadenceError::FieldTypeMismatch),
    }
}

impl FromFieldValue for RecordId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for UserId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for GroupId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for OpusId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for OctaveId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for DeviceId {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        Ok(Self::from_bytes(bytes_to_id16(val)?))
    }
}

impl FromFieldValue for u32 {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Int64(v) => Self::try_from(*v).map_err(|_| CadenceError::FieldTypeMismatch),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for String {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Text(s) => Ok(s.clone()),
            FieldValue::CollaborativeText(crdt) => Ok(crdt.render_string()),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for Vec<u8> {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Bytes(b) => Ok(b.clone()),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl FromFieldValue for TextCrdt {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::CollaborativeText(crdt) => Ok(crdt.clone()),
            _ => Err(CadenceError::FieldTypeMismatch),
        }
    }
}

impl<T: FromFieldValue> FromFieldValue for Option<T> {
    fn from_field_value(val: &FieldValue) -> Result<Self, CadenceError> {
        match val {
            FieldValue::Null => Ok(None),
            other => Ok(Some(T::from_field_value(other)?)),
        }
    }

    fn from_missing_field(_field: &str) -> Result<Self, CadenceError> {
        Ok(None)
    }
}

/// Single desired field state declared by a [`CantusEntity`] during `save` / `UnitOfWork`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityFieldWrite {
    /// Scalar field write with explicit conflict resolution policy.
    Scalar {
        /// Field name inside the record.
        field: String,
        /// Target field value.
        value: FieldValue,
        /// Per-field conflict resolution policy.
        policy: ConflictPolicy,
    },
    /// Collaborative RGA text field synced against an entity's UTF-8 string value.
    CollaborativeText {
        /// Field name inside the record.
        field: String,
        /// Desired full visible text (diffed against existing `TextCrdt` so untouched fields emit 0 ops).
        text: String,
    },
}

/// Collector passed to [`CantusEntity::write_fields`] to emit typed field state for dirty-diffing.
#[derive(Debug, Default)]
pub struct EntityWriter {
    writes: Vec<EntityFieldWrite>,
}

impl EntityWriter {
    /// Creates an empty `EntityWriter`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps a scalar field using default [`ConflictPolicy::LastWriteWins`].
    pub fn set(&mut self, field: &str, value: impl IntoFieldValue) {
        self.set_with_policy(field, value, ConflictPolicy::LastWriteWins);
    }

    /// Maps a scalar field with an explicit [`ConflictPolicy`] (e.g., `PreserveConflicts`).
    pub fn set_with_policy(
        &mut self,
        field: &str,
        value: impl IntoFieldValue,
        policy: ConflictPolicy,
    ) {
        self.writes.push(EntityFieldWrite::Scalar {
            field: field.to_owned(),
            value: value.into_field_value(),
            policy,
        });
    }

    /// Maps a free-form collaborative `TextCrdt` field from its visible string contents.
    pub fn set_collab(&mut self, field: &str, text: &str) {
        self.writes.push(EntityFieldWrite::CollaborativeText {
            field: field.to_owned(),
            text: text.to_owned(),
        });
    }

    /// Map writes before the unit of work compares physical baselines.
    pub fn map_fields(&mut self, schema: &crate::EntitySchema) -> Result<(), crate::SchemaError> {
        for write in &mut self.writes {
            let field = match write {
                EntityFieldWrite::Scalar { field, .. }
                | EntityFieldWrite::CollaborativeText { field, .. } => field,
            };
            *field = schema.resolve(field)?.to_owned();
        }
        Ok(())
    }

    /// Consumes the writer and returns all declared field writes.
    pub fn into_writes(self) -> Vec<EntityFieldWrite> {
        self.writes
    }
}

/// Read-only typed view over a decrypted [`RecordState`] passed to [`CantusEntity::from_record`].
pub struct EntityReader<'a> {
    record: &'a RecordState,
    schema: Option<&'a crate::EntitySchema>,
}

impl<'a> EntityReader<'a> {
    /// Wraps a decrypted [`RecordState`] for typed field extraction.
    pub const fn new(record: &'a RecordState) -> Self {
        Self {
            record,
            schema: None,
        }
    }

    /// Read a physical record through a local descriptor.
    pub const fn mapped(record: &'a RecordState, schema: Option<&'a crate::EntitySchema>) -> Self {
        Self { record, schema }
    }

    /// Resolve absence without conflating an explicit null with the default.
    pub fn value(&self, field: &str) -> Option<&'a FieldValue> {
        let name = self.schema.map_or(field, |s| s.stored(field));
        self.record
            .fields
            .get(name)
            .map(|c| &c.value)
            .or_else(|| self.schema?.fallback(field))
    }

    fn failure(&self, field: &str, err: CadenceError) -> CadenceError {
        let Some(schema) = self.schema else {
            return err;
        };
        let issue = match self.value(field) {
            None => crate::SchemaIssue::Missing,
            Some(FieldValue::Null) => crate::SchemaIssue::Null,
            _ => crate::SchemaIssue::UnsupportedConversion,
        };
        CadenceError::Schema(schema.error(field, issue))
    }

    /// Returns the underlying record's [`RecordId`].
    pub const fn record_id(&self) -> RecordId {
        self.record.record_id
    }

    /// Returns direct read-only access to the underlying [`RecordState`].
    pub const fn record(&self) -> &'a RecordState {
        self.record
    }

    /// Extracts a typed field value (returns `Ok(None)` automatically when `T = Option<_>` and absent,
    /// or [`CadenceError::MissingField`] naming the absent required field).
    pub fn get<T: FromFieldValue>(&self, field: &str) -> Result<T, CadenceError> {
        match self.value(field) {
            Some(value) => T::from_field_value(value),
            None => T::from_missing_field(field),
        }
        .map_err(|e| self.failure(field, e))
    }

    /// Extracts a typed field value or falls back to `fallback` on absence. Only unmapped reads also fall back on `Null`.
    pub fn get_or<T: FromFieldValue>(&self, field: &str, fallback: T) -> Result<T, CadenceError> {
        match self.value(field) {
            Some(value) if !matches!(value, FieldValue::Null) || self.schema.is_some() => {
                self.get(field)
            }
            _ => Ok(fallback),
        }
    }

    /// Extracts a typed field value or falls back to `T::default()` on absence. Only unmapped reads also fall back on `Null`.
    pub fn get_or_default<T: FromFieldValue + Default>(
        &self,
        field: &str,
    ) -> Result<T, CadenceError> {
        match self.value(field) {
            Some(value) if !matches!(value, FieldValue::Null) || self.schema.is_some() => {
                self.get(field)
            }
            _ => Ok(T::default()),
        }
    }

    /// Extracts the visible string of a collaborative `TextCrdt` field (empty string if absent).
    pub fn get_collab_text(&self, field: &str) -> Result<String, CadenceError> {
        match self.value(field) {
            Some(value) => match value {
                FieldValue::CollaborativeText(crdt) => Ok(crdt.render_string()),
                FieldValue::Text(s) => Ok(s.clone()),
                _ => Err(self.failure(field, CadenceError::FieldTypeMismatch)),
            },
            None => Ok(String::new()),
        }
    }

    /// Extracts the full collaborative [`TextCrdt`] (preserving cursor anchors; empty CRDT if absent).
    pub fn get_collab_crdt(&self, field: &str) -> Result<TextCrdt, CadenceError> {
        match self.value(field) {
            Some(_) => self.get(field),
            None => Ok(TextCrdt::new()),
        }
    }

    /// Returns any unresolved concurrent sibling conflicts preserved on `field`.
    pub fn conflicts(&self, field: &str) -> &[FieldConflict] {
        self.record
            .fields
            .get(self.schema.map_or(field, |s| s.stored(field)))
            .map_or(&[], |cell| cell.conflicts.as_slice())
    }
}

/// Strongly-typed domain entity mapped cleanly onto encrypted `Cadence` CRDT records.
///
/// Implement manually or via the [`cantus_entity!`](crate::cantus_entity!) macro.
pub trait CantusEntity: Sized {
    /// Metadata for optional registered schemas. Manual identity mappings need none.
    fn field_spec(_name: &str) -> Option<crate::FieldSpec> {
        None
    }

    /// Logical collection name inside `Cadence` (e.g., `"todos"`, `"contacts"`).
    const COLLECTION: &'static str;

    /// Returns this entity's unique [`RecordId`].
    fn record_id(&self) -> RecordId;

    /// Declares all mapped fields on `writer`. `CadenceEngine` diffs these against any stored
    /// snapshot so unchanged fields emit zero CRDT operations.
    fn write_fields(&self, writer: &mut EntityWriter);

    /// Hydrates a typed entity instance from a decrypted [`RecordState`].
    fn from_record(reader: &EntityReader<'_>) -> Result<Self, CadenceError>;
}

/// Zero-dependency declarative macro implementing [`CantusEntity`] for a Rust struct.
///
/// Supports standard LWW fields, `[preserve_conflicts]` fields, `[default]` / `[default = expr]`
/// schema-evolution fallbacks, `[preserve_conflicts, default]` / `[preserve_conflicts, default = expr]`,
/// `[collab]` UTF-8 strings backed by `TextCrdt`, and `[collab_crdt]` raw [`TextCrdt`] fields.
///
/// # Example
/// ```
/// use cantus_cadence::{RecordId, cantus_entity};
///
/// struct TodoItem {
///     id: RecordId,
///     title: String,
///     done: bool,
///     priority: i64,
///     due_ms: Option<i64>,
///     status: String,
///     notes: String,
/// }
///
/// cantus_entity! {
///     TodoItem, collection = "todos", id = id {
///         title: String,
///         done: bool [default],
///         priority: i64 [default = 1],
///         due_ms: Option<i64>,
///         status: String [preserve_conflicts],
///         notes: String [collab],
///     }
/// }
/// ```
#[macro_export]
macro_rules! cantus_entity {
    (
        $ty:ty, collection = $col:expr, id = $id_field:ident {
            $( $field:ident : $ftype:ty $( [ $($attr:tt)+ ] )? ),* $(,)?
        }
    ) => {
        impl $crate::CantusEntity for $ty {
            const COLLECTION: &'static str = $col;

            // Full paths: callers often define their own `Result` alias.
            fn field_spec(name: &str) -> ::core::option::Option<$crate::FieldSpec> {
                match name {
                    $( stringify!($field) => Some($crate::FieldSpec::of::<$ftype>(
                        matches!(stringify!($($($attr)+)?),"collab"|"collab_crdt")
                    )), )*
                    _=>None
                }
            }

            fn record_id(&self) -> $crate::RecordId {
                self.$id_field
            }

            fn write_fields(&self, writer: &mut $crate::EntityWriter) {
                $(
                    $crate::__cantus_entity_write_field!(writer, self.$field, stringify!($field) $(, $($attr)+)?);
                )*
            }

            fn from_record(
                reader: &$crate::EntityReader<'_>,
            ) -> ::core::result::Result<Self, $crate::CadenceError> {
                Ok(Self {
                    $id_field: reader.record_id(),
                    $(
                        $field: $crate::__cantus_entity_read_field!(reader, $ftype, stringify!($field) $(, $($attr)+)?),
                    )*
                })
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cantus_entity_write_field {
    ($writer:expr, $val:expr, $name:expr) => {
        $writer.set($name, $val.clone());
    };
    ($writer:expr, $val:expr, $name:expr, default) => {
        $writer.set($name, $val.clone());
    };
    ($writer:expr, $val:expr, $name:expr, default = $_default:expr) => {
        $writer.set($name, $val.clone());
    };
    ($writer:expr, $val:expr, $name:expr, preserve_conflicts) => {
        $writer.set_with_policy(
            $name,
            $val.clone(),
            $crate::ConflictPolicy::PreserveConflicts,
        );
    };
    ($writer:expr, $val:expr, $name:expr, preserve_conflicts, default) => {
        $writer.set_with_policy(
            $name,
            $val.clone(),
            $crate::ConflictPolicy::PreserveConflicts,
        );
    };
    ($writer:expr, $val:expr, $name:expr, preserve_conflicts, default = $_default:expr) => {
        $writer.set_with_policy(
            $name,
            $val.clone(),
            $crate::ConflictPolicy::PreserveConflicts,
        );
    };
    ($writer:expr, $val:expr, $name:expr, collab) => {
        $writer.set_collab($name, &$val);
    };
    ($writer:expr, $val:expr, $name:expr, collab_crdt) => {
        $writer.set_collab($name, &$val.render_string());
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __cantus_entity_read_field {
    ($reader:expr, $ftype:ty, $name:expr) => {
        $reader.get::<$ftype>($name)?
    };
    ($reader:expr, $ftype:ty, $name:expr, default) => {
        $reader.get_or_default::<$ftype>($name)?
    };
    ($reader:expr, $ftype:ty, $name:expr, default = $default:expr) => {
        $reader.get_or::<$ftype>($name, $default)?
    };
    ($reader:expr, $ftype:ty, $name:expr, preserve_conflicts) => {
        $reader.get::<$ftype>($name)?
    };
    ($reader:expr, $ftype:ty, $name:expr, preserve_conflicts, default) => {
        $reader.get_or_default::<$ftype>($name)?
    };
    ($reader:expr, $ftype:ty, $name:expr, preserve_conflicts, default = $default:expr) => {
        $reader.get_or::<$ftype>($name, $default)?
    };
    ($reader:expr, $ftype:ty, $name:expr, collab) => {
        $reader.get_collab_text($name)?
    };
    ($reader:expr, $ftype:ty, $name:expr, collab_crdt) => {
        $reader.get_collab_crdt($name)?
    };
}
