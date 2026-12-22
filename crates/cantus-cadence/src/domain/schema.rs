//! Application-local, lossless field descriptors. No storage migration is implied.
use crate::{CantusEntity, FieldValue, FromFieldValue, IntoFieldValue};
use std::{
    any::type_name,
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
};

/// Failure category. No field values are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaIssue {
    /// Duplicate, reserved or ambiguous mapping.
    Ambiguous,
    /// Unknown logical field.
    UnknownField,
    /// The declared type does not support the requested mapping or value.
    UnsupportedConversion,
    /// A required field is absent.
    Missing,
    /// The stored value is explicitly null for a required field.
    Null,
    /// This collection already has a descriptor or belongs to a different entity.
    EntityMismatch,
}

/// Redacted mapping error with the logical field and entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// Rust entity type.
    pub entity: &'static str,
    /// Logical field or collection for registration errors.
    pub field: String,
    /// Cause.
    pub issue: SchemaIssue,
}
impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}, {:?}", self.entity, self.field, self.issue)
    }
}
impl std::error::Error for SchemaError {}

/// Field metadata supplied by `cantus_entity!` or a manual implementation.
pub struct FieldSpec {
    accepts: fn(&FieldValue) -> bool,
    optional: bool,
    collaborative: bool,
}
impl FieldSpec {
    /// Describe a scalar or collaborative field using its existing reader.
    pub fn of<T: FromFieldValue>(collaborative: bool) -> Self {
        Self {
            accepts: |v| T::from_field_value(v).is_ok(),
            optional: T::from_missing_field("").is_ok(),
            collaborative,
        }
    }
}

#[derive(Clone)]
struct Mapping {
    logical: String,
    stored: String,
    optional: bool,
    default: Option<FieldValue>,
}

/// Immutable mapping for one entity type and collection.
#[derive(Clone)]
pub struct EntitySchema {
    entity: &'static str,
    collection: &'static str,
    revision: u32,
    fields: BTreeMap<String, Mapping>,
    spec: fn(&str) -> Option<FieldSpec>,
}

/// Builder for local field names, defaults and optionality.
#[must_use]
pub struct SchemaBuilder<T> {
    revision: u32,
    fields: Vec<Mapping>,
    alias_set: bool,
    invalid: Option<String>,
    marker: PhantomData<fn() -> T>,
}

impl EntitySchema {
    /// Start a descriptor. Revisions are application metadata only.
    pub fn for_type<T: CantusEntity>(revision: u32) -> SchemaBuilder<T> {
        SchemaBuilder {
            revision,
            fields: vec![],
            alias_set: false,
            invalid: None,
            marker: PhantomData,
        }
    }
    /// Underlying collection.
    pub const fn collection(&self) -> &'static str {
        self.collection
    }
    /// Local descriptor revision.
    pub const fn revision(&self) -> u32 {
        self.revision
    }
    /// Reject a second type using this registration.
    pub fn check<T: CantusEntity>(&self) -> Result<(), SchemaError> {
        if self.entity != type_name::<T>() {
            return Err(self.error(self.collection, SchemaIssue::EntityMismatch));
        }
        Ok(())
    }
    /// Report a field error without its contents.
    pub fn error(&self, field: &str, issue: SchemaIssue) -> SchemaError {
        SchemaError {
            entity: self.entity,
            field: field.into(),
            issue,
        }
    }
    /// Translate a logical name. Unlisted fields keep their names.
    pub fn stored<'a>(&'a self, field: &'a str) -> &'a str {
        self.fields.get(field).map_or(field, |m| m.stored.as_str())
    }
    /// Translate a stored change back to its policy name.
    pub fn logical<'a>(&'a self, stored: &'a str) -> &'a str {
        self.fields
            .values()
            .find(|m| m.stored == stored)
            .map_or(stored, |m| m.logical.as_str())
    }
    /// Read fallback for absence only.
    pub fn fallback(&self, field: &str) -> Option<&FieldValue> {
        self.fields.get(field)?.default.as_ref()
    }
    /// Resolve a typed query or index field. Physical aliases cannot bypass mapping.
    pub fn resolve<'a>(&'a self, field: &'a str) -> Result<&'a str, SchemaError> {
        if (self.spec)(field).is_none() {
            return Err(self.error(field, SchemaIssue::UnknownField));
        }
        Ok(self.stored(field))
    }
    /// Validate a scalar write before it enters storage.
    pub fn resolve_scalar<'a>(
        &'a self,
        field: &'a str,
        value: &FieldValue,
    ) -> Result<&'a str, SchemaError> {
        let spec =
            (self.spec)(field).ok_or_else(|| self.error(field, SchemaIssue::UnknownField))?;
        if spec.collaborative
            || matches!(value, FieldValue::CollaborativeText(_))
            || !(spec.accepts)(value)
        {
            let issue = if matches!(value, FieldValue::Null) {
                SchemaIssue::Null
            } else {
                SchemaIssue::UnsupportedConversion
            };
            return Err(self.error(field, issue));
        }
        Ok(self.stored(field))
    }
    pub(crate) fn extend_baseline(&self, baseline: &mut BTreeMap<String, FieldValue>) {
        for m in self.fields.values() {
            if let Some(value) = m
                .default
                .as_ref()
                .or_else(|| m.optional.then_some(&FieldValue::Null))
            {
                baseline
                    .entry(m.stored.clone())
                    .or_insert_with(|| value.clone());
            }
        }
    }
}

impl<T: CantusEntity> SchemaBuilder<T> {
    /// Declare a logical field.
    pub fn field(mut self, name: &str) -> Self {
        self.alias_set = false;
        self.fields.push(Mapping {
            logical: name.into(),
            stored: name.into(),
            optional: false,
            default: None,
        });
        self
    }
    /// Declare an optional field backed by `Option<T>`.
    pub fn optional(self, name: &str) -> Self {
        let mut this = self.field(name);
        if let Some(field) = this.fields.last_mut() {
            field.optional = true;
        }
        this
    }
    /// Keep reading and writing the same physical name.
    pub fn stored_as(mut self, name: &str) -> Self {
        match self.fields.last_mut() {
            Some(field) if !self.alias_set => {
                self.alias_set = true;
                field.stored = name.into();
            }
            _ => self.invalid = Some(name.into()),
        }
        self
    }
    /// Supply a virtual default for absent fields only.
    pub fn default_if_missing(mut self, value: impl IntoFieldValue) -> Self {
        match self.fields.last_mut() {
            Some(field) if field.default.is_none() => {
                field.default = Some(value.into_field_value());
            }
            _ => {
                self.invalid = Some(
                    self.fields
                        .last()
                        .map_or(T::COLLECTION, |m| &m.logical)
                        .into(),
                );
            }
        }
        self
    }
    /// Validate the complete descriptor, including implicit identity fields.
    pub fn finish(self) -> Result<EntitySchema, SchemaError> {
        let mut schema = EntitySchema {
            entity: type_name::<T>(),
            collection: T::COLLECTION,
            revision: self.revision,
            fields: BTreeMap::new(),
            spec: T::field_spec,
        };
        if let Some(name) = self.invalid {
            return Err(schema.error(&name, SchemaIssue::Ambiguous));
        }
        let mut used = BTreeSet::new();
        for mut m in self.fields {
            if m.logical.trim().is_empty()
                || m.stored.trim().is_empty()
                || schema.fields.contains_key(&m.logical)
                || !used.insert(m.stored.clone())
                || (m.stored != m.logical
                    && (m.stored == "owner" || T::field_spec(&m.stored).is_some()))
            {
                return Err(schema.error(&m.logical, SchemaIssue::Ambiguous));
            }
            let spec = T::field_spec(&m.logical)
                .ok_or_else(|| schema.error(&m.logical, SchemaIssue::UnknownField))?;
            if (m.optional && !spec.optional)
                || m.default.as_ref().is_some_and(|v| {
                    m.logical == "owner"
                        || spec.collaborative
                        || !(spec.accepts)(v)
                        || matches!(v, FieldValue::Null | FieldValue::CollaborativeText(_))
                })
            {
                return Err(schema.error(&m.logical, SchemaIssue::UnsupportedConversion));
            }
            m.optional = spec.optional;
            schema.fields.insert(m.logical.clone(), m);
        }
        Ok(schema)
    }
}
