//! Shared query-filter conventions (Entity Framework-style global soft-delete filtering).

use crate::error::CoreError;
use crate::migration::validate_identifier;

/// Global soft-delete visibility filter shared across `cantus-cadence` and application queries.
///
/// Defaults to [`Self::Active`] so soft-deleted ("trashed") records remain hidden unless a caller
/// explicitly requests [`Self::Trashed`] or [`Self::All`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RecordFilter {
    /// Only active (non-trashed) records (`trashed_at IS NULL`).
    #[default]
    Active,
    /// Only soft-deleted records sitting in Trash (`trashed_at IS NOT NULL`).
    Trashed,
    /// Both active and trashed records (equivalent to ignoring the global soft-delete filter).
    All,
}

impl RecordFilter {
    /// Evaluates this filter in memory against a record's soft-delete state.
    pub const fn matches(self, is_trashed: bool) -> bool {
        match self {
            Self::Active => !is_trashed,
            Self::Trashed => is_trashed,
            Self::All => true,
        }
    }

    /// Renders a safe SQL `WHERE` predicate for the validated nullable soft-delete column name.
    pub fn sql_predicate(self, trashed_at_column: &str) -> Result<String, CoreError> {
        validate_identifier(trashed_at_column)?;
        Ok(match self {
            Self::Active => format!("{trashed_at_column} IS NULL"),
            Self::Trashed => format!("{trashed_at_column} IS NOT NULL"),
            Self::All => "1 = 1".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_filter_hides_trashed_records() -> Result<(), CoreError> {
        let default_filter = RecordFilter::default();
        assert_eq!(default_filter, RecordFilter::Active);
        assert!(default_filter.matches(false));
        assert!(!default_filter.matches(true));
        assert_eq!(
            default_filter.sql_predicate("trashed_at_hlc")?,
            "trashed_at_hlc IS NULL"
        );

        assert!(RecordFilter::Trashed.matches(true));
        assert!(!RecordFilter::Trashed.matches(false));
        assert_eq!(
            RecordFilter::Trashed.sql_predicate("trashed_at_hlc")?,
            "trashed_at_hlc IS NOT NULL"
        );

        assert!(RecordFilter::All.matches(true));
        assert!(RecordFilter::All.matches(false));
        assert_eq!(RecordFilter::All.sql_predicate("trashed_at_hlc")?, "1 = 1");

        assert!(matches!(
            RecordFilter::Active.sql_predicate("bad; DROP TABLE x"),
            Err(CoreError::InvalidIdentifier(_))
        ));
        Ok(())
    }
}
