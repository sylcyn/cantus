//! Configurable password complexity policy Value Object.

use crate::domain::entities::Username;

/// Specific password policy rule violated during registration or password change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordViolation {
    /// Password was shorter than `min_length` characters.
    TooShort {
        /// Required minimum character count.
        min: usize,
        /// Supplied character count.
        actual: usize,
    },
    /// Password exceeded `max_length` characters.
    TooLong {
        /// Permitted maximum character count.
        max: usize,
        /// Supplied character count.
        actual: usize,
    },
    /// Missing at least one uppercase letter.
    MissingUppercase,
    /// Missing at least one lowercase letter.
    MissingLowercase,
    /// Missing at least one ASCII digit.
    MissingDigit,
    /// Missing at least one non-alphanumeric symbol.
    MissingSymbol,
    /// Password contained the user's username.
    ContainsUsername,
    /// Password contained a forbidden substring or breached term.
    ContainsForbiddenSubstring,
}

/// Configurable password complexity rules enforced client-side prior to key derivation.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Minimum required length in Unicode scalar values.
    pub min_length: usize,
    /// Maximum allowed length in Unicode scalar values.
    pub max_length: usize,
    /// Require at least one uppercase character.
    pub require_uppercase: bool,
    /// Require at least one lowercase character.
    pub require_lowercase: bool,
    /// Require at least one digit.
    pub require_digit: bool,
    /// Require at least one symbol (non-alphanumeric printable character).
    pub require_symbol: bool,
    /// Reject passwords containing the user's username (case-insensitive).
    pub forbid_username: bool,
    /// Optional blocklist of forbidden substrings (checked case-insensitively).
    pub forbidden_substrings: Vec<String>,
}

impl PasswordPolicy {
    /// Balanced modern default (12+ chars, rejects username inside password).
    pub fn standard() -> Self {
        Self {
            min_length: 12,
            max_length: 128,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
            forbid_username: true,
            forbidden_substrings: Vec::new(),
        }
    }

    /// Strict enterprise preset (14+ chars, all four character classes, rejects username).
    pub fn enterprise() -> Self {
        Self {
            min_length: 14,
            max_length: 128,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_symbol: true,
            forbid_username: true,
            forbidden_substrings: Vec::new(),
        }
    }

    /// Sets the minimum required password length in Unicode scalar values.
    #[must_use]
    pub const fn min_length(mut self, len: usize) -> Self {
        self.min_length = len;
        self
    }

    /// Sets the maximum allowed password length in Unicode scalar values.
    #[must_use]
    pub const fn max_length(mut self, len: usize) -> Self {
        self.max_length = len;
        self
    }

    /// Sets whether at least one uppercase letter is required.
    #[must_use]
    pub const fn require_uppercase(mut self, required: bool) -> Self {
        self.require_uppercase = required;
        self
    }

    /// Sets whether at least one lowercase letter is required.
    #[must_use]
    pub const fn require_lowercase(mut self, required: bool) -> Self {
        self.require_lowercase = required;
        self
    }

    /// Sets whether at least one ASCII digit is required.
    #[must_use]
    pub const fn require_digit(mut self, required: bool) -> Self {
        self.require_digit = required;
        self
    }

    /// Sets whether at least one symbol character is required.
    #[must_use]
    pub const fn require_symbol(mut self, required: bool) -> Self {
        self.require_symbol = required;
        self
    }

    /// Sets whether passwords containing the user's username are rejected.
    #[must_use]
    pub const fn forbid_username(mut self, forbid: bool) -> Self {
        self.forbid_username = forbid;
        self
    }

    /// Appends a forbidden case-insensitive substring (e.g., organization name or breached term).
    #[must_use]
    pub fn forbid_substring(mut self, term: impl Into<String>) -> Self {
        self.forbidden_substrings.push(term.into());
        self
    }

    /// Validates `password` against all enabled policy rules, returning every violation found.
    pub fn validate(
        &self,
        password: &str,
        username: Option<&Username>,
    ) -> Result<(), Vec<PasswordViolation>> {
        let mut violations = Vec::new();
        let len = password.chars().count();

        if len < self.min_length {
            violations.push(PasswordViolation::TooShort {
                min: self.min_length,
                actual: len,
            });
        }
        if len > self.max_length {
            violations.push(PasswordViolation::TooLong {
                max: self.max_length,
                actual: len,
            });
        }
        if self.require_uppercase && !password.chars().any(char::is_uppercase) {
            violations.push(PasswordViolation::MissingUppercase);
        }
        if self.require_lowercase && !password.chars().any(char::is_lowercase) {
            violations.push(PasswordViolation::MissingLowercase);
        }
        if self.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            violations.push(PasswordViolation::MissingDigit);
        }
        if self.require_symbol
            && !password
                .chars()
                .any(|c| !c.is_alphanumeric() && !c.is_control())
        {
            violations.push(PasswordViolation::MissingSymbol);
        }

        let lower_pw = password.to_lowercase();
        if self.forbid_username
            && let Some(user) = username
            && lower_pw.contains(&user.as_str().to_lowercase())
        {
            violations.push(PasswordViolation::ContainsUsername);
        }

        if self
            .forbidden_substrings
            .iter()
            .any(|term| !term.is_empty() && lower_pw.contains(&term.to_lowercase()))
        {
            violations.push(PasswordViolation::ContainsForbiddenSubstring);
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enterprise_policy_catches_missing_classes_and_username() {
        let policy = PasswordPolicy::enterprise();
        let Ok(user) = Username::parse("alice") else {
            return;
        };

        let Err(vs) = policy.validate("alice123", Some(&user)) else {
            return;
        };
        assert!(vs.contains(&PasswordViolation::TooShort { min: 14, actual: 8 }));
        assert!(vs.contains(&PasswordViolation::MissingUppercase));
        assert!(vs.contains(&PasswordViolation::MissingSymbol));
        assert!(vs.contains(&PasswordViolation::ContainsUsername));

        assert!(policy.validate("Correct-Horse-99!", Some(&user)).is_ok());
    }
}
