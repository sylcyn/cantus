//! Compile-time `SemVer` and four-part build version metadata for Cantus.

use core::fmt;

const fn parse_u16_const(s: &str) -> u16 {
    let bytes = s.as_bytes();
    let mut acc: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= b'0' && b <= b'9' {
            acc = acc.saturating_mul(10).saturating_add((b - b'0') as u16);
        }
        i += 1;
    }
    acc
}

const fn parse_u64_const(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let mut acc: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= b'0' && b <= b'9' {
            acc = acc.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
        i += 1;
    }
    acc
}

/// Immutable compile-time version and build metadata for the Cantus toolkit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionInfo {
    /// Strict `SemVer` 2.0 string (e.g., `"0.1.0"`).
    pub semver: &'static str,
    /// `SemVer` major component.
    pub major: u16,
    /// `SemVer` minor component.
    pub minor: u16,
    /// `SemVer` patch component.
    pub patch: u16,
    /// Monotonic 4th-component build number (CI run number or git commit count).
    pub build: u64,
    /// Four-part version string (`Major.Minor.Patch.Build`, e.g., `"0.1.0.4123"`).
    pub four_part: &'static str,
    /// Full `SemVer` 2.0 informational string with build metadata (e.g., `"0.1.0+4123.a3f91c2b"`).
    pub informational: &'static str,
    /// Short git commit hash (12 hex characters for SHA-256 repos) or `"dev"`.
    pub commit: &'static str,
}

impl fmt::Display for VersionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.four_part, self.commit)
    }
}

/// Returns compile-time `SemVer`, four-part build number, and commit metadata.
pub const fn version_info() -> VersionInfo {
    VersionInfo {
        semver: env!("CARGO_PKG_VERSION"),
        major: parse_u16_const(env!("CARGO_PKG_VERSION_MAJOR")),
        minor: parse_u16_const(env!("CARGO_PKG_VERSION_MINOR")),
        patch: parse_u16_const(env!("CARGO_PKG_VERSION_PATCH")),
        build: parse_u64_const(env!("CANTUS_BUILD_NUMBER")),
        four_part: env!("CANTUS_FOUR_PART"),
        informational: env!("CANTUS_INFO_VERSION"),
        commit: env!("CANTUS_GIT_SHA"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_part_matches_components() {
        let info = version_info();
        let expected = format!(
            "{}.{}.{}.{}",
            info.major, info.minor, info.patch, info.build
        );
        assert_eq!(info.four_part, expected);
        assert!(info.informational.starts_with(info.semver));
        assert!(info.informational.contains('+'));
        assert_ne!(info.commit, "");
    }
}
