//! Zero-dependency `cantus-broker.toml` configuration and persistent broker key bundles.
//!
//! Ensures self-hosted `cantus-broker` deployments retain stable `node_verifying_key` (for Noise
//! channel pinning), `authority_verifying_key` (for offline `IdentityToken` verification), and
//! `totp_seal_key` across server restarts—optionally sealed at rest with `Argon2id` + `Fermata`.

use std::path::{Path, PathBuf};

use cantus_clef::PasswordPolicy;
use cantus_core::codec::{WireDecoder, WireEncoder};
use cantus_core::secret::zeroize_slice;
use cantus_core::{OctaveId, OpusId, RecordId, SecretBytes};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, OpaqueServerSetup, PaddingProfile,
    SigningKeyPair, VaultEnvelope, VaultRecipient, derive_password_key, random_array,
};

use crate::error::BrokerError;

const KEY_BUNDLE_MAGIC: &[u8; 4] = b"CNKB";
const KEY_BUNDLE_VERSION_V1: u8 = 1;
const KEY_BUNDLE_VERSION_V2: u8 = 2;
const SEALED_BUNDLE_MAGIC: &[u8; 4] = b"CNSK";
const SEALED_BUNDLE_VERSION: u8 = 1;

/// Persistent cryptographic identities owned by a standalone `cantus-broker` node.
pub struct BrokerKeyBundle {
    /// Static `Ed25519` transport keypair pinned by clients during `cantus-fermata::channel` handshakes.
    pub node_identity: SigningKeyPair,
    /// `Opus` authority `Ed25519` keypair signing offline-verifiable `IdentityToken`s.
    pub authority_keypair: SigningKeyPair,
    /// Symmetric `EpochKey` sealing enrolled TOTP secrets inside SQLite.
    pub totp_seal_key: EpochKey,
    /// Long-term RFC 9807 `OPAQUE` server secret setup (`oprf_seed` + static `X25519` AKE keypair),
    /// kept strictly outside the SQLite database to defeat offline password cracking on DB dumps.
    pub opaque_setup: OpaqueServerSetup,
}

impl BrokerKeyBundle {
    /// Generates a fresh random set of broker identities.
    pub fn generate() -> Result<Self, BrokerError> {
        Ok(Self {
            node_identity: SigningKeyPair::generate()?,
            authority_keypair: SigningKeyPair::generate()?,
            totp_seal_key: EpochKey::generate(1)?,
            opaque_setup: OpaqueServerSetup::generate()?,
        })
    }

    /// Encodes the bundle into canonical binary bytes (`CNKB` v2).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, BrokerError> {
        let mut opaque_bytes = self.opaque_setup.to_canonical_bytes()?;
        let mut enc = WireEncoder::with_capacity(256);
        enc.write_bytes(KEY_BUNDLE_MAGIC)?;
        enc.write_u8(KEY_BUNDLE_VERSION_V2);
        enc.write_bytes(self.node_identity.seed_bytes())?;
        enc.write_bytes(self.authority_keypair.seed_bytes())?;
        enc.write_id16(self.totp_seal_key.key_id().as_bytes());
        enc.write_u32(self.totp_seal_key.epoch());
        enc.write_bytes(self.totp_seal_key.as_bytes())?;
        let res = enc.write_bytes(&opaque_bytes);
        zeroize_slice(&mut opaque_bytes);
        res?;
        Ok(enc.finish())
    }

    /// Decodes a canonical binary `CNKB` v1 or v2 key bundle.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, BrokerError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != KEY_BUNDLE_MAGIC {
            return Err(BrokerError::Config(
                "invalid broker key bundle header".to_owned(),
            ));
        }
        let version = dec.read_u8()?;
        if version != KEY_BUNDLE_VERSION_V1 && version != KEY_BUNDLE_VERSION_V2 {
            return Err(BrokerError::Config(
                "unsupported broker key bundle version".to_owned(),
            ));
        }
        let node_seed = SecretBytes::from_vec(dec.read_bytes()?.to_vec());
        let auth_seed = SecretBytes::from_vec(dec.read_bytes()?.to_vec());
        let totp_id = KeyId::from_bytes(dec.read_id16()?);
        let totp_epoch = dec.read_u32()?;
        let totp_secret = SecretBytes::from_vec(dec.read_bytes()?.to_vec());

        let node_identity = SigningKeyPair::from_seed(node_seed)?;
        let authority_keypair = SigningKeyPair::from_seed(auth_seed)?;
        let totp_seal_key = EpochKey::from_bytes(totp_id, totp_epoch, totp_secret)?;

        let opaque_setup = if version == KEY_BUNDLE_VERSION_V2 {
            OpaqueServerSetup::from_canonical_bytes(dec.read_bytes()?)?
        } else {
            let mut seed_mat = Vec::with_capacity(64);
            seed_mat.extend_from_slice(authority_keypair.seed_bytes());
            seed_mat.extend_from_slice(totp_seal_key.as_bytes());
            let derived = OpaqueServerSetup::derive_deterministic(&seed_mat);
            zeroize_slice(&mut seed_mat);
            derived?
        };
        dec.finish()?;

        Ok(Self {
            node_identity,
            authority_keypair,
            totp_seal_key,
            opaque_setup,
        })
    }

    /// Seals this key bundle under `passphrase` using `Argon2id` + a `Fermata` Vault envelope.
    pub fn seal_with_passphrase(
        &self,
        passphrase: &[u8],
        params: Argon2Params,
    ) -> Result<Vec<u8>, BrokerError> {
        let salt = random_array::<16>()?;
        let kek_raw = derive_password_key(passphrase, &salt, params)?;
        let kek = EpochKey::from_bytes(KeyId::from_bytes(salt), 1, kek_raw)?;

        let mut raw = self.to_canonical_bytes()?;
        let ctx = EnvelopeContext {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            record_id: RecordId::from_bytes(salt),
            version: 1,
        };
        let env = VaultEnvelope::seal(
            &ctx,
            &raw,
            &[VaultRecipient::Epoch(&kek)],
            PaddingProfile::Bucket256,
        );
        zeroize_slice(&mut raw);
        let env = env?;

        let mut enc = WireEncoder::with_capacity(env.len() + 64);
        enc.write_bytes(SEALED_BUNDLE_MAGIC)?;
        enc.write_u8(SEALED_BUNDLE_VERSION);
        enc.write_bytes(&salt)?;
        enc.write_u32(params.memory_kib);
        enc.write_u32(params.iterations);
        enc.write_u32(params.lanes);
        enc.write_bytes(&env)?;
        Ok(enc.finish())
    }

    /// Unseals a passphrase-protected key bundle produced by [`Self::seal_with_passphrase`].
    pub fn unseal_with_passphrase(sealed: &[u8], passphrase: &[u8]) -> Result<Self, BrokerError> {
        let mut dec = WireDecoder::new(sealed);
        if dec.read_bytes()? != SEALED_BUNDLE_MAGIC || dec.read_u8()? != SEALED_BUNDLE_VERSION {
            return Err(BrokerError::Config(
                "invalid sealed broker key file".to_owned(),
            ));
        }
        let salt: [u8; 16] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| BrokerError::Config("invalid salt in broker key file".to_owned()))?;
        let params = Argon2Params {
            memory_kib: dec.read_u32()?,
            iterations: dec.read_u32()?,
            lanes: dec.read_u32()?,
        };
        let env = dec.read_bytes()?;
        dec.finish()?;

        let kek_raw = derive_password_key(passphrase, &salt, params)?;
        let kek = EpochKey::from_bytes(KeyId::from_bytes(salt), 1, kek_raw)?;
        let ctx = EnvelopeContext {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            record_id: RecordId::from_bytes(salt),
            version: 1,
        };
        let mut raw = VaultEnvelope::open_with_epoch(&ctx, env, &kek)?;
        let bundle = Self::from_canonical_bytes(&raw);
        zeroize_slice(&mut raw);
        bundle
    }

    /// Loads an existing passphrase-sealed key file from `path`, or generates and persists one
    /// if `path` does not exist yet.
    pub fn load_or_create_sealed(
        path: &Path,
        passphrase: &[u8],
        params: Argon2Params,
    ) -> Result<Self, BrokerError> {
        if path.exists() {
            let bytes = std::fs::read(path)
                .map_err(|e| BrokerError::Io(format!("read key file failed: {e}")))?;
            Self::unseal_with_passphrase(&bytes, passphrase)
        } else {
            let bundle = Self::generate()?;
            let sealed = bundle.seal_with_passphrase(passphrase, params)?;
            write_restricted_file(path, &sealed)?;
            Ok(bundle)
        }
    }

    /// Loads an existing unattended local key file from `path`, or generates and persists one
    /// (mode `0600` on Unix) if `path` does not exist yet.
    pub fn load_or_create_unsealed(path: &Path) -> Result<Self, BrokerError> {
        if path.exists() {
            let mut bytes = std::fs::read(path)
                .map_err(|e| BrokerError::Io(format!("read key file failed: {e}")))?;
            let bundle = Self::from_canonical_bytes(&bytes);
            zeroize_slice(&mut bytes);
            bundle
        } else {
            let bundle = Self::generate()?;
            let mut raw = bundle.to_canonical_bytes()?;
            let write_res = write_restricted_file(path, &raw);
            zeroize_slice(&mut raw);
            write_res?;
            Ok(bundle)
        }
    }
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), BrokerError> {
    cantus_core::os_security::write_owner_only_file(path, bytes)
        .map_err(|e| BrokerError::Io(format!("write key file failed: {e}")))
}

/// Password policy preset selectable in `cantus-broker.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPolicyPreset {
    /// Standard home/small-team password policy.
    Standard,
    /// Stricter enterprise password policy.
    Enterprise,
}

/// Registration admission policy for Mode 3 network blind registration RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationPolicy {
    /// Default hardened policy: registration requires either a single-use admin-issued invite
    /// token bound to `(opus_id, octave_id)` or an authenticated broker session in that scope.
    InviteOnly,
    /// Explicit opt-in for public self-signup (`registration_policy = "open"`): rate-limited per
    /// peer and restricted to brand-new `OpusId`s (never lets strangers join an existing `Opus`).
    OpenIsolatedOpus,
}

impl PasswordPolicyPreset {
    /// Converts this preset into a concrete `cantus-clef` [`PasswordPolicy`].
    pub fn into_policy(self) -> PasswordPolicy {
        match self {
            Self::Standard => PasswordPolicy::standard(),
            Self::Enterprise => PasswordPolicy::enterprise(),
        }
    }
}

/// Declarative configuration parsed from `cantus-broker.toml` without external parser crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    /// TCP bind address (e.g., `"127.0.0.1:7443"` or `"0.0.0.0:7443"`).
    pub bind: String,
    /// Optional path to the persistent SQLite database (`None` = in-memory).
    pub db_path: Option<PathBuf>,
    /// Optional path to the persistent broker key bundle (`None` = ephemeral keys).
    pub key_file: Option<PathBuf>,
    /// Per-connection socket I/O timeout in seconds.
    pub io_timeout_secs: u64,
    /// Explicit local-only dev escape hatch disabling outer `FermataChannel` framing.
    pub allow_plaintext_dev: bool,
    /// Password complexity preset (`"standard"` or `"enterprise"`).
    pub password_policy: PasswordPolicyPreset,
    /// Blind registration admission policy (`"invite_only"` default, or `"open"` for isolated new Opuses).
    pub registration_policy: RegistrationPolicy,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:7443".to_owned(),
            db_path: Some(PathBuf::from("cantus-broker.db")),
            key_file: Some(PathBuf::from("cantus-broker.keys")),
            io_timeout_secs: 10,
            allow_plaintext_dev: false,
            password_policy: PasswordPolicyPreset::Standard,
            registration_policy: RegistrationPolicy::InviteOnly,
        }
    }
}

impl BrokerConfig {
    /// Renders a clean starter `cantus-broker.toml` configuration file.
    pub fn to_toml_string(&self) -> String {
        let db_line = match &self.db_path {
            Some(p) => format!("db_path = \"{}\"", escape_toml_str(&p.to_string_lossy())),
            None => "# db_path = \"cantus-broker.db\"".to_owned(),
        };
        let key_line = match &self.key_file {
            Some(p) => format!("key_file = \"{}\"", escape_toml_str(&p.to_string_lossy())),
            None => "# key_file = \"cantus-broker.keys\"".to_owned(),
        };
        let policy_str = match self.password_policy {
            PasswordPolicyPreset::Standard => "standard",
            PasswordPolicyPreset::Enterprise => "enterprise",
        };
        let reg_str = match self.registration_policy {
            RegistrationPolicy::InviteOnly => "invite_only",
            RegistrationPolicy::OpenIsolatedOpus => "open",
        };
        format!(
            "# Cantus Broker Configuration\n\
             [broker]\n\
             bind = \"{}\"\n\
             {db_line}\n\
             {key_line}\n\
             io_timeout_secs = {}\n\
             allow_plaintext_dev = {}\n\
             password_policy = \"{policy_str}\"\n\
             registration_policy = \"{reg_str}\"\n",
            escape_toml_str(&self.bind),
            self.io_timeout_secs,
            self.allow_plaintext_dev
        )
    }

    /// Parses a `cantus-broker.toml` file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, BrokerError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| BrokerError::Config(format!("failed to read {}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Parses a `cantus-broker.toml` document string.
    pub fn from_toml_str(input: &str) -> Result<Self, BrokerError> {
        let mut cfg = Self {
            db_path: None,
            key_file: None,
            ..Self::default()
        };

        for (line_idx, raw_line) in input.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let section = line[1..line.len() - 1].trim();
                if section != "broker" {
                    return Err(BrokerError::Config(format!(
                        "line {}: unknown TOML section [{section}]",
                        line_idx + 1
                    )));
                }
                continue;
            }
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(BrokerError::Config(format!(
                    "line {}: expected 'key = value'",
                    line_idx + 1
                )));
            };
            let key = raw_k.trim();
            let val = raw_v.trim();
            match key {
                "bind" => cfg.bind = parse_toml_string(val, line_idx + 1)?,
                "db_path" => {
                    let s = parse_toml_string(val, line_idx + 1)?;
                    cfg.db_path = if s.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(s))
                    };
                }
                "key_file" => {
                    let s = parse_toml_string(val, line_idx + 1)?;
                    cfg.key_file = if s.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(s))
                    };
                }
                "io_timeout_secs" => {
                    cfg.io_timeout_secs = val.parse::<u64>().map_err(|_| {
                        BrokerError::Config(format!(
                            "line {}: invalid integer for io_timeout_secs",
                            line_idx + 1
                        ))
                    })?;
                }
                "allow_plaintext_dev" => {
                    cfg.allow_plaintext_dev = match val {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(BrokerError::Config(format!(
                                "line {}: expected boolean for allow_plaintext_dev",
                                line_idx + 1
                            )));
                        }
                    };
                }
                "password_policy" => {
                    cfg.password_policy = match parse_toml_string(val, line_idx + 1)?.as_str() {
                        "standard" => PasswordPolicyPreset::Standard,
                        "enterprise" => PasswordPolicyPreset::Enterprise,
                        other => {
                            return Err(BrokerError::Config(format!(
                                "line {}: unknown password_policy '{other}'",
                                line_idx + 1
                            )));
                        }
                    };
                }
                "registration_policy" => {
                    cfg.registration_policy = match parse_toml_string(val, line_idx + 1)?.as_str() {
                        "invite_only" => RegistrationPolicy::InviteOnly,
                        "open" => RegistrationPolicy::OpenIsolatedOpus,
                        other => {
                            return Err(BrokerError::Config(format!(
                                "line {}: unknown registration_policy '{other}'",
                                line_idx + 1
                            )));
                        }
                    };
                }
                other => {
                    return Err(BrokerError::Config(format!(
                        "line {}: unknown config key '{other}'",
                        line_idx + 1
                    )));
                }
            }
        }
        Ok(cfg)
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str, line_no: usize) -> Result<String, BrokerError> {
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return Err(BrokerError::Config(format!(
            "line {line_no}: expected quoted string"
        )));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                _ => {
                    return Err(BrokerError::Config(format!(
                        "line {line_no}: unsupported escape sequence"
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn escape_toml_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_config_roundtrip_and_sealed_key_bundle_persist_identically() -> Result<(), BrokerError>
    {
        let cfg = BrokerConfig {
            bind: "127.0.0.1:8443".to_owned(),
            db_path: Some(PathBuf::from("data\\broker.db")),
            key_file: Some(PathBuf::from("data\\broker.keys")),
            io_timeout_secs: 15,
            allow_plaintext_dev: false,
            password_policy: PasswordPolicyPreset::Enterprise,
            registration_policy: RegistrationPolicy::InviteOnly,
        };
        let toml = cfg.to_toml_string();
        assert_eq!(BrokerConfig::from_toml_str(&toml)?, cfg);

        let fast = Argon2Params {
            memory_kib: 1_024,
            iterations: 1,
            lanes: 1,
        };
        let bundle = BrokerKeyBundle::generate()?;
        let sealed = bundle.seal_with_passphrase(b"broker-admin-passphrase", fast)?;
        let restored =
            BrokerKeyBundle::unseal_with_passphrase(&sealed, b"broker-admin-passphrase")?;
        assert_eq!(
            restored.node_identity.verifying_key(),
            bundle.node_identity.verifying_key()
        );
        assert_eq!(
            restored.authority_keypair.verifying_key(),
            bundle.authority_keypair.verifying_key()
        );
        assert_eq!(
            restored.totp_seal_key.key_id(),
            bundle.totp_seal_key.key_id()
        );
        assert_eq!(
            restored.opaque_setup.server_public_key(),
            bundle.opaque_setup.server_public_key()
        );
        // Wrong passphrase fails closed.
        assert!(BrokerKeyBundle::unseal_with_passphrase(&sealed, b"wrong-pass").is_err());

        // Persistent key file enforces atomic owner-only OS permissions on disk!
        let key_path = std::env::temp_dir().join(format!(
            "cantus_broker_acl_test_{}.keys",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&key_path);
        let created = BrokerKeyBundle::load_or_create_unsealed(&key_path)?;
        let reloaded = BrokerKeyBundle::load_or_create_unsealed(&key_path)?;
        assert_eq!(
            created.authority_keypair.verifying_key(),
            reloaded.authority_keypair.verifying_key()
        );
        #[cfg(windows)]
        {
            let sid = cantus_core::os_security::windows::current_user_sid_string()
                .map_err(|e| BrokerError::Io(e.to_string()))?;
            let sddl = cantus_core::os_security::windows::read_file_dacl_sddl(&key_path)
                .map_err(|e| BrokerError::Io(e.to_string()))?;
            assert!(
                sddl.contains("D:P"),
                "expected Protected DACL in key file SDDL: {sddl}"
            );
            assert!(
                sddl.contains(&format!("O:{sid}")),
                "expected owner SID O:{sid} in key file SDDL: {sddl}"
            );
            assert!(
                !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
                "unexpected non-owner ACE in key file DACL: {sddl}"
            );
        }
        let _ = std::fs::remove_file(&key_path);
        Ok(())
    }
}
