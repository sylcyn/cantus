//! Zero-dependency `cantus-echo.toml` configuration and persistent echo key bundles.
//!
//! Ensures self-hosted `cantus-echo` deployments retain stable `node_verifying_key` (for Noise
//! channel pinning), `authority_verifying_key` (for offline `IdentityToken` verification), and
//! `totp_seal_key` across server restarts—optionally sealed at rest with `Argon2id` + `Fermata`.

use std::io::Read;
use std::path::{Path, PathBuf};

use cantus_clef::PasswordPolicy;
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, OpaqueServerSetup, PaddingProfile,
    SigningKeyPair, VaultEnvelope, VaultRecipient, derive_password_key, random_array,
};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes};

use crate::error::EchoError;
use crate::storage::DEFAULT_USER_STORAGE_QUOTA_BYTES;

const KEY_BUNDLE_MAGIC: &[u8; 4] = b"CNKB";
const KEY_BUNDLE_VERSION_V1: u8 = 1;
const KEY_BUNDLE_VERSION_V2: u8 = 2;
const SEALED_BUNDLE_MAGIC: &[u8; 4] = b"CNSK";
const SEALED_BUNDLE_VERSION: u8 = 1;

/// Persistent cryptographic identities owned by a standalone `cantus-echo` node.
pub struct EchoKeyBundle {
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

impl EchoKeyBundle {
    /// Generates a fresh random set of echo identities.
    pub fn generate() -> Result<Self, EchoError> {
        Ok(Self {
            node_identity: SigningKeyPair::generate()?,
            authority_keypair: SigningKeyPair::generate()?,
            totp_seal_key: EpochKey::generate(1)?,
            opaque_setup: OpaqueServerSetup::generate()?,
        })
    }

    /// Encodes the bundle into canonical binary bytes (`CNKB` v2).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, EchoError> {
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
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, EchoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != KEY_BUNDLE_MAGIC {
            return Err(EchoError::Config(
                "invalid echo key bundle header".to_owned(),
            ));
        }
        let version = dec.read_u8()?;
        if version != KEY_BUNDLE_VERSION_V1 && version != KEY_BUNDLE_VERSION_V2 {
            return Err(EchoError::Config(
                "unsupported echo key bundle version".to_owned(),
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
    ) -> Result<Vec<u8>, EchoError> {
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
    ///
    /// The file must have been sealed with `Argon2id` parameters at least as strong as
    /// [`Argon2Params::MIN_PRODUCTION`], so a key file sealed with fast test parameters is
    /// refused. Use [`Self::unseal_with_passphrase_with_floor`] to accept weaker parameters.
    pub fn unseal_with_passphrase(sealed: &[u8], passphrase: &[u8]) -> Result<Self, EchoError> {
        Self::unseal_with_passphrase_with_floor(sealed, passphrase, Argon2Params::MIN_PRODUCTION)
    }

    /// Like [`Self::unseal_with_passphrase`], but refuses only files sealed with `Argon2id`
    /// parameters below `min_params`. Passing parameters below
    /// [`Argon2Params::MIN_PRODUCTION`] is meant for tests only.
    pub fn unseal_with_passphrase_with_floor(
        sealed: &[u8],
        passphrase: &[u8],
        min_params: Argon2Params,
    ) -> Result<Self, EchoError> {
        let mut dec = WireDecoder::new(sealed);
        if dec.read_bytes()? != SEALED_BUNDLE_MAGIC || dec.read_u8()? != SEALED_BUNDLE_VERSION {
            return Err(EchoError::Config("invalid sealed echo key file".to_owned()));
        }
        let salt: [u8; 16] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| EchoError::Config("invalid salt in echo key file".to_owned()))?;
        let params = Argon2Params {
            memory_kib: dec.read_u32()?,
            iterations: dec.read_u32()?,
            lanes: dec.read_u32()?,
        };
        let env = dec.read_bytes()?;
        dec.finish()?;
        if params.meets_floor(min_params).is_err() {
            return Err(EchoError::Config(
                "echo key file is sealed with Argon2id parameters below the required minimum or \
                 out of range (key files sealed by test builds are refused)"
                    .to_owned(),
            ));
        }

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
    /// sealed with `params` if `path` does not exist yet. An existing file must be readable by
    /// its owner only, and sealed with `Argon2id` parameters at least as strong as
    /// [`Argon2Params::MIN_PRODUCTION`]; only where `params` itself is weaker (tests) is the
    /// floor lowered to `params`.
    pub fn load_or_create_sealed(
        path: &Path,
        passphrase: &[u8],
        params: Argon2Params,
    ) -> Result<Self, EchoError> {
        let production = Argon2Params::MIN_PRODUCTION;
        let floor = Argon2Params {
            memory_kib: params.memory_kib.min(production.memory_kib),
            iterations: params.iterations.min(production.iterations),
            lanes: params.lanes.min(production.lanes),
        };
        Self::load_or_create(
            path,
            |bytes| Self::unseal_with_passphrase_with_floor(bytes, passphrase, floor),
            |bundle| bundle.seal_with_passphrase(passphrase, params),
        )
    }

    /// Loads an existing unattended local key file from `path`, or generates and persists one
    /// (mode `0600` on Unix) if `path` does not exist yet. An existing file is refused unless
    /// it is readable by its owner only.
    pub fn load_or_create_unsealed(path: &Path) -> Result<Self, EchoError> {
        Self::load_or_create(path, Self::from_canonical_bytes, Self::to_canonical_bytes)
    }

    /// When two processes start for the first time together, both end up with the one stored key.
    fn load_or_create(
        path: &Path,
        decode: impl Fn(&[u8]) -> Result<Self, EchoError>,
        encode: impl Fn(&Self) -> Result<Vec<u8>, EchoError>,
    ) -> Result<Self, EchoError> {
        let load = || -> Result<Option<Self>, EchoError> {
            let Some(mut bytes) = read_owner_only_key_file(path)? else {
                return Ok(None);
            };
            let bundle = decode(&bytes);
            zeroize_slice(&mut bytes);
            bundle.map(Some)
        };
        if let Some(bundle) = load()? {
            return Ok(bundle);
        }
        let bundle = Self::generate()?;
        let mut bytes = encode(&bundle)?;
        let published = cantus_tonic::os_security::publish_owner_only_file(path, &bytes);
        zeroize_slice(&mut bytes);
        match published {
            Ok(()) => Ok(bundle),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                load()?.ok_or_else(|| EchoError::Io("key file cannot be read".to_owned()))
            }
            Err(e) => Err(EchoError::Io(format!("write key file failed: {e}"))),
        }
    }
}

/// Opens the key file once and returns its bytes, or `None` when it does not exist. The file is
/// refused unless only its owner can access it.
fn read_owner_only_key_file(path: &Path) -> Result<Option<Vec<u8>>, EchoError> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(EchoError::Io(format!("open key file failed: {e}"))),
    };
    check_key_file_is_owner_only(path, &file)?;
    let mut bytes = Vec::new();
    if let Err(e) = file.read_to_end(&mut bytes) {
        zeroize_slice(&mut bytes);
        return Err(EchoError::Io(format!("read key file failed: {e}")));
    }
    Ok(Some(bytes))
}

/// Checks the permission bits of the already-open file, so the check and the read see the same
/// file.
#[cfg(unix)]
fn check_key_file_is_owner_only(path: &Path, file: &std::fs::File) -> Result<(), EchoError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|e| EchoError::Io(format!("stat key file failed: {e}")))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(EchoError::Config(format!(
            "key file {} is accessible to other users (mode {:o}); restrict it to its owner (0600)",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

/// Requires a protected DACL whose every entry names the current user, and that user as owner.
#[cfg(windows)]
fn check_key_file_is_owner_only(path: &Path, _file: &std::fs::File) -> Result<(), EchoError> {
    let sid = cantus_tonic::os_security::windows::current_user_sid_string()
        .map_err(|e| EchoError::Io(format!("read current user SID failed: {e}")))?;
    // SDDL abbreviates the built-in service accounts.
    let sid = match sid.as_str() {
        "S-1-5-18" => "SY".to_owned(),
        "S-1-5-19" => "LS".to_owned(),
        "S-1-5-20" => "NS".to_owned(),
        _ => sid,
    };
    let sddl = cantus_tonic::os_security::windows::read_file_dacl_sddl(path)
        .map_err(|e| EchoError::Io(format!("read key file ACL failed: {e}")))?;
    if key_file_sddl_is_owner_only(&sddl, &sid) {
        Ok(())
    } else {
        Err(EchoError::Config(format!(
            "key file {} is not restricted to its owner; remove inherited and non-owner \
             permissions",
            path.display()
        )))
    }
}

#[cfg(not(any(unix, windows)))]
fn check_key_file_is_owner_only(_path: &Path, _file: &std::fs::File) -> Result<(), EchoError> {
    Ok(())
}

/// `true` when `sddl` is owned by `sid` and carries a protected DACL with at least one entry,
/// all of them allow-entries for `sid`.
#[cfg(any(windows, test))]
fn key_file_sddl_is_owner_only(sddl: &str, sid: &str) -> bool {
    let Some((head, dacl)) = sddl.split_once("D:") else {
        return false;
    };
    if !head.contains(&format!("O:{sid}")) {
        return false;
    }
    let Some(first_ace) = dacl.find('(') else {
        return false;
    };
    if !dacl[..first_ace].contains('P') {
        return false;
    }
    let dacl_end = dacl.find("S:").unwrap_or(dacl.len());
    let suffix = format!(";{sid}");
    dacl[first_ace..dacl_end]
        .split(')')
        .map(|ace| ace.trim_start_matches('('))
        .filter(|ace| !ace.is_empty())
        .all(|ace| ace.starts_with("A;") && ace.ends_with(&suffix))
}

/// Password policy preset selectable in `cantus-echo.toml`.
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
    /// Default hardened policy: registration requires a single-use admin-issued invite token
    /// bound to `(opus_id, octave_id)` (mint one with `cantus-echo mint-invite`).
    InviteOnly,
    /// Explicit opt-in for public self-signup (`registration_policy = "open"`): rate-limited per
    /// peer and restricted to brand-new `OpusId`s (never lets strangers join an existing `Opus`).
    /// The default `Opus` and `Octave` are reserved for the operator and are always refused, so
    /// self-registering clients must pick fresh random IDs.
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

/// Declarative configuration parsed from `cantus-echo.toml` without external parser crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoConfig {
    /// TCP bind address (e.g., `"127.0.0.1:7443"` or `"0.0.0.0:7443"`).
    pub bind: String,
    /// Optional path to the persistent SQLite database (`None` = in-memory).
    pub db_path: Option<PathBuf>,
    /// Optional path to the persistent echo key bundle (`None` = ephemeral keys). `cantus-echo
    /// serve` refuses to start with a `db_path` but no key file.
    pub key_file: Option<PathBuf>,
    /// Per-connection socket I/O timeout in seconds.
    pub io_timeout_secs: u64,
    /// Explicit local-only dev escape hatch disabling outer `FermataChannel` framing.
    pub allow_plaintext_dev: bool,
    /// Password complexity preset (`"standard"` or `"enterprise"`).
    pub password_policy: PasswordPolicyPreset,
    /// Blind registration admission policy (`"invite_only"` default, or `"open"` for isolated new Opuses).
    pub registration_policy: RegistrationPolicy,
    /// Lets a freshly logged-in member register further users into their own `Octave` without
    /// an invite (`false` by default).
    pub allow_member_registration: bool,
    /// Maximum concurrent connections per peer IPv4 address / IPv6 `/64`.
    pub max_connections_per_ip: usize,
    /// Total seconds a new connection has to complete the channel handshake.
    pub handshake_timeout_secs: u64,
    /// Seconds a connection may stay open without completing a request.
    pub idle_timeout_secs: u64,
    /// Seconds a connection has, after its handshake, to log in or resume a session before it
    /// is closed however active it is.
    pub auth_timeout_secs: u64,
    /// Most bytes of ops and blob chunks one user may have stored on the relay.
    pub max_stored_bytes_per_user: u64,
    /// Domain that passkeys belong to. Apps must be built for the same one, and changing it makes
    /// existing passkeys unusable. `None` refuses passkeys.
    // ponytail: one domain per relay. Key it by Opus if apps ever share a relay.
    pub passkey_domain: Option<String>,
}

impl Default for EchoConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:7443".to_owned(),
            db_path: Some(PathBuf::from("cantus-echo.db")),
            key_file: Some(PathBuf::from("cantus-echo.keys")),
            io_timeout_secs: 10,
            allow_plaintext_dev: false,
            password_policy: PasswordPolicyPreset::Standard,
            registration_policy: RegistrationPolicy::InviteOnly,
            allow_member_registration: false,
            max_connections_per_ip: 16,
            handshake_timeout_secs: 10,
            idle_timeout_secs: 5 * 60,
            auth_timeout_secs: 60,
            max_stored_bytes_per_user: DEFAULT_USER_STORAGE_QUOTA_BYTES,
            passkey_domain: None,
        }
    }
}

impl EchoConfig {
    /// Renders a clean starter `cantus-echo.toml` configuration file.
    pub fn to_toml_string(&self) -> String {
        let db_line = match &self.db_path {
            Some(p) => format!("db_path = \"{}\"", escape_toml_str(&p.to_string_lossy())),
            None => "# db_path = \"cantus-echo.db\"".to_owned(),
        };
        let key_line = match &self.key_file {
            Some(p) => format!("key_file = \"{}\"", escape_toml_str(&p.to_string_lossy())),
            None => "# key_file = \"cantus-echo.keys\"".to_owned(),
        };
        let passkey_line = match &self.passkey_domain {
            Some(domain) => format!("passkey_domain = \"{}\"", escape_toml_str(domain)),
            None => "# passkey_domain = \"example.com\"".to_owned(),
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
            "# Cantus Echo Configuration\n\
             [echo]\n\
             bind = \"{}\"\n\
             {db_line}\n\
             {key_line}\n\
             io_timeout_secs = {}\n\
             allow_plaintext_dev = {}\n\
             password_policy = \"{policy_str}\"\n\
             registration_policy = \"{reg_str}\"\n\
             allow_member_registration = {}\n\
             max_connections_per_ip = {}\n\
             handshake_timeout_secs = {}\n\
             idle_timeout_secs = {}\n\
             auth_timeout_secs = {}\n\
             max_stored_bytes_per_user = {}\n\
             {passkey_line}\n",
            escape_toml_str(&self.bind),
            self.io_timeout_secs,
            self.allow_plaintext_dev,
            self.allow_member_registration,
            self.max_connections_per_ip,
            self.handshake_timeout_secs,
            self.idle_timeout_secs,
            self.auth_timeout_secs,
            self.max_stored_bytes_per_user
        )
    }

    /// Parses a `cantus-echo.toml` file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, EchoError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| EchoError::Config(format!("failed to read {}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Parses a `cantus-echo.toml` document string.
    #[allow(clippy::too_many_lines)]
    pub fn from_toml_str(input: &str) -> Result<Self, EchoError> {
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
                if section != "echo" {
                    return Err(EchoError::Config(format!(
                        "line {}: unknown TOML section [{section}]",
                        line_idx + 1
                    )));
                }
                continue;
            }
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(EchoError::Config(format!(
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
                "passkey_domain" => {
                    let domain = parse_toml_string(val, line_idx + 1)?;
                    cfg.passkey_domain = (!domain.is_empty()).then_some(domain);
                }
                "io_timeout_secs" => cfg.io_timeout_secs = parse_toml_int(key, val, line_idx + 1)?,
                "handshake_timeout_secs" => {
                    cfg.handshake_timeout_secs = parse_toml_int(key, val, line_idx + 1)?;
                }
                "idle_timeout_secs" => {
                    cfg.idle_timeout_secs = parse_toml_int(key, val, line_idx + 1)?;
                }
                "auth_timeout_secs" => {
                    cfg.auth_timeout_secs = parse_toml_int(key, val, line_idx + 1)?;
                }
                "max_stored_bytes_per_user" => {
                    cfg.max_stored_bytes_per_user = parse_toml_int(key, val, line_idx + 1)?;
                }
                "max_connections_per_ip" => {
                    cfg.max_connections_per_ip = parse_toml_int(key, val, line_idx + 1)?;
                }
                "allow_plaintext_dev" => {
                    cfg.allow_plaintext_dev = parse_toml_bool(key, val, line_idx + 1)?;
                }
                "allow_member_registration" => {
                    cfg.allow_member_registration = parse_toml_bool(key, val, line_idx + 1)?;
                }
                "password_policy" => {
                    cfg.password_policy = match parse_toml_string(val, line_idx + 1)?.as_str() {
                        "standard" => PasswordPolicyPreset::Standard,
                        "enterprise" => PasswordPolicyPreset::Enterprise,
                        other => {
                            return Err(EchoError::Config(format!(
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
                            return Err(EchoError::Config(format!(
                                "line {}: unknown registration_policy '{other}'",
                                line_idx + 1
                            )));
                        }
                    };
                }
                other => {
                    return Err(EchoError::Config(format!(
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

fn parse_toml_int<T: std::str::FromStr>(
    key: &str,
    raw: &str,
    line_no: usize,
) -> Result<T, EchoError> {
    raw.parse::<T>()
        .map_err(|_| EchoError::Config(format!("line {line_no}: invalid integer for {key}")))
}

fn parse_toml_bool(key: &str, raw: &str, line_no: usize) -> Result<bool, EchoError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(EchoError::Config(format!(
            "line {line_no}: expected boolean for {key}"
        ))),
    }
}

fn parse_toml_string(raw: &str, line_no: usize) -> Result<String, EchoError> {
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return Err(EchoError::Config(format!(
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
                    return Err(EchoError::Config(format!(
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

    /// Processes that start for the first time together all use the stored key.
    #[test]
    fn first_starts_agree_on_one_key_file() -> Result<(), EchoError> {
        let key_path =
            std::env::temp_dir().join(format!("cantus_echo_race_{}.keys", std::process::id()));
        let _ = std::fs::remove_file(&key_path);
        let start = std::sync::Barrier::new(4);
        let keys = std::thread::scope(|s| {
            let racers: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        EchoKeyBundle::load_or_create_unsealed(&key_path)
                            .map(|b| b.authority_keypair.verifying_key())
                    })
                })
                .collect();
            racers
                .into_iter()
                .filter_map(|racer| racer.join().ok())
                .collect::<Result<Vec<_>, _>>()
        })?;
        assert_eq!(keys.len(), 4);
        assert!(keys.iter().all(|key| *key == keys[0]));
        let _ = std::fs::remove_file(&key_path);
        Ok(())
    }

    #[test]
    fn toml_config_roundtrip_and_sealed_key_bundle_persist_identically() -> Result<(), EchoError> {
        let cfg = EchoConfig {
            bind: "127.0.0.1:8443".to_owned(),
            db_path: Some(PathBuf::from("data\\echo.db")),
            key_file: Some(PathBuf::from("data\\echo.keys")),
            io_timeout_secs: 15,
            allow_plaintext_dev: false,
            password_policy: PasswordPolicyPreset::Enterprise,
            registration_policy: RegistrationPolicy::InviteOnly,
            allow_member_registration: true,
            max_connections_per_ip: 4,
            handshake_timeout_secs: 3,
            idle_timeout_secs: 90,
            auth_timeout_secs: 20,
            max_stored_bytes_per_user: 1_000_000,
            passkey_domain: Some("example.test".to_owned()),
        };
        let toml = cfg.to_toml_string();
        assert_eq!(EchoConfig::from_toml_str(&toml)?, cfg);
        assert_eq!(
            EchoConfig::from_toml_str(&EchoConfig::default().to_toml_string())?,
            EchoConfig::default()
        );
        // Connection limits keep their defaults when a config file does not mention them.
        let minimal = EchoConfig::from_toml_str("[echo]\nbind = \"127.0.0.1:1\"\n")?;
        assert_eq!(
            (
                minimal.max_connections_per_ip,
                minimal.handshake_timeout_secs,
                minimal.idle_timeout_secs,
                minimal.allow_member_registration,
                minimal.auth_timeout_secs,
                minimal.max_stored_bytes_per_user,
            ),
            (16, 10, 300, false, 60, 1 << 30)
        );

        let fast = Argon2Params {
            memory_kib: 1_024,
            iterations: 1,
            lanes: 1,
        };
        let bundle = EchoKeyBundle::generate()?;
        let sealed = bundle.seal_with_passphrase(b"echo-admin-passphrase", fast)?;
        let restored = EchoKeyBundle::unseal_with_passphrase_with_floor(
            &sealed,
            b"echo-admin-passphrase",
            fast,
        )?;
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
        assert!(
            EchoKeyBundle::unseal_with_passphrase_with_floor(&sealed, b"wrong-pass", fast).is_err()
        );

        // Persistent key file enforces atomic owner-only OS permissions on disk!
        let key_path =
            std::env::temp_dir().join(format!("cantus_echo_acl_test_{}.keys", std::process::id()));
        let _ = std::fs::remove_file(&key_path);
        let created = EchoKeyBundle::load_or_create_unsealed(&key_path)?;
        let reloaded = EchoKeyBundle::load_or_create_unsealed(&key_path)?;
        assert_eq!(
            created.authority_keypair.verifying_key(),
            reloaded.authority_keypair.verifying_key()
        );
        #[cfg(windows)]
        {
            let sid = cantus_tonic::os_security::windows::current_user_sid_string()
                .map_err(|e| EchoError::Io(e.to_string()))?;
            let sddl = cantus_tonic::os_security::windows::read_file_dacl_sddl(&key_path)
                .map_err(|e| EchoError::Io(e.to_string()))?;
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

    #[test]
    fn key_file_sealed_with_test_parameters_is_refused_by_production_loads() -> Result<(), EchoError>
    {
        let fast = Argon2Params {
            memory_kib: 1_024,
            iterations: 1,
            lanes: 1,
        };
        let pass = b"echo-admin-passphrase";
        let sealed = EchoKeyBundle::generate()?.seal_with_passphrase(pass, fast)?;
        assert!(matches!(
            EchoKeyBundle::unseal_with_passphrase(&sealed, pass),
            Err(EchoError::Config(_))
        ));
        EchoKeyBundle::unseal_with_passphrase_with_floor(&sealed, pass, fast)?;

        // A key file written by a test build is refused when loaded with production parameters.
        let key_path = std::env::temp_dir().join(format!(
            "cantus_echo_weak_kdf_test_{}.keys",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&key_path);
        EchoKeyBundle::load_or_create_sealed(&key_path, pass, fast)?;
        let production_load =
            EchoKeyBundle::load_or_create_sealed(&key_path, pass, Argon2Params::INTERACTIVE);
        let test_load = EchoKeyBundle::load_or_create_sealed(&key_path, pass, fast);
        let _ = std::fs::remove_file(&key_path);
        assert!(matches!(production_load, Err(EchoError::Config(_))));
        test_load?;
        Ok(())
    }

    #[test]
    fn key_file_acl_check_requires_a_protected_owner_only_dacl() {
        let sid = "S-1-5-21-1-2-3-1001";
        assert!(key_file_sddl_is_owner_only(
            &format!("O:{sid}G:{sid}D:P(A;;FA;;;{sid})"),
            sid
        ));
        // Unprotected (inheriting) DACL, extra trustees, foreign owner, deny/empty DACLs.
        for bad in [
            format!("O:{sid}D:(A;;FA;;;{sid})"),
            format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FR;;;WD)"),
            format!("O:{sid}D:PAI(A;;FA;;;{sid})(A;ID;FR;;;BU)"),
            format!("O:S-1-5-32-544D:P(A;;FA;;;{sid})"),
            format!("O:{sid}D:P"),
            format!("O:{sid}"),
        ] {
            assert!(!key_file_sddl_is_owner_only(&bad, sid), "accepted {bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_file_readable_by_others_is_refused() -> Result<(), EchoError> {
        {
            use std::os::unix::fs::PermissionsExt;
            let key_path = std::env::temp_dir()
                .join(format!("cantus_echo_perm_test_{}.keys", std::process::id()));
            let _ = std::fs::remove_file(&key_path);
            let created = EchoKeyBundle::load_or_create_unsealed(&key_path)?;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| EchoError::Io(e.to_string()))?;
            assert!(matches!(
                EchoKeyBundle::load_or_create_unsealed(&key_path),
                Err(EchoError::Config(_))
            ));
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| EchoError::Io(e.to_string()))?;
            let reloaded = EchoKeyBundle::load_or_create_unsealed(&key_path)?;
            assert_eq!(
                created.node_identity.verifying_key(),
                reloaded.node_identity.verifying_key()
            );
            let _ = std::fs::remove_file(&key_path);
        }
        Ok(())
    }
}
