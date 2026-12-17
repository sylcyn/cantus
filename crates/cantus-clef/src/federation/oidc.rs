//! Zero-dependency `OpenID` Connect (OIDC) Relying Party & `EdDSA` (RFC 8037) JWT primitives
//! with RFC 7636 PKCE (`S256`) and fluent configuration builders.

use std::collections::BTreeMap;

use cantus_core::secret::ct_eq;
use cantus_fermata::{SigningKeyPair, VerifyingKey, random_array};

use crate::error::ClefError;
use crate::federation::FederatedIdentity;

/// Verified OIDC ID Token claims extracted from a compact JWS (`header.payload.signature`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClaims {
    /// Issuer identifier (`iss`).
    pub issuer: String,
    /// Subject identifier unique within the issuer (`sub`).
    pub subject: String,
    /// Intended audience / client ID (`aud`).
    pub audience: String,
    /// Expiration timestamp in Unix seconds (`exp`).
    pub expires_at_secs: u64,
    /// Issued-at timestamp in Unix seconds (`iat`).
    pub issued_at_secs: u64,
    /// Optional not-before timestamp in Unix seconds (`nbf`).
    pub not_before_secs: Option<u64>,
    /// Optional OIDC replay-protection nonce (`nonce`).
    pub nonce: Option<String>,
    /// Optional preferred username (`preferred_username`).
    pub preferred_username: Option<String>,
    /// Optional email address (`email`).
    pub email: Option<String>,
    /// Optional `IdP` group memberships (`groups`).
    pub groups: Vec<String>,
}

/// Configuration for a trusted `OpenID` Connect Identity Provider.
#[derive(Debug, Clone)]
pub struct OidcProviderConfig {
    /// Unique local provider identifier (e.g., `"corp-oidc"`, `"sso-primary"`).
    pub provider_id: String,
    /// Expected `iss` claim URI.
    pub issuer: String,
    /// Registered OIDC `client_id` matched against `aud`.
    pub client_id: String,
    /// Authorization endpoint URI used to build redirect URLs.
    pub authorization_endpoint: String,
    /// Redirect URI registered at the `IdP`.
    pub redirect_uri: String,
    /// `Ed25519` (`EdDSA`) public key verifying compact JWS ID tokens.
    pub verifying_key: VerifyingKey,
    /// Whether RFC 7636 PKCE (`S256`) is mandatory (defaults to `true`).
    pub require_pkce: bool,
    /// Allowed clock skew in seconds when validating `exp` / `nbf` (defaults to `60`).
    pub max_clock_skew_secs: u64,
    /// Requested scopes (defaults to `["openid", "profile", "email"]`).
    pub scopes: Vec<String>,
}

/// Fluent builder for [`OidcProviderConfig`].
pub struct OidcProviderConfigBuilder {
    provider_id: String,
    issuer: String,
    client_id: Option<String>,
    authorization_endpoint: Option<String>,
    redirect_uri: Option<String>,
    verifying_key: Option<VerifyingKey>,
    require_pkce: bool,
    max_clock_skew_secs: u64,
    scopes: Vec<String>,
}

impl OidcProviderConfig {
    /// Starts a fluent builder for an OIDC provider configuration.
    pub fn builder(
        provider_id: impl Into<String>,
        issuer: impl Into<String>,
    ) -> OidcProviderConfigBuilder {
        OidcProviderConfigBuilder {
            provider_id: provider_id.into(),
            issuer: issuer.into(),
            client_id: None,
            authorization_endpoint: None,
            redirect_uri: None,
            verifying_key: None,
            require_pkce: true,
            max_clock_skew_secs: 60,
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
        }
    }
}

impl OidcProviderConfigBuilder {
    /// Sets the OIDC `client_id`.
    #[must_use]
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Sets the `IdP` authorization endpoint URI.
    #[must_use]
    pub fn authorization_endpoint(mut self, url: impl Into<String>) -> Self {
        self.authorization_endpoint = Some(url.into());
        self
    }

    /// Sets the local callback redirect URI.
    #[must_use]
    pub fn redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(uri.into());
        self
    }

    /// Sets the `Ed25519` (`EdDSA`) public key used to verify ID token signatures.
    #[must_use]
    pub const fn signing_key(mut self, verifying_key: VerifyingKey) -> Self {
        self.verifying_key = Some(verifying_key);
        self
    }

    /// Enforces or relaxes RFC 7636 PKCE (`S256`).
    #[must_use]
    pub const fn require_pkce(mut self, required: bool) -> Self {
        self.require_pkce = required;
        self
    }

    /// Configures maximum clock skew in seconds.
    #[must_use]
    pub const fn max_clock_skew_secs(mut self, secs: u64) -> Self {
        self.max_clock_skew_secs = secs;
        self
    }

    /// Replaces the requested OAuth/OIDC scopes.
    #[must_use]
    pub fn scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = scopes;
        self
    }

    /// Validates required fields and constructs an [`OidcProviderConfig`].
    pub fn build(self) -> Result<OidcProviderConfig, ClefError> {
        let client_id = self
            .client_id
            .ok_or_else(|| ClefError::Federation("OIDC client_id is required".to_owned()))?;
        let verifying_key = self
            .verifying_key
            .ok_or_else(|| ClefError::Federation("OIDC signing_key is required".to_owned()))?;
        let authorization_endpoint = self
            .authorization_endpoint
            .unwrap_or_else(|| format!("{}/authorize", self.issuer.trim_end_matches('/')));
        let redirect_uri = self
            .redirect_uri
            .unwrap_or_else(|| "cantus://auth/callback".to_owned());

        Ok(OidcProviderConfig {
            provider_id: self.provider_id,
            issuer: self.issuer,
            client_id,
            authorization_endpoint,
            redirect_uri,
            verifying_key,
            require_pkce: self.require_pkce,
            max_clock_skew_secs: self.max_clock_skew_secs,
            scopes: self.scopes,
        })
    }
}

/// Ephemeral client-side OIDC authorization request state (CSRF `state`, `nonce`, and PKCE `S256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOidcLogin {
    /// Target OIDC provider identifier.
    pub provider_id: String,
    /// Random URL-safe CSRF `state` token.
    pub state: String,
    /// Random URL-safe OIDC `nonce` bound into the returned ID token.
    pub nonce: String,
    /// High-entropy RFC 7636 PKCE `code_verifier` (kept strictly client-side).
    pub pkce_verifier: String,
    /// Derived `BASE64URL(SHA256(pkce_verifier))` challenge sent in the authorize URL.
    pub pkce_challenge: String,
    /// Ready-to-open authorization redirect URL.
    pub authorization_url: String,
}

/// Generates an RFC 7636 `S256` PKCE challenge from `verifier`.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = sha256(verifier.as_bytes());
    encode_b64url(&digest)
}

/// Verifies an OIDC callback's CSRF `state` parameter in constant time, rejecting empty or
/// mismatched values.
pub fn verify_oidc_state(expected_state: &str, returned_state: &str) -> Result<(), ClefError> {
    if expected_state.is_empty()
        || returned_state.is_empty()
        || !ct_eq(expected_state.as_bytes(), returned_state.as_bytes())
    {
        return Err(ClefError::Federation("OIDC state mismatch".to_owned()));
    }
    Ok(())
}

/// Verifies a PKCE `code_verifier` against a previously issued `S256` `code_challenge`.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    let computed = pkce_s256_challenge(verifier);
    ct_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

/// Starts a fresh OIDC Authorization Code + PKCE (`S256`) login flow.
pub fn begin_oidc_login(config: &OidcProviderConfig) -> Result<PendingOidcLogin, ClefError> {
    let state = encode_b64url(&random_array::<24>()?);
    let nonce = encode_b64url(&random_array::<24>()?);
    let pkce_verifier = encode_b64url(&random_array::<32>()?);
    let pkce_challenge = pkce_s256_challenge(&pkce_verifier);
    let scope_str = config.scopes.join("%20");

    let authorization_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        config.authorization_endpoint,
        percent_encode_basic(&config.client_id),
        percent_encode_basic(&config.redirect_uri),
        scope_str,
        state,
        nonce,
        pkce_challenge,
    );

    Ok(PendingOidcLogin {
        provider_id: config.provider_id.clone(),
        state,
        nonce,
        pkce_verifier,
        pkce_challenge,
        authorization_url,
    })
}

/// Signs an RFC 8037 `EdDSA` compact JWT (`header.payload.signature`) from [`OidcClaims`].
///
/// Useful both when `cantus-broker` acts as an OIDC Provider and in end-to-end tests.
pub fn sign_oidc_eddsa_jwt(
    claims: &OidcClaims,
    signing_key: &SigningKeyPair,
) -> Result<String, ClefError> {
    let header_json = r#"{"alg":"EdDSA","typ":"JWT"}"#;
    let payload_json = encode_claims_json(claims);
    let signing_input = format!(
        "{}.{}",
        encode_b64url(header_json.as_bytes()),
        encode_b64url(payload_json.as_bytes()),
    );
    let sig = signing_key.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", encode_b64url(&sig)))
}

/// Verifies an `EdDSA` compact JWT against `config`, `expected_nonce`, and `now_secs`,
/// returning a normalized [`FederatedIdentity`].
pub fn verify_oidc_id_token(
    config: &OidcProviderConfig,
    compact_jwt: &str,
    expected_nonce: Option<&str>,
    now_secs: u64,
) -> Result<FederatedIdentity, ClefError> {
    let mut parts = compact_jwt.split('.');
    let Some(hdr_b64) = parts.next() else {
        return Err(ClefError::Federation("malformed JWT".to_owned()));
    };
    let Some(pay_b64) = parts.next() else {
        return Err(ClefError::Federation("malformed JWT".to_owned()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(ClefError::Federation("malformed JWT".to_owned()));
    };
    if parts.next().is_some() {
        return Err(ClefError::Federation(
            "unexpected extra JWT segment".to_owned(),
        ));
    }

    let hdr_bytes = decode_b64url(hdr_b64)?;
    let hdr_str = core::str::from_utf8(&hdr_bytes)
        .map_err(|_| ClefError::Federation("invalid UTF-8 in JWT header".to_owned()))?;
    let hdr_map = parse_flat_json_object(hdr_str)?;
    if hdr_map.get("alg").and_then(JsonVal::as_str) != Some("EdDSA") {
        return Err(ClefError::Federation(
            "unsupported JWT alg (expected EdDSA)".to_owned(),
        ));
    }

    let sig_bytes = decode_b64url(sig_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ClefError::Federation("invalid EdDSA signature length".to_owned()))?;
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    config
        .verifying_key
        .verify(signing_input.as_bytes(), &sig_arr)
        .map_err(|_| ClefError::Federation("OIDC JWT signature invalid".to_owned()))?;

    let pay_bytes = decode_b64url(pay_b64)?;
    let pay_str = core::str::from_utf8(&pay_bytes)
        .map_err(|_| ClefError::Federation("invalid UTF-8 in JWT payload".to_owned()))?;
    let claims = decode_claims_json(pay_str)?;

    if claims.issuer != config.issuer {
        return Err(ClefError::Federation("OIDC issuer mismatch".to_owned()));
    }
    if claims.audience != config.client_id {
        return Err(ClefError::Federation("OIDC audience mismatch".to_owned()));
    }
    if now_secs
        > claims
            .expires_at_secs
            .saturating_add(config.max_clock_skew_secs)
    {
        return Err(ClefError::TokenExpired);
    }
    if let Some(nbf) = claims.not_before_secs
        && now_secs.saturating_add(config.max_clock_skew_secs) < nbf
    {
        return Err(ClefError::Federation("OIDC token not yet valid".to_owned()));
    }
    if let Some(exp_nonce) = expected_nonce {
        if exp_nonce.is_empty() {
            return Err(ClefError::Federation(
                "empty expected OIDC nonce".to_owned(),
            ));
        }
        let Some(actual) = claims.nonce.as_deref() else {
            return Err(ClefError::Federation(
                "missing required OIDC nonce".to_owned(),
            ));
        };
        if !ct_eq(exp_nonce.as_bytes(), actual.as_bytes()) {
            return Err(ClefError::Federation("OIDC nonce mismatch".to_owned()));
        }
    }

    Ok(FederatedIdentity {
        provider_id: config.provider_id.clone(),
        external_subject: claims.subject,
        preferred_username: claims.preferred_username,
        email: claims.email,
        groups: claims.groups,
    })
}

fn encode_claims_json(c: &OidcClaims) -> String {
    let mut out = String::from("{");
    push_json_str(&mut out, "iss", &c.issuer, true);
    push_json_str(&mut out, "sub", &c.subject, false);
    push_json_str(&mut out, "aud", &c.audience, false);
    push_json_u64(&mut out, "exp", c.expires_at_secs);
    push_json_u64(&mut out, "iat", c.issued_at_secs);
    if let Some(nbf) = c.not_before_secs {
        push_json_u64(&mut out, "nbf", nbf);
    }
    if let Some(ref nonce) = c.nonce {
        push_json_str(&mut out, "nonce", nonce, false);
    }
    if let Some(ref u) = c.preferred_username {
        push_json_str(&mut out, "preferred_username", u, false);
    }
    if let Some(ref e) = c.email {
        push_json_str(&mut out, "email", e, false);
    }
    if !c.groups.is_empty() {
        out.push_str(",\"groups\":[");
        for (idx, g) in c.groups.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('"');
            escape_json_str(&mut out, g);
            out.push('"');
        }
        out.push(']');
    }
    out.push('}');
    out
}

fn push_json_str(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":\"");
    escape_json_str(out, val);
    out.push('"');
}

fn push_json_u64(out: &mut String, key: &str, val: u64) {
    out.push(',');
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    out.push_str(&val.to_string());
}

fn escape_json_str(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
}

enum JsonVal {
    Str(String),
    Num(u64),
    StrArray(Vec<String>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }
}

fn decode_claims_json(src: &str) -> Result<OidcClaims, ClefError> {
    let mut map = parse_flat_json_object(src)?;
    let issuer = take_req_str(&mut map, "iss")?;
    let subject = take_req_str(&mut map, "sub")?;
    let audience = take_req_str(&mut map, "aud")?;
    let expires_at_secs = map
        .get("exp")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| ClefError::Federation("missing JWT exp claim".to_owned()))?;
    let issued_at_secs = map.get("iat").and_then(JsonVal::as_u64).unwrap_or(0);
    let not_before_secs = map.get("nbf").and_then(JsonVal::as_u64);
    let nonce = take_opt_str(&mut map, "nonce");
    let preferred_username = take_opt_str(&mut map, "preferred_username");
    let email = take_opt_str(&mut map, "email");
    let groups = match map.remove("groups") {
        Some(JsonVal::StrArray(arr)) => arr,
        _ => Vec::new(),
    };
    Ok(OidcClaims {
        issuer,
        subject,
        audience,
        expires_at_secs,
        issued_at_secs,
        not_before_secs,
        nonce,
        preferred_username,
        email,
        groups,
    })
}

fn take_req_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<String, ClefError> {
    take_opt_str(map, key)
        .ok_or_else(|| ClefError::Federation(format!("missing required JWT claim '{key}'")))
}

fn take_opt_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Option<String> {
    match map.remove(key) {
        Some(JsonVal::Str(s)) => Some(s),
        _ => None,
    }
}

fn parse_flat_json_object(src: &str) -> Result<BTreeMap<String, JsonVal>, ClefError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    skip_ws(bytes, &mut i);
    if bytes.get(i) != Some(&b'{') {
        return Err(ClefError::Federation("expected JSON object".to_owned()));
    }
    i += 1;
    let mut out = BTreeMap::new();
    loop {
        skip_ws(bytes, &mut i);
        if bytes.get(i) == Some(&b'}') {
            i += 1;
            skip_ws(bytes, &mut i);
            if i == bytes.len() {
                return Ok(out);
            }
            return Err(ClefError::Federation(
                "trailing bytes after JSON".to_owned(),
            ));
        }
        let key = parse_json_string(bytes, &mut i)?;
        skip_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return Err(ClefError::Federation("expected ':' in JSON".to_owned()));
        }
        i += 1;
        skip_ws(bytes, &mut i);
        let val = match bytes.get(i) {
            Some(&b'"') => JsonVal::Str(parse_json_string(bytes, &mut i)?),
            Some(&b'[') => JsonVal::StrArray(parse_json_str_array(bytes, &mut i)?),
            Some(b) if b.is_ascii_digit() => JsonVal::Num(parse_json_u64(bytes, &mut i)?),
            _ => {
                return Err(ClefError::Federation(
                    "unsupported JSON value in JWT claim".to_owned(),
                ));
            }
        };
        out.insert(key, val);
        skip_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b'}') => {}
            _ => {
                return Err(ClefError::Federation(
                    "expected ',' or '}' in JSON".to_owned(),
                ));
            }
        }
    }
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while let Some(&b) = bytes.get(*i) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        } else {
            break;
        }
    }
}

fn parse_json_string(bytes: &[u8], i: &mut usize) -> Result<String, ClefError> {
    if bytes.get(*i) != Some(&b'"') {
        return Err(ClefError::Federation("expected JSON string".to_owned()));
    }
    *i += 1;
    let mut raw = Vec::new();
    while let Some(&b) = bytes.get(*i) {
        *i += 1;
        match b {
            b'"' => {
                return String::from_utf8(raw)
                    .map_err(|_| ClefError::Federation("invalid UTF-8 in JSON string".to_owned()));
            }
            b'\\' => {
                let Some(&esc) = bytes.get(*i) else {
                    return Err(ClefError::Federation("unterminated JSON escape".to_owned()));
                };
                *i += 1;
                match esc {
                    b'"' => raw.push(b'"'),
                    b'\\' => raw.push(b'\\'),
                    b'/' => raw.push(b'/'),
                    b'n' => raw.push(b'\n'),
                    b'r' => raw.push(b'\r'),
                    b't' => raw.push(b'\t'),
                    _ => return Err(ClefError::Federation("unsupported JSON escape".to_owned())),
                }
            }
            other => raw.push(other),
        }
    }
    Err(ClefError::Federation("unterminated JSON string".to_owned()))
}

fn parse_json_u64(bytes: &[u8], i: &mut usize) -> Result<u64, ClefError> {
    let start = *i;
    while let Some(&b) = bytes.get(*i) {
        if b.is_ascii_digit() {
            *i += 1;
        } else {
            break;
        }
    }
    let text = core::str::from_utf8(&bytes[start..*i])
        .map_err(|_| ClefError::Federation("invalid JSON number".to_owned()))?;
    text.parse::<u64>()
        .map_err(|_| ClefError::Federation("JSON integer overflow".to_owned()))
}

fn parse_json_str_array(bytes: &[u8], i: &mut usize) -> Result<Vec<String>, ClefError> {
    *i += 1; // consume '['
    let mut items = Vec::new();
    loop {
        skip_ws(bytes, i);
        if bytes.get(*i) == Some(&b']') {
            *i += 1;
            return Ok(items);
        }
        items.push(parse_json_string(bytes, i)?);
        skip_ws(bytes, i);
        match bytes.get(*i) {
            Some(&b',') => *i += 1,
            Some(&b']') => {}
            _ => return Err(ClefError::Federation("expected ',' or ']'".to_owned())),
        }
    }
}

fn percent_encode_basic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let hi = hex_digit(b >> 4);
            let lo = hex_digit(b & 0x0f);
            out.push('%');
            out.push(hi);
            out.push(lo);
        }
    }
    out
}

const fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `input` into RFC 4648 `Base64URL` without `=` padding.
pub fn encode_b64url(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64URL[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

/// Decodes unpadded RFC 4648 `Base64URL` bytes strictly.
pub fn decode_b64url(input: &str) -> Result<Vec<u8>, ClefError> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ClefError::Federation("invalid base64url length".to_owned()));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = b64url_val(chunk[0])?;
        let v1 = b64url_val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk.len() > 2 {
            let v2 = b64url_val(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk.len() > 3 {
                let v3 = b64url_val(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn b64url_val(b: u8) -> Result<u8, ClefError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(ClefError::Federation(
            "invalid base64url character".to_owned(),
        )),
    }
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Pure-Rust FIPS 180-4 SHA-256 (used strictly for standard RFC 7636 PKCE `S256` interoperability).
#[allow(clippy::many_single_char_names)]
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (idx, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_7636_pkce_s256_vector_matches_exactly() {
        // Official RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected);
        assert!(verify_pkce_s256(verifier, expected));
        assert!(!verify_pkce_s256("wrong-verifier", expected));
    }

    #[test]
    fn oidc_eddsa_jwt_round_trip_and_tamper_rejection() -> Result<(), ClefError> {
        let idp_key = SigningKeyPair::generate()?;
        let cfg = OidcProviderConfig::builder("corp-oidc", "https://idp.example.com")
            .client_id("cantus-desktop")
            .signing_key(idp_key.verifying_key())
            .build()?;

        let pending = begin_oidc_login(&cfg)?;
        assert!(
            pending
                .authorization_url
                .contains("code_challenge_method=S256")
        );

        let claims = OidcClaims {
            issuer: "https://idp.example.com".to_owned(),
            subject: "ext-alice-001".to_owned(),
            audience: "cantus-desktop".to_owned(),
            expires_at_secs: 2_000,
            issued_at_secs: 1_000,
            not_before_secs: Some(1_000),
            nonce: Some(pending.nonce.clone()),
            preferred_username: Some("alice".to_owned()),
            email: Some("alice@example.com".to_owned()),
            groups: vec!["engineering".to_owned(), "admins".to_owned()],
        };
        let jwt = sign_oidc_eddsa_jwt(&claims, &idp_key)?;

        let id = verify_oidc_id_token(&cfg, &jwt, Some(&pending.nonce), 1_500)?;
        assert_eq!(id.external_subject, "ext-alice-001");
        assert_eq!(id.groups, vec!["engineering", "admins"]);

        // Wrong nonce rejected.
        assert!(verify_oidc_id_token(&cfg, &jwt, Some("wrong-nonce"), 1_500).is_err());
        // Expired token rejected.
        assert_eq!(
            verify_oidc_id_token(&cfg, &jwt, Some(&pending.nonce), 2_200),
            Err(ClefError::TokenExpired)
        );
        Ok(())
    }
}
