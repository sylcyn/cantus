//! Synchronous Windows WebAuthn adapter. The host owns the UI thread.
#![allow(unsafe_code)]
use crate::{Error, PasskeyCreation, PasskeyPrompt, PasskeyResponse};
use cantus_tonic::{SecretBytes, secret::zeroize_slice};
use std::{ptr, slice};
use windows_sys::Win32::{
    Networking::WindowsWebServices::{
        WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, WEBAUTHN_CLIENT_DATA,
        WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
        WEBAUTHN_COSE_CREDENTIAL_PARAMETERS, WEBAUTHN_CREDENTIAL,
        WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CREDENTIALS, WEBAUTHN_HASH_ALGORITHM_SHA_256,
        WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES,
        WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED, WebAuthNAuthenticatorGetAssertion,
        WebAuthNAuthenticatorMakeCredential, WebAuthNFreeAssertion,
        WebAuthNFreeCredentialAttestation, WebAuthNGetApiVersionNumber,
    },
    UI::WindowsAndMessaging::GetForegroundWindow,
};

/// Windows WebAuthn API 7 or newer. Lets Windows offer a security key or phone.
pub struct WindowsPasskeys;

fn wide(value: &str) -> Result<Vec<u16>, Error> {
    if value.contains('\0') {
        return Err(Error::InvalidField);
    }
    Ok(value.encode_utf16().chain([0]).collect())
}

fn len(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::InvalidField)
}

fn client(json: &[u8]) -> Result<WEBAUTHN_CLIENT_DATA, Error> {
    // SAFETY: no arguments or borrowed output.
    if unsafe { WebAuthNGetApiVersionNumber() } < 7 {
        return Err(Error::UnsupportedFeature);
    }
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: len(json.len())?,
        pbClientDataJSON: json.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    })
}

fn descriptor(id: &[u8]) -> Result<WEBAUTHN_CREDENTIAL, Error> {
    Ok(WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: len(id.len())?,
        pbId: id.as_ptr().cast_mut(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    })
}

// SAFETY: callers must hold the owning Windows response for this buffer.
unsafe fn copy(data: *const u8, n: u32, max: u32) -> Result<Vec<u8>, Error> {
    if data.is_null() || n == 0 || n > max {
        return Err(Error::PasskeyPrompt);
    }
    // SAFETY: the API supplies n valid bytes until the response is freed.
    Ok(unsafe { slice::from_raw_parts(data, n as usize) }.to_vec())
}

impl PasskeyPrompt for WindowsPasskeys {
    fn create(
        &self,
        domain: &str,
        user: &[u8; 16],
        label: &str,
        json: &[u8],
        exclude: &[&[u8]],
    ) -> Result<PasskeyCreation, Error> {
        let client = client(json)?;
        let domain = wide(domain)?;
        let name = wide(label)?;
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: 1,
            pwszId: domain.as_ptr(),
            pwszName: domain.as_ptr(),
            ..Default::default()
        };
        let owner = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: 1,
            cbId: 16,
            pbId: user.as_ptr().cast_mut(),
            pwszName: name.as_ptr(),
            pwszDisplayName: name.as_ptr(),
            ..Default::default()
        };
        let mut algorithm = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: 1,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        };
        let algorithms = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: 1,
            pCredentialParameters: &raw mut algorithm,
        };
        let mut ids = exclude
            .iter()
            .map(|id| descriptor(id))
            .collect::<Result<Vec<_>, _>>()?;
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: 7,
            dwTimeoutMilliseconds: 115_000,
            bRequireResidentKey: 1,
            bEnablePrf: 1,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: len(ids.len())?,
                pCredentials: if ids.is_empty() {
                    ptr::null_mut()
                } else {
                    ids.as_mut_ptr()
                },
            },
            ..Default::default()
        };
        let mut result = ptr::null_mut();
        // SAFETY: inputs are read-only and alive through the synchronous call.
        // A successful result belongs to Windows until the paired free below.
        unsafe {
            if WebAuthNAuthenticatorMakeCredential(
                GetForegroundWindow(),
                &raw const rp,
                &raw const owner,
                &raw const algorithms,
                &raw const client,
                &raw const options,
                &raw mut result,
            ) < 0
                || result.is_null()
            {
                return Err(Error::PasskeyPrompt);
            }
            let response = (|| {
                Ok(PasskeyCreation {
                    id: copy((*result).pbCredentialId, (*result).cbCredentialId, 1023)?,
                    attestation: copy(
                        (*result).pbAttestationObject,
                        (*result).cbAttestationObject,
                        16384,
                    )?,
                })
            })();
            WebAuthNFreeCredentialAttestation(result);
            response
        }
    }

    fn get(
        &self,
        domain: &str,
        allow: &[&[u8]],
        json: &[u8],
        salt: &[u8; 32],
    ) -> Result<PasskeyResponse, Error> {
        let client = client(json)?;
        let domain = wide(domain)?;
        let mut ids = allow
            .iter()
            .map(|id| descriptor(id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut input = WEBAUTHN_HMAC_SECRET_SALT {
            cbFirst: 32,
            pbFirst: salt.as_ptr().cast_mut(),
            ..Default::default()
        };
        let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: &raw mut input,
            ..Default::default()
        };
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: 7,
            dwTimeoutMilliseconds: 115_000,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: len(ids.len())?,
                pCredentials: if ids.is_empty() {
                    ptr::null_mut()
                } else {
                    ids.as_mut_ptr()
                },
            },
            pHmacSecretSaltValues: &raw mut salts,
            ..Default::default()
        };
        let mut result = ptr::null_mut();
        // SAFETY: Windows reads the live input descriptors synchronously.
        // Read only fields supported by the returned version and clear the PRF
        // in the owned output buffer before releasing it on every return path.
        unsafe {
            if WebAuthNAuthenticatorGetAssertion(
                GetForegroundWindow(),
                domain.as_ptr(),
                &raw const client,
                &raw const options,
                &raw mut result,
            ) < 0
                || result.is_null()
            {
                return Err(Error::PasskeyPrompt);
            }
            let response = (|| {
                if (*result).dwVersion < 3 {
                    return Err(Error::MissingPrf);
                }
                let secret = (*result).pHmacSecret.as_ref().ok_or(Error::MissingPrf)?;
                if secret.pbFirst.is_null() {
                    return Err(Error::MissingPrf);
                }
                let bytes = slice::from_raw_parts_mut(secret.pbFirst, secret.cbFirst as usize);
                let prf = SecretBytes::from_vec(bytes.to_vec());
                zeroize_slice(bytes);
                if prf.as_slice().len() != 32 {
                    return Err(Error::MissingPrf);
                }
                Ok(PasskeyResponse {
                    id: copy((*result).Credential.pbId, (*result).Credential.cbId, 1023)?,
                    user: copy((*result).pbUserId, (*result).cbUserId, 16)?,
                    data: copy(
                        (*result).pbAuthenticatorData,
                        (*result).cbAuthenticatorData,
                        1024,
                    )?,
                    signature: copy((*result).pbSignature, (*result).cbSignature, 72)?,
                    prf,
                })
            })();
            WebAuthNFreeAssertion(result);
            response
        }
    }
}
