//! A software ES256 authenticator for tests in several crates. Its keys are public constants.
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

pub struct Authenticator {
    seed: u8,
    key: SigningKey,
    /// Signature counter. Stays zero for a synced credential.
    pub counter: Option<u32>,
    /// Reported with a signature. User present and verified by default.
    pub flags: u8,
}

pub struct Signed {
    pub data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Authenticator {
    /// `seed` must not be zero. Two authenticators with one seed are clones.
    pub fn new(seed: u8, counts: bool) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap_or_else(|_| unreachable!());
        Self {
            seed,
            key,
            counter: counts.then_some(0),
            flags: 0x05,
        }
    }

    pub fn id(&self, user: &[u8; 16]) -> Vec<u8> {
        [&[self.seed][..], user].concat()
    }

    fn header(&self, domain: &str, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(domain.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.counter.unwrap_or(0).to_be_bytes());
        data
    }

    /// Attestation object of a new credential.
    pub fn create(&self, domain: &str, user: &[u8; 16]) -> Vec<u8> {
        let mut data = self.header(domain, 0x45);
        data.extend([0; 16]);
        data.extend([0, 17]);
        data.extend(self.id(user));
        let point = self.key.verifying_key().to_sec1_point(false);
        data.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        data.extend(&point.as_bytes()[1..33]);
        data.extend([0x22, 0x58, 32]);
        data.extend(&point.as_bytes()[33..]);
        let mut object = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        object.push(u8::try_from(data.len()).unwrap_or(0));
        object.extend(data);
        object
    }

    /// Sign the client JSON.
    pub fn sign(&mut self, domain: &str, json: &[u8]) -> Signed {
        if let Some(counter) = &mut self.counter {
            *counter += 1;
        }
        let data = self.header(domain, self.flags);
        let mut message = data.clone();
        message.extend(Sha256::digest(json));
        let signature: Signature = self.key.sign(&message);
        Signed {
            data,
            signature: signature.to_der().as_bytes().to_vec(),
        }
    }
}
