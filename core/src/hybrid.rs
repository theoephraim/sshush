//! The per-device key-file recipient: age's standard post-quantum hybrid
//! `mlkem768p256tagv2` recipient (ML-KEM-768 + P-256, HPKE base mode with
//! HKDF-SHA256 and ChaCha20-Poly1305).
//!
//! Encryption only needs the public key, so we use age's own implementation
//! (`age::tagpq::Recipient`). Decryption needs the two private keys, which
//! live in the Secure Enclave, so we implement the receiver side here and
//! ask the platform for exactly two values: the ML-KEM shared secret and the
//! P-256 ECDH shared secret. Everything after that (the hybrid combiner and
//! the HPKE key schedule) happens in Rust.
//!
//! References: draft-irtf-cfrg-hybrid-kems (C2PRI combiner),
//! draft-ietf-hpke-pq (KEM id 0x0050, "MLKEM768-P256"), RFC 9180 §5.1.

use std::str::FromStr;

use age::{DecryptError, Identity};
use age_core::format::{FileKey, Stanza};
use base64::Engine;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use thiserror::Error;
use zeroize::Zeroizing;

pub const STANZA_TAG: &str = "mlkem768p256tagv2";
const STANZA_SALT: &str = "age-encryption.org/mlkem768p256tagv2";
const RECIPIENT_HRP: &str = "age1tagpq";

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const P256_POINT_LEN: usize = 65;
pub const PUBLIC_KEY_LEN: usize = MLKEM768_EK_LEN + P256_POINT_LEN;
pub const ENC_LEN: usize = MLKEM768_CT_LEN + P256_POINT_LEN;

const KEM_LABEL: &[u8] = b"MLKEM768-P256";
const KEM_ID: u16 = 0x0050;
const KDF_ID: u16 = 0x0001; // HKDF-SHA256
const AEAD_ID: u16 = 0x0003; // ChaCha20-Poly1305

#[derive(Debug, Error)]
pub enum HybridError {
    #[error("device public key must be {PUBLIC_KEY_LEN} bytes, got {0}")]
    BadPublicKeyLength(usize),
    #[error("device public key is not a valid P-256 point")]
    BadPoint,
    #[error("age rejected the recipient: {0}")]
    Recipient(&'static str),
}

/// The two shared secrets the Secure Enclave returns.
pub struct SharedSecrets {
    pub ml_kem: Zeroizing<[u8; 32]>,
    pub p256: Zeroizing<[u8; 32]>,
}

/// Implemented by the platform: run ML-KEM-768 decapsulation and P-256 ECDH
/// with this device's Secure Enclave keys. `reason` is shown in the Touch ID
/// prompt.
pub trait DeviceDecapsulator: Send + Sync {
    fn decapsulate(
        &self,
        ml_kem_ciphertext: &[u8],
        p256_ephemeral: &[u8],
        reason: &str,
    ) -> Result<SharedSecrets, String>;
}

/// This device's recipient public key: ML-KEM-768 encapsulation key followed
/// by the uncompressed P-256 point, exactly as age's `age1tagpq` encodes it.
#[derive(Clone, PartialEq, Eq)]
pub struct DevicePublicKey(Vec<u8>);

impl DevicePublicKey {
    pub fn from_parts(ml_kem_ek: &[u8], p256_uncompressed: &[u8]) -> Result<Self, HybridError> {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        bytes.extend_from_slice(ml_kem_ek);
        bytes.extend_from_slice(p256_uncompressed);
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(HybridError::BadPublicKeyLength(bytes.len()));
        }
        p256::PublicKey::from_sec1_bytes(&bytes[MLKEM768_EK_LEN..]).map_err(|_| HybridError::BadPoint)?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn p256_point(&self) -> &[u8] {
        &self.0[MLKEM768_EK_LEN..]
    }

    /// `age1tagpq1…` — usable with the standard `age` tool to encrypt to this device.
    pub fn to_recipient_string(&self) -> String {
        let hrp = bech32::Hrp::parse(RECIPIENT_HRP).expect("valid HRP");
        age_core::primitives::bech32_encode(hrp, &self.0)
    }

    pub fn age_recipient(&self) -> Result<age::tagpq::Recipient, HybridError> {
        age::tagpq::Recipient::from_str(&self.to_recipient_string()).map_err(HybridError::Recipient)
    }

    /// The 4-byte stanza tag age writes so identities can skip stanzas that
    /// aren't theirs without doing any private-key work.
    fn stanza_tag(&self, enc: &[u8]) -> [u8; 4] {
        let mut ikm = enc.to_vec();
        ikm.extend_from_slice(&Sha256::digest(&self.0));
        let (prk, _) = Hkdf::<Sha256>::extract(Some(STANZA_SALT.as_bytes()), &ikm);
        prk[..4].try_into().expect("4 bytes")
    }
}

/// Encrypts `plaintext` to this device. Labels the file post-quantum.
pub fn encrypt_to_device(device: &DevicePublicKey, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let recipient = device.age_recipient().map_err(|e| e.to_string())?;
    age::encrypt(&recipient, plaintext).map_err(|e| e.to_string())
}

/// age `Identity` backed by the Secure Enclave via a [`DeviceDecapsulator`].
pub struct DeviceIdentity<'a> {
    pub public: DevicePublicKey,
    pub decapsulator: &'a dyn DeviceDecapsulator,
    pub reason: String,
}

impl Identity for DeviceIdentity<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != STANZA_TAG || stanza.args.len() != 2 {
            return None;
        }
        let tag = BASE64_STANDARD_NO_PAD.decode(&stanza.args[0]).ok()?;
        let enc = BASE64_STANDARD_NO_PAD.decode(&stanza.args[1]).ok()?;
        if enc.len() != ENC_LEN || tag.as_slice() != self.public.stanza_tag(&enc) {
            // Not for this device (or malformed): let other identities try.
            return None;
        }
        Some(self.open(&enc, &stanza.body))
    }
}

impl DeviceIdentity<'_> {
    fn open(&self, enc: &[u8], body: &[u8]) -> Result<FileKey, DecryptError> {
        let (ct_pq, ct_t) = enc.split_at(MLKEM768_CT_LEN);
        // Validate the ephemeral P-256 point before asking the platform /
        // Secure Enclave to prompt for user presence.
        p256::PublicKey::from_sec1_bytes(ct_t).map_err(|_| DecryptError::DecryptionFailed)?;
        let secrets = self
            .decapsulator
            .decapsulate(ct_pq, ct_t, &self.reason)
            .map_err(|_| DecryptError::DecryptionFailed)?;

        // C2PRI combiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
        let shared = Zeroizing::new(
            Sha3_256::new()
                .chain_update(secrets.ml_kem.as_slice())
                .chain_update(secrets.p256.as_slice())
                .chain_update(ct_t)
                .chain_update(self.public.p256_point())
                .chain_update(KEM_LABEL)
                .finalize(),
        );

        let (key, nonce) = hpke_base_key_schedule(&shared, STANZA_SALT.as_bytes());
        let plaintext = Zeroizing::new(
            ChaCha20Poly1305::new_from_slice(key.as_slice())
                .expect("32-byte key")
                .decrypt(&Nonce::from(nonce), body)
                .map_err(|_| DecryptError::DecryptionFailed)?,
        );
        if plaintext.len() != 16 {
            return Err(DecryptError::DecryptionFailed);
        }
        let mut file_key = Box::new([0u8; 16]);
        file_key.copy_from_slice(&plaintext);
        Ok(FileKey::new(file_key))
    }
}

fn suite_id() -> [u8; 10] {
    let mut id = *b"HPKE\0\0\0\0\0\0";
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..10].copy_from_slice(&AEAD_ID.to_be_bytes());
    id
}

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    Hkdf::<Sha256>::new(Some(salt), &labeled)
}

fn labeled_extract_bytes(salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    prk.to_vec()
}

fn labeled_expand(prk: &Hkdf<Sha256>, label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut labeled = (out.len() as u16).to_be_bytes().to_vec();
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    prk.expand(&labeled, out).expect("output length is small");
}

/// RFC 9180 §5.1 KeySchedule for mode_base (no PSK). Returns (key, base_nonce).
fn hpke_base_key_schedule(shared_secret: &[u8], info: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let psk_id_hash = labeled_extract_bytes(b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract_bytes(b"", b"info_hash", info);
    let mut context = vec![0u8]; // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);

    let secret = labeled_extract(shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    labeled_expand(&secret, b"key", &context, key.as_mut_slice());
    labeled_expand(&secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

/// Software stand-in for the Secure Enclave, for tests and the development
/// binary. Private keys live in ordinary memory: never use this for real keys.
pub mod software {
    use super::*;
    use ml_kem::kem::{Decapsulate, KeyExport};
    use ml_kem::{DecapsulationKey768, Seed};
    use p256::elliptic_curve::sec1::ToSec1Point;

    pub struct SoftwareDevice {
        ml_kem: DecapsulationKey768,
        p256: p256::SecretKey,
    }

    impl SoftwareDevice {
        pub fn generate() -> Self {
            let mut seed = Zeroizing::new([0u8; 64]);
            getrandom::fill(seed.as_mut()).expect("system RNG");
            let ml_kem = DecapsulationKey768::from_seed(Seed::from(*seed));
            let p256 = loop {
                let mut sk = Zeroizing::new([0u8; 32]);
                getrandom::fill(sk.as_mut()).expect("system RNG");
                if let Ok(k) = p256::SecretKey::from_slice(sk.as_ref()) {
                    break k;
                }
            };
            Self { ml_kem, p256 }
        }

        /// 64-byte ML-KEM seed followed by the 32-byte P-256 scalar. Development only.
        pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
            let mut out = Zeroizing::new(self.ml_kem.to_bytes().to_vec());
            out.extend_from_slice(self.p256.to_bytes().as_slice());
            out
        }

        pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != 96 {
                return None;
            }
            let seed: [u8; 64] = bytes[..64].try_into().ok()?;
            let ml_kem = DecapsulationKey768::from_seed(Seed::from(seed));
            let p256 = p256::SecretKey::from_slice(&bytes[64..]).ok()?;
            Some(Self { ml_kem, p256 })
        }

        pub fn public_key(&self) -> DevicePublicKey {
            let ek = self.ml_kem.encapsulation_key().to_bytes();
            let point = self.p256.public_key().to_sec1_point(false);
            DevicePublicKey::from_parts(ek.as_slice(), point.as_bytes()).expect("valid key")
        }
    }

    impl DeviceDecapsulator for SoftwareDevice {
        fn decapsulate(&self, ct_pq: &[u8], ct_t: &[u8], _reason: &str) -> Result<SharedSecrets, String> {
            let ss_pq = self
                .ml_kem
                .decapsulate_slice(ct_pq)
                .map_err(|_| "bad ML-KEM ciphertext".to_string())?;
            let eph = p256::PublicKey::from_sec1_bytes(ct_t).map_err(|_| "bad P-256 point".to_string())?;
            let ss_t = p256::ecdh::diffie_hellman(self.p256.to_nonzero_scalar(), eph.as_affine());
            let mut ml_kem = Zeroizing::new([0u8; 32]);
            ml_kem.copy_from_slice(ss_pq.as_slice());
            let mut p = Zeroizing::new([0u8; 32]);
            p.copy_from_slice(ss_t.raw_secret_bytes().as_slice());
            Ok(SharedSecrets { ml_kem, p256: p })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::software::SoftwareDevice;
    use super::*;

    #[test]
    fn decrypts_what_age_itself_encrypted() {
        let device = SoftwareDevice::generate();
        let public = device.public_key();
        let ciphertext = encrypt_to_device(&public, b"secret key material").unwrap();

        let identity = DeviceIdentity {
            public: public.clone(),
            decapsulator: &device,
            reason: "test".into(),
        };
        let plaintext = age::decrypt(&identity, &ciphertext).unwrap();
        assert_eq!(plaintext, b"secret key material");
    }

    #[test]
    fn other_device_cannot_decrypt() {
        let mine = SoftwareDevice::generate();
        let theirs = SoftwareDevice::generate();
        let ciphertext = encrypt_to_device(&mine.public_key(), b"x").unwrap();
        let identity = DeviceIdentity {
            public: theirs.public_key(),
            decapsulator: &theirs,
            reason: "test".into(),
        };
        assert!(age::decrypt(&identity, &ciphertext).is_err());
    }

    #[test]
    fn recipient_string_round_trips_through_age() {
        let public = SoftwareDevice::generate().public_key();
        let s = public.to_recipient_string();
        assert!(s.starts_with("age1tagpq1"));
        public.age_recipient().unwrap();
    }
}
