//! `session-bind@openssh.com` (OpenSSH PROTOCOL.agent §1).
//!
//! After key exchange, ssh tells the agent which server it is talking to:
//! `string hostkey`, `string session_id`, `string signature`, `bool
//! is_forwarding`. The signature is the server's signature over the session
//! id, which we verify, so a bound host key is proof the client really
//! completed key exchange with that server.

use serde::Serialize;
use signature::Verifier;
use ssh_key::{HashAlg, PublicKey, Signature};
use thiserror::Error;

use crate::wire::{Reader, WireError};

pub const EXTENSION_NAME: &str = "session-bind@openssh.com";

#[derive(Debug, Error)]
pub enum BindError {
    #[error("malformed session-bind: {0}")]
    Wire(#[from] WireError),
    #[error("malformed host key or signature: {0}")]
    Key(#[from] ssh_key::Error),
    #[error("host key signature over the session id does not verify")]
    BadSignature,
}

#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    /// SHA-256 fingerprint of the server's host key, e.g. `SHA256:…`.
    pub host_key_fingerprint: String,
    #[serde(skip)]
    pub host_key: PublicKey,
    #[serde(skip)]
    pub session_id: Vec<u8>,
    /// True when this hop is agent forwarding rather than a direct login.
    pub forwarded: bool,
}

pub fn parse_and_verify(contents: &[u8]) -> Result<Binding, BindError> {
    let mut r = Reader::new(contents);
    let host_key_blob = r.string()?;
    let session_id = r.string()?.to_vec();
    let signature_blob = r.string()?;
    let forwarded = r.bool()?;
    if session_id.is_empty() || !r.is_empty() {
        return Err(BindError::BadSignature);
    }

    let host_key = PublicKey::from_bytes(host_key_blob)?;
    let signature = Signature::try_from(signature_blob)?;
    Verifier::verify(host_key.key_data(), &session_id, &signature)
        .map_err(|_| BindError::BadSignature)?;

    Ok(Binding {
        host_key_fingerprint: host_key.fingerprint(HashAlg::Sha256).to_string(),
        host_key,
        session_id,
        forwarded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;
    use signature::Signer;
    use ssh_key::{Algorithm, PrivateKey};
    use ssh_key::encoding::Encode;

    fn bind_message(host: &PrivateKey, session_id: &[u8], signed: &[u8]) -> Vec<u8> {
        let sig: Signature = host.try_sign(signed).unwrap();
        let mut w = Writer::new();
        w.string(&host.public_key().to_bytes().unwrap())
            .string(session_id)
            .string(&sig.encode_vec().unwrap())
            .u8(0);
        w.into_inner()
    }

    #[test]
    fn accepts_valid_binding() {
        let host = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let msg = bind_message(&host, b"session-123", b"session-123");
        let b = parse_and_verify(&msg).unwrap();
        assert_eq!(b.session_id, b"session-123");
        assert!(!b.forwarded);
        assert!(b.host_key_fingerprint.starts_with("SHA256:"));
    }

    #[test]
    fn rejects_signature_over_other_data() {
        let host = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let msg = bind_message(&host, b"session-123", b"something else");
        assert!(matches!(parse_and_verify(&msg), Err(BindError::BadSignature)));
    }
}
