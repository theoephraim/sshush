//! Work out what a sign request is for, from the data being signed.
//!
//! - SSH user authentication (RFC 4252 §7): `string session_id`,
//!   `byte SSH_MSG_USERAUTH_REQUEST (50)`, `string user`, `string service`,
//!   `string "publickey"`, `boolean TRUE`, `string alg`, `string key`.
//!   OpenSSH ≥ 8.9 uses method `publickey-hostbound-v00@openssh.com`, which
//!   appends `string server_host_key` (PROTOCOL §2.5).
//! - SSHSIG (OpenSSH PROTOCOL.sshsig): the signed blob starts with the magic
//!   `SSHSIG`, then `string namespace`, `string reserved`, `string hash_alg`,
//!   `string H(message)`. Git commit signing uses namespace `git`.

use serde::{Deserialize, Serialize};

use crate::wire::Reader;

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// Logging in to a server.
    Auth {
        user: String,
        #[serde(skip, default)]
        session_id: Vec<u8>,
        /// For host-bound logins: the server host key the client put in the
        /// signed data. Must match the `session-bind` host key.
        #[serde(skip, default)]
        hostbound_key: Option<Vec<u8>>,
        /// The public key blob inside `SSH_MSG_USERAUTH_REQUEST`. Must match
        /// the signing key requested in `SSH_AGENTC_SIGN_REQUEST`.
        #[serde(skip, default)]
        public_key: Option<Vec<u8>>,
    },
    /// Signing data with `ssh-keygen -Y sign` (git commits use namespace "git").
    Sshsig { namespace: String },
    Unknown,
}

pub fn classify(data: &[u8]) -> Operation {
    if let Some(op) = parse_sshsig(data) {
        return op;
    }
    parse_auth(data).unwrap_or(Operation::Unknown)
}

fn parse_sshsig(data: &[u8]) -> Option<Operation> {
    let rest = data.strip_prefix(SSHSIG_MAGIC)?;
    let mut r = Reader::new(rest);
    let namespace = String::from_utf8(r.string().ok()?.to_vec()).ok()?;
    let reserved = r.string().ok()?;
    let hash_alg = r.string().ok()?;
    let hash = r.string().ok()?;
    // Enforce OpenSSH PROTOCOL.sshsig invariants: non-empty namespace, empty
    // reserved field, and a recognized hash algorithm with matching digest size.
    let valid_hash = match hash_alg {
        b"sha256" => hash.len() == 32,
        b"sha512" => hash.len() == 64,
        _ => false,
    };
    if namespace.is_empty() || !reserved.is_empty() || !valid_hash || !r.is_empty() {
        return None;
    }
    Some(Operation::Sshsig { namespace })
}

fn parse_auth(data: &[u8]) -> Option<Operation> {
    let mut r = Reader::new(data);
    let session_id = r.string().ok()?.to_vec();
    if session_id.is_empty() || r.u8().ok()? != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = String::from_utf8(r.string().ok()?.to_vec()).ok()?;
    // RFC 4252 §7: SSH userauth is always for the "ssh-connection" service.
    if r.string().ok()? != b"ssh-connection" {
        return None;
    }
    let hostbound = match r.string().ok()? {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if !r.bool().ok()? {
        return None;
    }
    let _alg = r.string().ok()?;
    let public_key = r.string().ok()?.to_vec();
    let hostbound_key = if hostbound { Some(r.string().ok()?.to_vec()) } else { None };
    r.is_empty().then_some(Operation::Auth {
        user,
        session_id,
        hostbound_key,
        public_key: Some(public_key),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    #[test]
    fn detects_git_sshsig() {
        let mut w = Writer::new();
        w.raw(b"SSHSIG").string(b"git").string(b"").string(b"sha512").string(&[0u8; 64]);
        assert_eq!(
            classify(&w.into_inner()),
            Operation::Sshsig { namespace: "git".into() }
        );
    }

    #[test]
    fn detects_userauth() {
        let mut w = Writer::new();
        w.string(&[1, 2, 3])
            .u8(50)
            .string(b"git")
            .string(b"ssh-connection")
            .string(b"publickey")
            .u8(1)
            .string(b"ssh-ed25519")
            .string(b"keyblob");
        assert_eq!(
            classify(&w.into_inner()),
            Operation::Auth {
                user: "git".into(),
                session_id: vec![1, 2, 3],
                hostbound_key: None,
                public_key: Some(b"keyblob".to_vec()),
            }
        );
    }

    #[test]
    fn detects_hostbound_userauth() {
        let mut w = Writer::new();
        w.string(&[9])
            .u8(50)
            .string(b"git")
            .string(b"ssh-connection")
            .string(b"publickey-hostbound-v00@openssh.com")
            .u8(1)
            .string(b"ssh-ed25519")
            .string(b"keyblob")
            .string(b"hostkeyblob");
        assert_eq!(
            classify(&w.into_inner()),
            Operation::Auth {
                user: "git".into(),
                session_id: vec![9],
                hostbound_key: Some(b"hostkeyblob".to_vec()),
                public_key: Some(b"keyblob".to_vec()),
            }
        );
    }

    #[test]
    fn rejects_malformed_sshsig_and_non_connection_auth() {
        // Non-empty reserved or bad hash length isn't valid SSHSIG.
        let mut w = Writer::new();
        w.raw(b"SSHSIG").string(b"git").string(b"extra").string(b"sha512").string(&[0u8; 64]);
        assert_eq!(classify(&w.into_inner()), Operation::Unknown);

        let mut w = Writer::new();
        w.raw(b"SSHSIG").string(b"git").string(b"").string(b"sha512").string(&[0u8; 10]);
        assert_eq!(classify(&w.into_inner()), Operation::Unknown);

        // Non-ssh-connection service isn't classified as Auth.
        let mut w = Writer::new();
        w.string(&[1])
            .u8(50)
            .string(b"git")
            .string(b"other-service")
            .string(b"publickey")
            .u8(1)
            .string(b"ssh-ed25519")
            .string(b"keyblob");
        assert_eq!(classify(&w.into_inner()), Operation::Unknown);
    }

    #[test]
    fn anything_else_is_unknown() {
        assert_eq!(classify(b"random bytes"), Operation::Unknown);
        assert_eq!(classify(b""), Operation::Unknown);
    }
}
