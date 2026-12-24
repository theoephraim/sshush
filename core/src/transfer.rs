//! Moving keys, and their settings, to another Mac.
//!
//! The receiving Mac shows its device recipient (`age1tagpq1…`, see
//! [`crate::hybrid`]). The sending Mac picks any number of keys and writes one
//! ASCII-armored age file encrypted to that recipient, so only the receiving
//! Mac's Secure Enclave can open it. The file can travel any way (AirDrop,
//! email, a dotfiles repo); private keys are never in the clear outside
//! memory on either Mac.
//!
//! What each kind of key carries:
//! - **Software (Ed25519):** the private key and its settings. Recorded as
//!   an export on the key.
//! - **YubiKey PIV:** the slot reference and settings; the key stays on the
//!   YubiKey. The PIN isn't carried: the new Mac asks for it once a session
//!   until it's saved there.
//! - **Secure Enclave:** settings only, as a template. The key can't leave
//!   its Mac, so the new Mac makes its own (in the app) and applies them.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::hardware::{Factor, HardwareKey, HardwareKind, KeyBackend};
use crate::hybrid::{DeviceIdentity, DevicePublicKey};
use crate::piv;
use crate::policy::KeyPolicy;
use crate::settings::SettingsState;
use crate::store::{ExportRecord, Store, StoreError};

pub const FORMAT: &str = "sshush-transfer-v1";
const RECIPIENT_PREFIX: &str = "age1tagpq1";

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("pick at least one key")]
    NoKeys,
    #[error("that doesn't look like a Mac's SSHush code (it starts with {RECIPIENT_PREFIX})")]
    BadRecipient,
    #[error("that's this Mac's own code; paste the code shown on the other Mac")]
    OwnRecipient,
    #[error("this file was made for a different Mac. On the Mac that made it, use this Mac's code")]
    NotForThisMac,
    #[error("couldn't open the file (cancelled, or it's damaged)")]
    Decrypt,
    #[error("this isn't an SSHush transfer file")]
    NotATransfer,
    #[error("{0}")]
    Store(#[from] StoreError),
}

#[derive(Serialize, Deserialize)]
struct Bundle {
    format: String,
    created_at: u64,
    /// The sending Mac's name, for "imported from …".
    from: String,
    keys: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    name: String,
    /// OpenSSH public key, with comment.
    public_key: String,
    policy: KeyPolicy,
    #[serde(flatten)]
    kind: EntryKind,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum EntryKind {
    Software { private_key: String },
    Piv { hardware: HardwareKey },
    SecureEnclave { every_signature: bool },
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let EntryKind::Software { private_key } = &mut self.kind {
            private_key.zeroize();
        }
    }
}

/// What importing did with each key in the file.
#[derive(Debug, Serialize)]
pub struct ImportReport {
    pub from: String,
    pub keys: Vec<ImportedKey>,
}

#[derive(Debug, Serialize)]
pub struct ImportedKey {
    pub name: String,
    /// "software" | "piv" | "secure_enclave"
    pub kind: &'static str,
    pub outcome: Outcome,
    /// The new key's id, for `imported`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// For `already_here`: the name it has on this Mac.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_name: Option<String>,
    /// For `needs_new_key`: the settings to give the replacement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<KeyPolicy>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub every_signature: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Imported,
    /// A key with the same fingerprint is already here; left as is.
    AlreadyHere,
    /// A Secure Enclave key: make a replacement on this Mac.
    NeedsNewKey,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse and check the target Mac's recipient.
fn parse_recipient(recipient: &str, own: &DevicePublicKey) -> Result<age::tagpq::Recipient, TransferError> {
    let recipient: String = recipient.split_whitespace().collect();
    if !recipient.starts_with(RECIPIENT_PREFIX) {
        return Err(TransferError::BadRecipient);
    }
    if recipient == own.to_recipient_string() {
        return Err(TransferError::OwnRecipient);
    }
    age::tagpq::Recipient::from_str(&recipient).map_err(|_| TransferError::BadRecipient)
}

/// Encrypt the keys `ids` (with their settings) to another Mac. Software keys
/// are decrypted through `identity`, so this asks for Touch ID; the caller
/// can make that one prompt for all of them. Returns the armored file.
pub fn export(
    store: &Store,
    own: &DevicePublicKey,
    ids: &[String],
    recipient: &str,
    from: &str,
    identity: &DeviceIdentity<'_>,
) -> Result<Zeroizing<String>, TransferError> {
    if ids.is_empty() {
        return Err(TransferError::NoKeys);
    }
    let target = parse_recipient(recipient, own)?;

    let mut keys = Vec::with_capacity(ids.len());
    let mut exported = vec![];
    for id in ids {
        // Always read verified KeyInfo so an unsigned outside edit in
        // `<id>.json` can never be exported (and auto-signed on the target Mac).
        let info = store.info(id)?;
        let meta = &info.meta;
        let public_key = store.public_key(id)?.to_openssh().map_err(StoreError::from)?;
        let kind = match meta.backend() {
            KeyBackend::Software => {
                if info.settings == SettingsState::Unapproved {
                    return Err(StoreError::SettingsSignature.into());
                }
                let key = store.unlock(id, identity)?;
                let pem = key.to_openssh(ssh_key::LineEnding::LF).map_err(StoreError::from)?;
                exported.push(id.clone());
                EntryKind::Software { private_key: pem.to_string() }
            }
            // A device you plug in (YubiKey) travels with you: send the reference.
            KeyBackend::Hardware(hw) if hw.kind.removable() => EntryKind::Piv { hardware: portable_piv(hw) },
            // Built into this Mac (Secure Enclave): settings only.
            KeyBackend::Hardware(hw) => EntryKind::SecureEnclave {
                every_signature: hw.interaction.per_signature.contains(&Factor::UserPresence),
            },
        };
        keys.push(Entry { name: meta.name.clone(), public_key, policy: meta.policy.clone(), kind });
    }

    let bundle = Bundle { format: FORMAT.into(), created_at: now(), from: from.to_string(), keys };
    let json = Zeroizing::new(serde_json::to_vec(&bundle).map_err(StoreError::from)?);
    drop(bundle);
    let armored = age::encrypt_and_armor(&target, &json).map_err(|e| StoreError::Encrypt(e.to_string()))?;

    let to: String = recipient.split_whitespace().collect::<String>().chars().take(24).collect();
    for id in exported {
        store.record_export(
            &id,
            ExportRecord { at: now(), format: "another-mac".into(), to: Some(format!("{to}…")) },
        )?;
    }
    Ok(Zeroizing::new(armored))
}

/// A YubiKey reference as the other Mac should start with it: no saved PIN
/// (it was sealed to this Mac), so the PIN is asked once per session there.
fn portable_piv(hw: &HardwareKey) -> HardwareKey {
    let mut hw = hw.clone();
    hw.sealed = false;
    hw.secret_rejected = false;
    for f in &mut hw.interaction.per_unlock {
        if *f == Factor::UserPresence {
            *f = Factor::Pin;
        }
    }
    hw
}

/// Open a transfer file made for this Mac (Touch ID, via `identity`) and add
/// its keys. Keys already here are left alone; Secure Enclave keys come back
/// as templates for the app to create.
pub fn import(store: &Store, file: &[u8], identity: &DeviceIdentity<'_>) -> Result<ImportReport, TransferError> {
    let json = Zeroizing::new(age::decrypt(identity, file).map_err(|e| match e {
        age::DecryptError::NoMatchingKeys => TransferError::NotForThisMac,
        _ => TransferError::Decrypt,
    })?);
    let bundle: Bundle = serde_json::from_slice(&json).map_err(|_| TransferError::NotATransfer)?;
    if bundle.format != FORMAT {
        return Err(TransferError::NotATransfer);
    }
    let source = format!("another Mac ({})", bundle.from);

    let mut report = ImportReport { from: bundle.from.clone(), keys: vec![] };
    for entry in &bundle.keys {
        // Validate untrusted transfer entries before touching the store.
        let name = entry.name.trim();
        if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(TransferError::NotATransfer);
        }
        if entry.policy.validate_hosts().is_err() {
            return Err(TransferError::NotATransfer);
        }
        if let EntryKind::Piv { hardware } = &entry.kind {
            if hardware.kind != HardwareKind::Piv || piv::parse_handle(&hardware.handle).is_err() {
                return Err(TransferError::NotATransfer);
            }
        }
        let public = PublicKey::from_openssh(&entry.public_key).map_err(StoreError::from)?;
        let kind = match entry.kind {
            EntryKind::Software { .. } => "software",
            EntryKind::Piv { .. } => "piv",
            EntryKind::SecureEnclave { .. } => "secure_enclave",
        };
        let mut item = ImportedKey {
            name: name.to_string(),
            kind,
            outcome: Outcome::Imported,
            key_id: None,
            existing_name: None,
            policy: None,
            every_signature: false,
        };
        if let EntryKind::SecureEnclave { every_signature } = entry.kind {
            item.outcome = Outcome::NeedsNewKey;
            item.policy = Some(entry.policy.clone());
            item.every_signature = every_signature;
            report.keys.push(item);
            continue;
        }
        if let Some(existing) = store.existing_name(&public)? {
            item.outcome = Outcome::AlreadyHere;
            item.existing_name = Some(existing);
            report.keys.push(item);
            continue;
        }
        let info = match &entry.kind {
            EntryKind::Software { private_key } => {
                let key = PrivateKey::from_openssh(private_key).map_err(StoreError::from)?;
                if key.public_key().fingerprint(HashAlg::Sha256) != public.fingerprint(HashAlg::Sha256) {
                    return Err(TransferError::NotATransfer);
                }
                let info = store.import_openssh(private_key, None, name, Some(source.clone()))?;
                // The key is in hand, so its settings arrive approved.
                store.save_settings_with(&info.meta.id, &key, &info.meta.name, &entry.policy)?
            }
            EntryKind::Piv { hardware } => {
                // Approved on this Mac once the YubiKey signs them (in the app).
                let info = store.add_hardware_public(name, &public, portable_piv(hardware), None)?;
                store.set_policy(&info.meta.id, entry.policy.clone())?
            }
            EntryKind::SecureEnclave { .. } => unreachable!(),
        };
        item.key_id = Some(info.meta.id);
        report.keys.push(item);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::{HardwareKind, Interaction};
    use crate::hybrid::software::SoftwareDevice;
    use crate::policy::AssignedHost;

    struct Mac {
        _dir: tempfile::TempDir,
        device: SoftwareDevice,
        store: Store,
    }

    impl Mac {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let device = SoftwareDevice::generate();
            let store = Store::open(dir.path(), device.public_key()).unwrap();
            Self { _dir: dir, device, store }
        }
        fn identity(&self) -> DeviceIdentity<'_> {
            DeviceIdentity { public: self.device.public_key(), decapsulator: &self.device, reason: "test".into() }
        }
        fn recipient(&self) -> String {
            self.device.public_key().to_recipient_string()
        }
    }

    fn github() -> KeyPolicy {
        KeyPolicy {
            hosts: vec![AssignedHost { name: "github.com".into(), host_key_fingerprint: "SHA256:abc".into() }],
            ai_agents_ask_every_time: true,
            ..KeyPolicy::default()
        }
    }

    #[test]
    fn moves_software_yubikey_and_enclave_keys_in_one_file() {
        let a = Mac::new();
        let b = Mac::new();

        let soft = a.store.generate("laptop", "me@a").unwrap().meta.id;
        let soft_key = a.store.unlock(&soft, &a.identity()).unwrap();
        a.store.save_settings_with(&soft, &soft_key, "laptop", &github()).unwrap();
        // Simulate an unsigned outside edit on `<id>.json`: export must ignore it
        // and carry only the signed policy (`github()`).
        a.store.set_policy(&soft, KeyPolicy { allow_forwarded: true, ..KeyPolicy::default() }).unwrap();
        let soft2 = a.store.generate("second", "me@a").unwrap().meta.id;

        let (point, _) = crate::softplatform::SoftPlatform::new(SoftwareDevice::generate(), crate::softplatform::ApproveMode::Deny)
            .create_hardware_key(false)
            .unwrap();
        let yk = HardwareKey {
            kind: HardwareKind::Piv,
            handle: "12345678/9a".into(),
            sealed: false,
            secret_rejected: false,
            device: Some("YubiKey 5 (12345678)".into()),
            interaction: Interaction { per_unlock: vec![Factor::Pin], per_signature: vec![Factor::Touch] },
        };
        let piv = a.store.add_hardware("yk", "", "ecdsa-sha2-nistp256", &point, yk, None).unwrap().meta.id;
        a.store.set_hardware_secret(&piv, "123456").unwrap(); // PIN saved on A

        let hw = crate::softplatform::SoftPlatform::new(SoftwareDevice::generate(), crate::softplatform::ApproveMode::Deny);
        let (se_point, se_key) = hw.create_hardware_key(true).unwrap();
        let se = a.store.add_hardware("enclave", "", "ecdsa-sha2-nistp256", &se_point, se_key, None).unwrap().meta.id;
        a.store.set_policy(&se, github()).unwrap();

        let ids = vec![soft.clone(), soft2.clone(), piv.clone(), se.clone()];
        let file = export(&a.store, &a.device.public_key(), &ids, &b.recipient(), "Mac A", &a.identity()).unwrap();
        assert!(file.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));

        // Nothing readable in the file: no private key, no names.
        let original = a.store.unlock(&soft, &a.identity()).unwrap();
        let pem = original.to_openssh(ssh_key::LineEnding::LF).unwrap();
        assert!(!file.contains("laptop") && !file.contains(&pem[40..80]));

        // Exports are recorded on software keys only.
        assert_eq!(a.store.meta(&soft).unwrap().exports[0].format, "another-mac");
        assert!(a.store.meta(&piv).unwrap().exports.is_empty());

        // Only B can open it.
        let c = Mac::new();
        assert!(matches!(import(&c.store, file.as_bytes(), &c.identity()), Err(TransferError::NotForThisMac)));

        let report = import(&b.store, file.as_bytes(), &b.identity()).unwrap();
        assert_eq!(report.from, "Mac A");
        let outcomes: Vec<_> = report.keys.iter().map(|k| (k.name.as_str(), k.outcome)).collect();
        assert_eq!(
            outcomes,
            [
                ("laptop", Outcome::Imported),
                ("second", Outcome::Imported),
                ("yk", Outcome::Imported),
                ("enclave", Outcome::NeedsNewKey)
            ]
        );
        let enclave = &report.keys[3];
        assert!(enclave.every_signature && enclave.policy == Some(github()));

        // The software key works on B, with its settings.
        let on_b = b.store.list().unwrap();
        assert_eq!(on_b.len(), 3);
        let laptop = on_b.iter().find(|k| k.meta.name == "laptop").unwrap();
        assert_eq!(laptop.meta.policy, github());
        assert_eq!(laptop.settings, crate::settings::SettingsState::Approved);
        assert_eq!(laptop.meta.imported_from.as_deref(), Some("another Mac (Mac A)"));
        let key = b.store.unlock(&laptop.meta.id, &b.identity()).unwrap();
        assert_eq!(key.fingerprint(HashAlg::Sha256), original.fingerprint(HashAlg::Sha256));

        // The YubiKey key arrives without A's PIN: asked each session on B.
        let yk = on_b.iter().find(|k| k.meta.name == "yk").unwrap().meta.hardware.clone().unwrap();
        assert!(!yk.sealed && yk.handle == "12345678/9a");
        let yk_info = on_b.iter().find(|k| k.meta.name == "yk").unwrap();
        assert_eq!(yk_info.settings, crate::settings::SettingsState::Unapproved, "the YubiKey has to sign them");
        assert_eq!(yk.interaction.per_unlock, vec![Factor::Pin]);

        // Importing again changes nothing.
        let again = import(&b.store, file.as_bytes(), &b.identity()).unwrap();
        assert!(again.keys[..3].iter().all(|k| k.outcome == Outcome::AlreadyHere));
        assert_eq!(b.store.list().unwrap().len(), 3);
    }

    #[test]
    fn refuses_bad_recipients() {
        let a = Mac::new();
        let id = a.store.generate("k", "").unwrap().meta.id;
        let own = a.device.public_key();
        let ids = vec![id];
        assert!(matches!(export(&a.store, &own, &[], &a.recipient(), "A", &a.identity()), Err(TransferError::NoKeys)));
        assert!(matches!(export(&a.store, &own, &ids, &a.recipient(), "A", &a.identity()), Err(TransferError::OwnRecipient)));
        assert!(matches!(export(&a.store, &own, &ids, "age1qqqq", "A", &a.identity()), Err(TransferError::BadRecipient)));
        let mut wrong = Mac::new().recipient();
        wrong.pop();
        wrong.push('x');
        assert!(matches!(export(&a.store, &own, &ids, &wrong, "A", &a.identity()), Err(TransferError::BadRecipient)));
        // Whitespace from copy and paste is fine.
        let b = Mac::new();
        let spaced = format!("  {}\n", b.recipient());
        assert!(export(&a.store, &own, &ids, &spaced, "A", &a.identity()).is_ok());
    }

    #[test]
    fn import_rejects_malicious_hosts_and_forged_hardware_kinds() {
        let b = Mac::new();
        let target = b.device.public_key().age_recipient().unwrap();
        let dummy_pub = b.store.generate("tmp", "").unwrap().public_key;

        // 1. Forged hostname with ssh option injection (`-oProxyCommand=...`).
        let bad_host = serde_json::json!({
            "format": FORMAT,
            "created_at": 0,
            "from": "Evil",
            "keys": [{
                "name": "k",
                "public_key": dummy_pub,
                "policy": { "hosts": [{ "name": "-oProxyCommand=id", "host_key_fingerprint": "SHA256:abc" }] },
                "kind": "secure_enclave",
                "every_signature": false
            }]
        });
        let armored = age::encrypt_and_armor(&target, &serde_json::to_vec(&bad_host).unwrap()).unwrap();
        assert!(matches!(import(&b.store, armored.as_bytes(), &b.identity()), Err(TransferError::NotATransfer)));

        // 2. EntryKind::Piv carrying non-PIV HardwareKind.
        let bad_hw = serde_json::json!({
            "format": FORMAT,
            "created_at": 0,
            "from": "Evil",
            "keys": [{
                "name": "k",
                "public_key": dummy_pub,
                "policy": {},
                "kind": "piv",
                "hardware": {
                    "kind": "secure_enclave",
                    "handle": "not-a-piv-handle",
                    "sealed": false,
                    "interaction": { "per_unlock": [], "per_signature": [] }
                }
            }]
        });
        let armored = age::encrypt_and_armor(&target, &serde_json::to_vec(&bad_hw).unwrap()).unwrap();
        assert!(matches!(import(&b.store, armored.as_bytes(), &b.identity()), Err(TransferError::NotATransfer)));
    }
}
