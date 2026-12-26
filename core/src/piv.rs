//! YubiKey PIV keys: the private key stays on the YubiKey; SSHush sends it
//! the hash to sign over PC/SC (`PCSC.framework` on macOS, pcsc-lite on
//! Linux) and gets the signature back.
//!
//! Only what an SSH agent needs is implemented: find YubiKeys, read a slot's
//! public key and policies, check a PIN, sign. Keys are made with Yubico's
//! tools (`ykman piv keys generate`) or by `yubikey-agent`; SSHush uses them
//! where they are.
//!
//! Handle (`HardwareKey::handle`): `"<serial>/<slot hex>"`, e.g.
//! `"12345678/9a"`. Not secret. The PIN, if the slot needs one, is the
//! key's *sealed secret*: stored encrypted to the device key in `<id>.age`
//! and opened by the usual Touch ID unlock (`agent.rs`), so it's typed once,
//! at setup.
//!
//! Every signature runs in one PC/SC transaction: select the PIV applet,
//! verify the PIN, sign, then **reset the card**. Resetting clears the
//! verified-PIN state, so another process can't sign on the back of our PIN
//! check once we're done. (It also clears the PIN state of other PIV tools
//! sharing the YubiKey, e.g. `yubikey-agent`; they ask again.)
//!
//! A wrong PIN is never retried: the YubiKey blocks PIV after 3 wrong tries.
//! [`HardwareError::SecretRejected`] makes the agent stop using the saved PIN
//! until it's entered again in the app.

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hardware::{Factor, HardwareError, HardwareKey, HardwareKind, HardwareSignRequest, Interaction};

/// PIV applet id.
const PIV_AID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x08];

const INS_SELECT: u8 = 0xA4;
const INS_VERIFY: u8 = 0x20;
const INS_GENERAL_AUTHENTICATE: u8 = 0x87;
const INS_GET_DATA: u8 = 0xCB;
const INS_GET_RESPONSE: u8 = 0xC0;
/// Yubico extensions.
const INS_GET_VERSION: u8 = 0xFD;
const INS_GET_SERIAL: u8 = 0xF8;
const INS_GET_METADATA: u8 = 0xF7;

const SW_OK: u16 = 0x9000;
const SW_NOT_FOUND: u16 = 0x6A82;
/// "Referenced data not found": what a YubiKey 5 answers for an empty slot.
const SW_DATA_NOT_FOUND: u16 = 0x6A88;
const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
const SW_SECURITY_STATUS: u16 = 0x6982;
const SW_AUTH_BLOCKED: u16 = 0x6983;

/// Cap response chaining (`61xx` → GET RESPONSE) against misbehaving cards.
const MAX_RESPONSE_CHUNKS: usize = 64;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
/// Maximum payload length representable with a 2-byte BER-TLV length (`0x82`).
const MAX_TLV_LEN: usize = 65_000;

/// Slots that can hold a key: the four standard ones and the 20 retired
/// key-management slots.
pub const SLOTS: [u8; 24] = [
    0x9a, 0x9c, 0x9d, 0x9e, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90,
    0x91, 0x92, 0x93, 0x94, 0x95,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PivError {
    #[error("no YubiKey found")]
    NoDevice,
    #[error("no YubiKey with serial number {0} is plugged in")]
    NotPresent(u32),
    #[error("wrong PIN ({0} {word} left before the YubiKey locks its PIV keys)", word = if *.0 == 1 { "try" } else { "tries" })]
    WrongPin(u8),
    #[error("the YubiKey's PIN is blocked (too many wrong tries); unblock it with the PUK using Yubico's tools")]
    PinBlocked,
    #[error("the YubiKey wants its PIN for this key")]
    PinRequired,
    #[error("the YubiKey wasn't touched in time")]
    TouchTimeout,
    #[error("slot {0:02x} has no key")]
    EmptySlot(u8),
    #[error("slot {0:02x} holds a {1} key, which SSHush can't use (P-256 or Ed25519 only)")]
    UnsupportedAlgorithm(u8, &'static str),
    #[error("bad handle {0:?}")]
    BadHandle(String),
    #[error("smart card error: {0}")]
    Transport(String),
    #[error("unexpected answer from the YubiKey: {0}")]
    Protocol(String),
}

impl From<PivError> for HardwareError {
    fn from(e: PivError) -> Self {
        match e {
            PivError::NoDevice | PivError::NotPresent(_) => HardwareError::Unavailable(e.to_string()),
            // The saved PIN was refused: never send it again.
            PivError::WrongPin(_) | PivError::PinBlocked => HardwareError::SecretRejected(e.to_string()),
            _ => HardwareError::Failed(e.to_string()),
        }
    }
}

/// Key algorithm in a slot (PIV algorithm ids).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PivAlgorithm {
    EccP256,
    EccP384,
    Ed25519,
    Rsa,
    Other,
}

impl PivAlgorithm {
    fn from_id(id: u8) -> Self {
        match id {
            0x11 => Self::EccP256,
            0x14 => Self::EccP384,
            0xE0 => Self::Ed25519,
            0x05..=0x07 | 0x16 | 0x17 => Self::Rsa,
            _ => Self::Other,
        }
    }

    fn id(self) -> Option<u8> {
        match self {
            Self::EccP256 => Some(0x11),
            Self::EccP384 => Some(0x14),
            Self::Ed25519 => Some(0xE0),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::EccP256 => "P-256",
            Self::EccP384 => "P-384",
            Self::Ed25519 => "Ed25519",
            Self::Rsa => "RSA",
            Self::Other => "unknown",
        }
    }

    /// The SSH key type SSHush uses it as; None = not supported.
    pub fn ssh_algorithm(self) -> Option<&'static str> {
        match self {
            Self::EccP256 => Some("ecdsa-sha2-nistp256"),
            Self::Ed25519 => Some("ssh-ed25519"),
            _ => None,
        }
    }
}

/// When the YubiKey wants the PIN for a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PinPolicy {
    Never,
    /// Once per card session (SSHush verifies it before every signature anyway).
    Once,
    Always,
}

/// When the YubiKey wants a touch for a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchPolicy {
    Never,
    Always,
    /// A touch is good for 15 seconds.
    Cached,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotInfo {
    /// e.g. "9a".
    pub slot: String,
    /// What the slot is conventionally for, e.g. "Authentication".
    pub label: String,
    pub algorithm: PivAlgorithm,
    /// SSH key type, if SSHush can use the key.
    pub ssh_algorithm: Option<&'static str>,
    /// Native public key: SEC1 point (EC) or 32 bytes (Ed25519), base64.
    #[serde(serialize_with = "b64")]
    pub public_key: Vec<u8>,
    pub pin_policy: PinPolicy,
    pub touch_policy: TouchPolicy,
    /// False if policies are the slot's defaults, guessed because the
    /// YubiKey couldn't report them.
    pub policies_known: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CardInfo {
    pub serial: u32,
    /// Firmware, e.g. "5.4.3".
    pub version: String,
    pub reader: String,
    /// e.g. "YubiKey 5 (12345678)".
    pub label: String,
    /// Slots that hold a key.
    pub slots: Vec<SlotInfo>,
    /// PIN tries left, if the YubiKey says without using one.
    pub pin_retries: Option<u8>,
}

fn b64<S: serde::Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
    use base64::Engine;
    s.serialize_str(&base64::prelude::BASE64_STANDARD.encode(data))
}

pub fn slot_label(slot: u8) -> &'static str {
    match slot {
        0x9a => "Authentication",
        0x9c => "Digital Signature",
        0x9d => "Key Management",
        0x9e => "Card Authentication",
        _ => "Retired Key Management",
    }
}

/// `"12345678/9a"` ↔ (serial, slot).
pub fn handle(serial: u32, slot: u8) -> String {
    format!("{serial}/{slot:02x}")
}

pub fn parse_handle(h: &str) -> Result<(u32, u8), PivError> {
    let bad = || PivError::BadHandle(h.to_string());
    let (serial, slot) = h.split_once('/').ok_or_else(bad)?;
    let serial = serial.parse().map_err(|_| bad())?;
    let slot = u8::from_str_radix(slot, 16).map_err(|_| bad())?;
    if !SLOTS.contains(&slot) {
        return Err(bad());
    }
    Ok((serial, slot))
}

// MARK: Transport

/// Sends one APDU, returns the response data and status word.
pub trait Transport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), PivError>;
}

/// The PIV applet on one card, over a transport that's already exclusive
/// (a PC/SC transaction).
pub struct Piv<T: Transport> {
    t: T,
}

impl<T: Transport> Piv<T> {
    /// Selects the PIV applet.
    pub fn select(t: T) -> Result<Self, PivError> {
        let mut piv = Piv { t };
        let (_, sw) = piv.command(0x00, INS_SELECT, 0x04, 0x00, &PIV_AID)?;
        if sw != SW_OK {
            return Err(PivError::Protocol(format!("no PIV applet (status {sw:04x})")));
        }
        Ok(piv)
    }

    pub fn into_inner(self) -> T {
        self.t
    }

    /// One command, with command chaining for long data and response
    /// chaining (`61xx` → GET RESPONSE).
    fn command(&mut self, cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<(Vec<u8>, u16), PivError> {
        let mut chunks: Vec<&[u8]> = data.chunks(255).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        let mut answer = (vec![], 0);
        for (i, chunk) in chunks.iter().enumerate() {
            // Zeroize the APDU buffer on drop so PIN bytes from INS_VERIFY
            // don't linger in heap memory.
            let mut apdu = zeroize::Zeroizing::new(Vec::with_capacity(5 + chunk.len()));
            apdu.extend_from_slice(&[if i < last { cla | 0x10 } else { cla }, ins, p1, p2]);
            if !chunk.is_empty() {
                apdu.push(chunk.len() as u8);
                apdu.extend_from_slice(chunk);
            }
            answer = self.t.transmit(&apdu)?;
            if i < last && answer.1 != SW_OK {
                return Ok(answer);
            }
        }
        let (mut out, mut sw) = answer;
        let mut rounds = 0;
        while sw >> 8 == 0x61 {
            rounds += 1;
            if rounds > MAX_RESPONSE_CHUNKS || out.len() >= MAX_RESPONSE_BYTES {
                return Err(PivError::Protocol("response from the YubiKey is too long".into()));
            }
            let (more, next) = self.t.transmit(&[0x00, INS_GET_RESPONSE, 0x00, 0x00, sw as u8])?;
            out.extend_from_slice(&more);
            sw = next;
        }
        Ok((out, sw))
    }

    fn ok(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>, PivError> {
        let (out, sw) = self.command(0x00, ins, p1, p2, data)?;
        if sw != SW_OK {
            return Err(PivError::Protocol(format!("instruction {ins:02x} failed with status {sw:04x}")));
        }
        Ok(out)
    }

    pub fn version(&mut self) -> Result<(u8, u8, u8), PivError> {
        let v = self.ok(INS_GET_VERSION, 0, 0, &[])?;
        match v[..] {
            [a, b, c, ..] => Ok((a, b, c)),
            _ => Err(PivError::Protocol("short version".into())),
        }
    }

    pub fn serial(&mut self) -> Result<u32, PivError> {
        let s = self.ok(INS_GET_SERIAL, 0, 0, &[])?;
        let bytes: [u8; 4] = s.get(..4).and_then(|b| b.try_into().ok()).ok_or_else(|| PivError::Protocol("short serial".into()))?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// PIN tries left, without using one (VERIFY with no data).
    pub fn pin_retries(&mut self) -> Result<Option<u8>, PivError> {
        let (_, sw) = self.command(0x00, INS_VERIFY, 0x00, 0x80, &[])?;
        Ok(match sw {
            SW_OK => None, // already verified in this card session
            SW_AUTH_BLOCKED => Some(0),
            sw if sw & 0xFFF0 == 0x63C0 => Some((sw & 0x0F) as u8),
            _ => None,
        })
    }

    pub fn verify_pin(&mut self, pin: &str) -> Result<(), PivError> {
        let pin = pin.as_bytes();
        if pin.len() < 6 || pin.len() > 8 {
            // The YubiKey would count this as a wrong try.
            return Err(PivError::Protocol("a PIV PIN has 6 to 8 characters".into()));
        }
        let mut padded = zeroize::Zeroizing::new([0xFFu8; 8]);
        padded[..pin.len()].copy_from_slice(pin);
        let (_, sw) = self.command(0x00, INS_VERIFY, 0x00, 0x80, padded.as_ref())?;
        match sw {
            SW_OK => Ok(()),
            SW_AUTH_BLOCKED => Err(PivError::PinBlocked),
            sw if sw & 0xFFF0 == 0x63C0 => match sw & 0x0F {
                0 => Err(PivError::PinBlocked),
                n => Err(PivError::WrongPin(n as u8)),
            },
            sw => Err(PivError::Protocol(format!("PIN check failed with status {sw:04x}"))),
        }
    }

    /// The key in `slot`, or None if it's empty.
    pub fn slot(&mut self, slot: u8) -> Result<Option<SlotInfo>, PivError> {
        let (meta, sw) = self.command(0x00, INS_GET_METADATA, 0x00, slot, &[])?;
        match sw {
            SW_OK => return parse_metadata(slot, &meta).map(Some),
            SW_NOT_FOUND | SW_DATA_NOT_FOUND => return Ok(None),
            // Firmware before 5.3 has no metadata: read the certificate.
            SW_INS_NOT_SUPPORTED => {}
            sw => return Err(PivError::Protocol(format!("metadata for slot {slot:02x}: status {sw:04x}"))),
        }
        let Some(object) = cert_object(slot) else { return Ok(None) };
        let mut req = vec![0x5C, 0x03];
        req.extend_from_slice(&object);
        let (cert, sw) = self.command(0x00, INS_GET_DATA, 0x3F, 0xFF, &req)?;
        if sw != SW_OK {
            return Ok(None);
        }
        let Some(point) = find_p256_spki(&cert) else { return Ok(None) };
        let (pin_policy, touch_policy) = default_policies(slot);
        Ok(Some(SlotInfo {
            slot: format!("{slot:02x}"),
            label: slot_label(slot).into(),
            algorithm: PivAlgorithm::EccP256,
            ssh_algorithm: PivAlgorithm::EccP256.ssh_algorithm(),
            public_key: point,
            pin_policy,
            touch_policy,
            policies_known: false,
        }))
    }

    /// Sign `data` (the full message) with the key in `slot`. Returns the
    /// raw signature `hardware::signature_from_device` expects: `r ‖ s` for
    /// ECDSA, 64 bytes for Ed25519. The PIN must already be verified if the
    /// slot needs it. Blocks while the YubiKey waits for a touch.
    pub fn sign(&mut self, slot: u8, algorithm: PivAlgorithm, data: &[u8]) -> Result<Vec<u8>, PivError> {
        let id = algorithm.id().ok_or(PivError::UnsupportedAlgorithm(slot, algorithm.label()))?;
        let challenge: Vec<u8> = match algorithm {
            PivAlgorithm::EccP256 => Sha256::digest(data).to_vec(),
            PivAlgorithm::Ed25519 => {
                if data.len() > MAX_TLV_LEN {
                    return Err(PivError::Protocol(format!("message too large for PIV Ed25519 signing ({} bytes)", data.len())));
                }
                data.to_vec()
            }
            _ => return Err(PivError::UnsupportedAlgorithm(slot, algorithm.label())),
        };
        let mut inner = vec![0x82, 0x00, 0x81];
        push_len(&mut inner, challenge.len())?;
        inner.extend_from_slice(&challenge);
        let mut body = vec![0x7C];
        push_len(&mut body, inner.len())?;
        body.extend_from_slice(&inner);
        let (out, sw) = self.command(0x00, INS_GENERAL_AUTHENTICATE, id, slot, &body)?;
        match sw {
            SW_OK => {}
            // No PIN verified, or (touch policy) the touch timed out.
            SW_SECURITY_STATUS => return Err(PivError::PinRequired),
            0x6A80 | SW_NOT_FOUND => return Err(PivError::EmptySlot(slot)),
            sw => return Err(PivError::Protocol(format!("signing failed with status {sw:04x}"))),
        }
        let dyn_auth = tlv(&out, 0x7C).ok_or_else(|| PivError::Protocol("no signature in the answer".into()))?;
        let sig = tlv(dyn_auth, 0x82).ok_or_else(|| PivError::Protocol("no signature in the answer".into()))?;
        match algorithm {
            PivAlgorithm::EccP256 => der_to_raw(sig, 32),
            _ => {
                if sig.len() != 64 {
                    return Err(PivError::Protocol(format!("Ed25519 signature of {} bytes", sig.len())));
                }
                Ok(sig.to_vec())
            }
        }
    }
}

fn default_policies(slot: u8) -> (PinPolicy, TouchPolicy) {
    match slot {
        0x9c => (PinPolicy::Always, TouchPolicy::Never),
        0x9e => (PinPolicy::Never, TouchPolicy::Never),
        _ => (PinPolicy::Once, TouchPolicy::Never),
    }
}

/// Certificate data object for a slot.
fn cert_object(slot: u8) -> Option<[u8; 3]> {
    Some(match slot {
        0x9a => [0x5F, 0xC1, 0x05],
        0x9c => [0x5F, 0xC1, 0x0A],
        0x9d => [0x5F, 0xC1, 0x0B],
        0x9e => [0x5F, 0xC1, 0x01],
        0x82..=0x95 => [0x5F, 0xC1, 0x0D + (slot - 0x82)],
        _ => return None,
    })
}

/// GET METADATA answer: TLVs 01 algorithm, 02 policy (pin, touch), 04
/// public key (86 = EC point or Ed25519 key).
fn parse_metadata(slot: u8, meta: &[u8]) -> Result<SlotInfo, PivError> {
    let bad = |what: &str| PivError::Protocol(format!("slot {slot:02x} metadata: {what}"));
    let algorithm = PivAlgorithm::from_id(*tlv(meta, 0x01).and_then(|a| a.first()).ok_or_else(|| bad("no algorithm"))?);
    let (default_pin, default_touch) = default_policies(slot);
    let (pin_policy, touch_policy) = match tlv(meta, 0x02) {
        Some([pin, touch, ..]) => (
            match pin {
                1 => PinPolicy::Never,
                2 => PinPolicy::Once,
                3 => PinPolicy::Always,
                _ => default_pin,
            },
            match touch {
                1 => TouchPolicy::Never,
                2 => TouchPolicy::Always,
                3 => TouchPolicy::Cached,
                _ => default_touch,
            },
        ),
        _ => (default_pin, default_touch),
    };
    let public_key = tlv(meta, 0x04).and_then(|pk| tlv(pk, 0x86)).map(<[u8]>::to_vec).unwrap_or_default();
    Ok(SlotInfo {
        slot: format!("{slot:02x}"),
        label: slot_label(slot).into(),
        algorithm,
        ssh_algorithm: algorithm.ssh_algorithm(),
        public_key,
        pin_policy,
        touch_policy,
        policies_known: true,
    })
}

/// The P-256 point in a DER certificate: the SubjectPublicKeyInfo for P-256
/// always starts with the same 26 bytes.
fn find_p256_spki(der: &[u8]) -> Option<Vec<u8>> {
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let at = der.windows(PREFIX.len()).position(|w| w == PREFIX)? + PREFIX.len();
    der.get(at..at + 65).filter(|p| p[0] == 0x04).map(<[u8]>::to_vec)
}

fn push_len(out: &mut Vec<u8>, len: usize) -> Result<(), PivError> {
    match len {
        0..=0x7F => out.push(len as u8),
        0x80..=0xFF => out.extend_from_slice(&[0x81, len as u8]),
        0x100..=0xFFFF => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
        _ => return Err(PivError::Protocol(format!("TLV length {len} exceeds 65535 bytes"))),
    }
    Ok(())
}

/// The value of the first TLV with `tag` at the top level of `data`.
fn tlv(mut data: &[u8], tag: u8) -> Option<&[u8]> {
    while data.len() >= 2 {
        let t = data[0];
        let (len, hdr) = match data[1] {
            l @ 0..=0x7F => (l as usize, 2),
            0x81 => (*data.get(2)? as usize, 3),
            0x82 => (u16::from_be_bytes([*data.get(2)?, *data.get(3)?]) as usize, 4),
            _ => return None,
        };
        let value = data.get(hdr..hdr + len)?;
        if t == tag {
            return Some(value);
        }
        data = &data[hdr + len..];
    }
    None
}

/// DER `SEQUENCE { INTEGER r, INTEGER s }` → `r ‖ s`, each `n` bytes.
fn der_to_raw(der: &[u8], n: usize) -> Result<Vec<u8>, PivError> {
    let bad = || PivError::Protocol("malformed ECDSA signature".into());
    let seq = tlv(der, 0x30).ok_or_else(bad)?;
    let r = tlv(seq, 0x02).ok_or_else(bad)?;
    // r's header is 2 bytes: a P-256 integer is at most 33 bytes long.
    let rest = seq.get(2 + r.len()..).ok_or_else(bad)?;
    let s = tlv(rest, 0x02).ok_or_else(bad)?;
    let mut out = Vec::with_capacity(2 * n);
    for int in [r, s] {
        let trimmed = &int[int.iter().position(|&b| b != 0).unwrap_or(int.len())..];
        if trimmed.len() > n {
            return Err(bad());
        }
        out.extend(std::iter::repeat_n(0, n - trimmed.len()));
        out.extend_from_slice(trimmed);
    }
    Ok(out)
}

// MARK: PC/SC

/// One PC/SC transaction on one card.
struct PcscTransport<'a>(pcsc::Transaction<'a>);

impl Transport for PcscTransport<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), PivError> {
        let mut buf = vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
        let out = self.0.transmit(apdu, &mut buf).map_err(|e| PivError::Transport(e.to_string()))?;
        if out.len() < 2 {
            return Err(PivError::Protocol("short answer".into()));
        }
        let (data, sw) = out.split_at(out.len() - 2);
        Ok((data.to_vec(), u16::from_be_bytes([sw[0], sw[1]])))
    }
}

/// Readers that look like YubiKeys (all readers if none do: some setups
/// rename them).
fn readers(ctx: &pcsc::Context) -> Result<Vec<std::ffi::CString>, PivError> {
    let all = match ctx.list_readers_owned() {
        Ok(r) => {
            debug(&format!("readers: {r:?}"));
            r
        }
        Err(pcsc::Error::NoReadersAvailable) => {
            debug("no readers");
            return Ok(vec![]);
        }
        Err(e) => return Err(PivError::Transport(e.to_string())),
    };
    let yubikeys: Vec<_> =
        all.iter().filter(|r| r.to_string_lossy().to_lowercase().contains("yubico")).cloned().collect();
    Ok(if yubikeys.is_empty() { all } else { yubikeys })
}

/// `SSHUSH_DEBUG=1`: say what PC/SC sees.
fn debug(msg: &str) {
    if std::env::var_os("SSHUSH_DEBUG").is_some() {
        eprintln!("sshush piv: {msg}");
    }
}

fn context() -> Result<pcsc::Context, PivError> {
    match pcsc::Context::establish(pcsc::Scope::User) {
        Ok(c) => Ok(c),
        // No PC/SC service running (Linux without pcscd): no cards.
        Err(pcsc::Error::NoService) => {
            debug("no PC/SC service");
            Err(PivError::NoDevice)
        }
        Err(e) => Err(PivError::Transport(e.to_string())),
    }
}

/// Run `f` inside one exclusive transaction on the PIV applet of the card
/// in `reader`. `f` returns `(result, should_reset)`: reset the card afterwards
/// only when a PIN was verified on *this* card, so scanning other readers
/// never disturbs unrelated YubiKeys.
fn with_card<R>(
    ctx: &pcsc::Context,
    reader: &std::ffi::CStr,
    f: impl FnOnce(&mut Piv<PcscTransport<'_>>) -> (Result<R, PivError>, bool),
) -> Result<R, PivError> {
    let mut card = ctx
        .connect(reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY)
        .map_err(|e| PivError::Transport(e.to_string()))?;
    let tx = card.transaction().map_err(|e| PivError::Transport(e.to_string()))?;
    let mut piv = Piv::select(PcscTransport(tx))?;
    let (result, reset) = f(&mut piv);
    let PcscTransport(tx) = piv.into_inner();
    let _ = tx.end(if reset { pcsc::Disposition::ResetCard } else { pcsc::Disposition::LeaveCard });
    result
}

fn card_info(piv: &mut Piv<PcscTransport<'_>>, reader: &str) -> Result<CardInfo, PivError> {
    let (a, b, c) = piv.version()?;
    let serial = piv.serial()?;
    let mut slots = vec![];
    for slot in SLOTS {
        match piv.slot(slot) {
            Ok(Some(info)) => slots.push(info),
            Ok(None) => {}
            // One odd slot shouldn't hide the rest of the YubiKey.
            Err(e) => debug(&format!("slot {slot:02x}: {e}")),
        }
    }
    let pin_retries = piv.pin_retries()?;
    Ok(CardInfo {
        serial,
        version: format!("{a}.{b}.{c}"),
        reader: reader.to_string(),
        label: format!("YubiKey {a} ({serial})"),
        slots,
        pin_retries,
    })
}

/// Every plugged-in YubiKey and the keys on it.
pub fn list() -> Result<Vec<CardInfo>, PivError> {
    let ctx = match context() {
        Ok(c) => c,
        Err(PivError::NoDevice) => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let mut out = vec![];
    for reader in readers(&ctx)? {
        let name = reader.to_string_lossy().into_owned();
        // A reader with no card, or a card without PIV: skip it.
        match with_card(&ctx, &reader, |piv| (card_info(piv, &name), false)) {
            Ok(info) => out.push(info),
            Err(e) => debug(&format!("{name}: {e}")),
        }
    }
    Ok(out)
}

/// Find the reader holding the YubiKey with `serial` and run `f` on it.
/// Only the matching card is reset when `reset` is true.
fn on_serial<R>(
    serial: u32,
    reset: bool,
    f: impl FnOnce(&mut Piv<PcscTransport<'_>>) -> Result<R, PivError>,
) -> Result<R, PivError> {
    let ctx = context().map_err(|_| PivError::NotPresent(serial))?;
    let mut f = Some(f);
    for reader in readers(&ctx)? {
        let found = with_card(&ctx, &reader, |piv| {
            match piv.serial() {
                Ok(s) if s == serial => ((f.take().unwrap())(piv).map(Some), reset),
                Ok(_) => (Ok(None), false),
                Err(e) => (Err(e), false),
            }
        });
        match found {
            Ok(Some(r)) => return Ok(r),
            Ok(None) => continue,
            // This reader's card isn't a PIV YubiKey; if it *was* ours, `f`
            // ran and its error is the answer.
            Err(e) if f.is_none() => return Err(e),
            Err(_) => continue,
        }
    }
    Err(PivError::NotPresent(serial))
}

/// Whether the YubiKey with `serial` is plugged in.
pub fn present(serial: u32) -> bool {
    on_serial(serial, false, |_| Ok(())).is_ok()
}

/// Check a PIN (setup and "update PIN"). Reads the slot so the caller can
/// register it.
pub fn check(serial: u32, slot: u8, pin: Option<&str>) -> Result<SlotInfo, PivError> {
    on_serial(serial, pin.is_some(), |piv| {
        let info = piv.slot(slot)?.ok_or(PivError::EmptySlot(slot))?;
        if let Some(pin) = pin {
            piv.verify_pin(pin)?;
        }
        Ok(info)
    })
}

/// Sign `data` with the key at `handle`, verifying `pin` first if given.
pub fn sign(handle: &str, pin: Option<&str>, ssh_algorithm: &str, data: &[u8]) -> Result<Vec<u8>, PivError> {
    sign_with_policy(handle, pin, ssh_algorithm, data, false)
}

fn sign_with_policy(
    handle: &str,
    pin: Option<&str>,
    ssh_algorithm: &str,
    data: &[u8],
    touch_without_pin: bool,
) -> Result<Vec<u8>, PivError> {
    let (serial, slot) = parse_handle(handle)?;
    let algorithm = match ssh_algorithm {
        "ecdsa-sha2-nistp256" => PivAlgorithm::EccP256,
        "ssh-ed25519" => PivAlgorithm::Ed25519,
        other => return Err(PivError::Protocol(format!("can't sign {other}"))),
    };
    on_serial(serial, pin.is_some(), |piv| {
        if let Some(pin) = pin {
            piv.verify_pin(pin)?;
        }
        // Right after a good PIN (or on a PIN-less touch slot), "security
        // status not satisfied" means the touch timed out, not a wrong PIN.
        piv.sign(slot, algorithm, data).map_err(|e| match e {
            PivError::PinRequired if pin.is_some() || touch_without_pin => PivError::TouchTimeout,
            e => e,
        })
    })
}

/// [`crate::platform::Platform::hardware_sign`] for PIV keys.
pub fn sign_request(req: &HardwareSignRequest<'_>) -> Result<Vec<u8>, HardwareError> {
    if req.key.sealed && req.secret.is_none() {
        return Err(HardwareError::SecretRejected("no PIN saved for this key".into()));
    }
    let touch_without_pin =
        req.key.interaction.per_signature.contains(&Factor::Touch) && req.key.interaction.per_unlock.is_empty();
    Ok(sign_with_policy(&req.key.handle, req.secret, &req.algorithm, req.data, touch_without_pin)?)
}

/// [`crate::platform::Platform::hardware_available`] for PIV keys. Opens
/// the card but leaves its state alone.
pub fn available(key: &HardwareKey) -> bool {
    parse_handle(&key.handle).is_ok_and(|(serial, _)| present(serial))
}

/// What a slot's policies mean for the user, as a key's [`Interaction`].
/// With `save_pin` the PIN is sealed (typed at setup, opened with Touch ID
/// per unlock), so it shows as `user_presence` per unlock; otherwise it's
/// asked once per unlock (`pin`). The touch is per signature.
pub fn interaction(slot: &SlotInfo, save_pin: bool) -> Interaction {
    let per_unlock = match (slot.pin_policy, save_pin) {
        (PinPolicy::Never, _) => vec![],
        (_, true) => vec![Factor::UserPresence],
        (_, false) => vec![Factor::Pin],
    };
    let per_signature = if slot.touch_policy == TouchPolicy::Never { vec![] } else { vec![Factor::Touch] };
    Interaction { per_unlock, per_signature }
}

/// The [`HardwareKey`] for a slot. `save_pin`: keep the PIN sealed on this
/// Mac (`sealed`); otherwise ask for it once per unlock and keep it only in
/// memory until the keys lock.
pub fn hardware_key(card_label: &str, serial: u32, slot: &SlotInfo, save_pin: bool) -> HardwareKey {
    let needs_pin = slot.pin_policy != PinPolicy::Never;
    HardwareKey {
        kind: HardwareKind::Piv,
        handle: format!("{serial}/{}", slot.slot),
        sealed: needs_pin && save_pin,
        secret_rejected: false,
        device: Some(card_label.to_string()),
        interaction: interaction(slot, save_pin),
    }
}

/// Whether saving the PIN is the sensible default for a slot: only if the
/// YubiKey still wants a touch for every signature. Without one, a saved
/// PIN would leave Touch ID once per session as the only check.
pub fn save_pin_by_default(slot: &SlotInfo) -> bool {
    slot.touch_policy != TouchPolicy::Never
}

#[cfg(test)]
pub(crate) mod sim {
    //! A simulated YubiKey PIV applet for tests: one P-256 key in 9a.
    use super::*;
    use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

    pub struct SimCard {
        pub key: SigningKey,
        pub pin: String,
        pub retries: u8,
        pub verified: bool,
        pub selected: bool,
        pub serial: u32,
        pub metadata: bool,
        pub log: Vec<Vec<u8>>,
        pending: Vec<u8>,
        chained: Vec<u8>,
    }

    impl SimCard {
        pub fn new() -> Self {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap();
            seed[0] = 1;
            SimCard {
                key: SigningKey::from_slice(&seed).unwrap(),
                pin: "123456".into(),
                retries: 3,
                verified: false,
                selected: false,
                serial: 12345678,
                metadata: true,
                log: vec![],
                pending: vec![],
                chained: vec![],
            }
        }

        pub fn point(&self) -> Vec<u8> {
            self.key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
        }

        /// Answer in 100-byte pieces, to exercise response chaining.
        fn answer(&mut self, mut data: Vec<u8>) -> (Vec<u8>, u16) {
            if data.len() > 100 {
                self.pending = data.split_off(100);
                let left = self.pending.len().min(255) as u16;
                return (data, 0x6100 | left);
            }
            (data, SW_OK)
        }
    }

    impl Transport for &mut SimCard {
        fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), PivError> {
            self.log.push(apdu.to_vec());
            let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
            let data = if apdu.len() > 5 { apdu[5..5 + apdu[4] as usize].to_vec() } else { vec![] };
            if cla & 0x10 != 0 {
                self.chained.extend_from_slice(&data);
                return Ok((vec![], SW_OK));
            }
            let mut data = data;
            if !self.chained.is_empty() {
                let mut all = std::mem::take(&mut self.chained);
                all.extend_from_slice(&data);
                data = all;
            }
            Ok(match ins {
                INS_SELECT => {
                    self.selected = data == PIV_AID;
                    self.verified = false;
                    (vec![], if self.selected { SW_OK } else { SW_NOT_FOUND })
                }
                _ if !self.selected => (vec![], 0x6D00),
                INS_GET_RESPONSE => {
                    let rest = std::mem::take(&mut self.pending);
                    self.answer(rest)
                }
                INS_GET_VERSION => (vec![5, 4, 3], SW_OK),
                INS_GET_SERIAL => (self.serial.to_be_bytes().to_vec(), SW_OK),
                INS_VERIFY if data.is_empty() => {
                    (vec![], if self.verified { SW_OK } else { 0x63C0 | self.retries as u16 })
                }
                INS_VERIFY => {
                    if self.retries == 0 {
                        return Ok((vec![], SW_AUTH_BLOCKED));
                    }
                    let typed: Vec<u8> = data.iter().copied().take_while(|&b| b != 0xFF).collect();
                    if typed == self.pin.as_bytes() {
                        self.retries = 3;
                        self.verified = true;
                        (vec![], SW_OK)
                    } else {
                        self.retries -= 1;
                        (vec![], 0x63C0 | self.retries as u16)
                    }
                }
                INS_GET_METADATA if !self.metadata => (vec![], SW_INS_NOT_SUPPORTED),
                INS_GET_METADATA if p2 != 0x9a => (vec![], SW_DATA_NOT_FOUND),
                INS_GET_METADATA => {
                    let point = self.point();
                    let mut m = vec![0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x02, 0x04, 67, 0x86, 65];
                    m.extend_from_slice(&point);
                    self.answer(m)
                }
                INS_GET_DATA if data == [0x5C, 0x03, 0x5F, 0xC1, 0x05] => {
                    // Not a real certificate: just the SPKI inside some wrapping.
                    let mut cert = vec![0x53, 0x00, 0x70, 0x00, 0xde, 0xad];
                    cert.extend_from_slice(&[
                        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
                    ]);
                    cert.extend_from_slice(&self.point());
                    cert.extend_from_slice(&[0xbe, 0xef]);
                    self.answer(cert)
                }
                INS_GET_DATA => (vec![], SW_NOT_FOUND),
                INS_GENERAL_AUTHENTICATE => {
                    if p1 != 0x11 || p2 != 0x9a {
                        return Ok((vec![], 0x6A80));
                    }
                    if !self.verified {
                        return Ok((vec![], SW_SECURITY_STATUS));
                    }
                    let inner = tlv(&data, 0x7C).unwrap();
                    let digest = tlv(&inner[2..], 0x81).unwrap();
                    let sig: p256::ecdsa::Signature = self.key.sign_prehash(digest).unwrap();
                    let der = sig.to_der();
                    let mut resp = vec![0x82];
                    push_len(&mut resp, der.as_bytes().len()).unwrap();
                    resp.extend_from_slice(der.as_bytes());
                    let mut out = vec![0x7C];
                    push_len(&mut out, resp.len()).unwrap();
                    out.extend_from_slice(&resp);
                    self.answer(out)
                }
                _ => (vec![], 0x6D00),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sim::SimCard;
    use super::*;
    use crate::hardware;

    #[test]
    fn handles_round_trip() {
        assert_eq!(handle(12345678, 0x9a), "12345678/9a");
        assert_eq!(parse_handle("12345678/9a").unwrap(), (12345678, 0x9a));
        assert_eq!(parse_handle("1/82").unwrap(), (1, 0x82));
        for bad in ["", "12345678", "x/9a", "1/9b", "1/zz"] {
            assert!(parse_handle(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_card_and_slot() {
        let mut card = SimCard::new();
        let mut piv = Piv::select(&mut card).unwrap();
        assert_eq!(piv.version().unwrap(), (5, 4, 3));
        assert_eq!(piv.serial().unwrap(), 12345678);
        assert_eq!(piv.pin_retries().unwrap(), Some(3));
        let slot = piv.slot(0x9a).unwrap().unwrap();
        assert!(piv.slot(0x9c).unwrap().is_none());
        assert_eq!(slot.algorithm, PivAlgorithm::EccP256);
        assert_eq!(slot.ssh_algorithm, Some("ecdsa-sha2-nistp256"));
        assert_eq!((slot.pin_policy, slot.touch_policy, slot.policies_known), (PinPolicy::Once, TouchPolicy::Always, true));
        drop(piv);
        assert_eq!(slot.public_key, card.point());
    }

    #[test]
    fn old_firmware_falls_back_to_the_certificate() {
        let mut card = SimCard::new();
        card.metadata = false;
        let slot = Piv::select(&mut card).unwrap().slot(0x9a).unwrap().unwrap();
        assert!(!slot.policies_known);
        assert_eq!(slot.pin_policy, PinPolicy::Once);
        assert_eq!(slot.public_key, card.point());
    }

    #[test]
    fn signs_after_the_pin_and_the_signature_verifies() {
        let mut card = SimCard::new();
        let pk = hardware::public_key_from_device("ecdsa-sha2-nistp256", &card.point(), "").unwrap();
        // Long enough to need command chaining (> 255 bytes is the message,
        // but only its hash is sent) and many signatures for r/s padding.
        for i in 0..32 {
            let msg = format!("{i}").repeat(300);
            let mut piv = Piv::select(&mut card).unwrap();
            assert_eq!(piv.sign(0x9a, PivAlgorithm::EccP256, msg.as_bytes()), Err(PivError::PinRequired));
            piv.verify_pin("123456").unwrap();
            let raw = piv.sign(0x9a, PivAlgorithm::EccP256, msg.as_bytes()).unwrap();
            let sig = hardware::signature_from_device(&pk, &raw).unwrap();
            signature::Verifier::verify(&pk, msg.as_bytes(), &sig).unwrap();
        }
    }

    #[test]
    fn wrong_pin_reports_tries_left_and_blocks() {
        let mut card = SimCard::new();
        let mut piv = Piv::select(&mut card).unwrap();
        assert_eq!(piv.verify_pin("000000"), Err(PivError::WrongPin(2)));
        assert_eq!(piv.verify_pin("000000"), Err(PivError::WrongPin(1)));
        assert_eq!(piv.verify_pin("000000"), Err(PivError::PinBlocked));
        assert_eq!(piv.verify_pin("123456"), Err(PivError::PinBlocked));
        assert_eq!(piv.pin_retries().unwrap(), Some(0));
        // Wrong-length PINs never reach the card (they'd cost a try).
        let mut card = SimCard::new();
        let mut piv = Piv::select(&mut card).unwrap();
        assert!(piv.verify_pin("123").is_err());
        drop(piv);
        assert_eq!(card.retries, 3);
        assert!(matches!(HardwareError::from(PivError::WrongPin(2)), HardwareError::SecretRejected(_)));
        assert!(matches!(HardwareError::from(PivError::NotPresent(1)), HardwareError::Unavailable(_)));
        // A missed touch or a missing PIN isn't a refused PIN.
        assert!(matches!(HardwareError::from(PivError::TouchTimeout), HardwareError::Failed(_)));
        assert!(matches!(HardwareError::from(PivError::PinRequired), HardwareError::Failed(_)));
    }

    #[test]
    fn command_chaining_splits_long_data() {
        let mut card = SimCard::new();
        let mut piv = Piv::select(&mut card).unwrap();
        piv.verify_pin("123456").unwrap();
        // Ed25519 sends the whole message; the sim rejects the algorithm,
        // but the APDUs must be chained 255 bytes at a time.
        let _ = piv.sign(0x9a, PivAlgorithm::Ed25519, &[7u8; 600]);
        drop(piv);
        let auth: Vec<_> = card.log.iter().filter(|a| a[1] == INS_GENERAL_AUTHENTICATE).collect();
        assert_eq!(auth.len(), 3);
        assert_eq!((auth[0][0], auth[1][0], auth[2][0]), (0x10, 0x10, 0x00));
        assert!(auth.iter().all(|a| a.len() <= 5 + 255));
    }

    #[test]
    fn der_signatures_become_fixed_width() {
        // r with a leading 0x00 (top bit set), s short.
        let mut der = vec![0x30, 0x00, 0x02, 33, 0x00];
        der.extend_from_slice(&[0x80; 32]);
        der.extend_from_slice(&[0x02, 2, 0x01, 0x02]);
        der[1] = (der.len() - 2) as u8;
        let raw = der_to_raw(&der, 32).unwrap();
        assert_eq!(&raw[..32], &[0x80; 32]);
        assert_eq!(&raw[32..62], &[0; 30]);
        assert_eq!(&raw[62..], &[1, 2]);
        assert!(der_to_raw(&[0x30, 0x02, 0x05, 0x00], 32).is_err());
    }
}
