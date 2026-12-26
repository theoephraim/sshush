//! C ABI for the Swift app. See `include/sshush.h` for the matching header.
//!
//! Conventions:
//! - Strings in and out are NUL-terminated UTF-8. Strings returned by
//!   `sshush_*` functions must be freed with [`sshush_string_free`].
//! - Results are JSON: `{"ok": <value>}` or `{"error": "<message>"}`.
//! - Callbacks may be called from any thread, concurrently. `approve` and
//!   `decapsulate` may block (they show UI); the core holds no locks then.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::agent::{Agent, AgentConfig};
use crate::hardware::{HardwareError, HardwareKey, HardwareKind, HardwareSignRequest};
use crate::piv;
use crate::transfer;
use crate::hybrid::{DeviceDecapsulator, DevicePublicKey, SharedSecrets};
use crate::platform::{Approval, ApprovalRequest, CallerInfo, Event, Peer, Platform, SecretRequest};
use crate::policy::KeyPolicy;
use crate::procinfo;
use crate::server::Server;
use crate::sshconfig::{self, Paths};
use crate::store::Store;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SshushPlatform {
    pub ctx: *mut c_void,
    /// ML-KEM-768 decapsulation + P-256 ECDH in the Secure Enclave.
    /// Writes 32 bytes to each output. Returns 0 on success.
    pub decapsulate: extern "C" fn(
        ctx: *mut c_void,
        ml_kem_ct: *const u8,
        ml_kem_ct_len: usize,
        p256_point: *const u8,
        p256_point_len: usize,
        reason: *const c_char,
        out_ml_kem: *mut u8,
        out_p256: *mut u8,
    ) -> i32,
    /// Returns a JSON `CallerInfo` allocated by the platform (freed with
    /// `free_string`), or NULL to use the core's built-in process lookup.
    /// `base_json` is the core's own lookup, which the platform can enrich.
    pub caller_info: extern "C" fn(ctx: *mut c_void, pid: i32, base_json: *const c_char) -> *mut c_char,
    /// Shows the approval prompt. Returns 0 deny, 1 allow once, 2 allow for
    /// this session until the keys lock, or N >= 60: this session for N seconds.
    /// Returns an answer as JSON (`{"answer":"deny"}`, `{"answer":"once"}`,
    /// or `{"answer":"remember","who":"session"|"app","this_repo":bool,
    /// "seconds":n|null}`), freed with `free_string`. NULL = deny.
    pub approve: extern "C" fn(ctx: *mut c_void, request_json: *const c_char) -> *mut c_char,
    pub notify: extern "C" fn(ctx: *mut c_void, event_json: *const c_char),
    pub free_string: extern "C" fn(ctx: *mut c_void, s: *mut c_char),
    /// Writes the session key's public key (1249 bytes, same layout as the
    /// device key) to `out`, creating the session key if needed. Returns the
    /// length written, or 0 for "no session keys".
    pub session_public_key: extern "C" fn(ctx: *mut c_void, out: *mut u8, out_len: usize) -> usize,
    /// Like `decapsulate`, with the session key and never a prompt.
    pub session_decapsulate: extern "C" fn(
        ctx: *mut c_void,
        ml_kem_ct: *const u8,
        ml_kem_ct_len: usize,
        p256_point: *const u8,
        p256_point_len: usize,
        out_ml_kem: *mut u8,
        out_p256: *mut u8,
    ) -> i32,
    /// Sign with a hardware-resident key. `request_json` is a
    /// `HardwareSignRequest` (data base64). Returns JSON freed with
    /// `free_string`: `{"signature":"<base64 raw signature>"}` or
    /// `{"error":"…","kind":"unavailable"|"cancelled"|"failed"}`. NULL = failed.
    pub hardware_sign: extern "C" fn(ctx: *mut c_void, request_json: *const c_char) -> *mut c_char,
    /// Whether a hardware key's device is present. `key_json` is a `HardwareKey`.
    pub hardware_available: extern "C" fn(ctx: *mut c_void, key_json: *const c_char) -> bool,
    /// Ask for a hardware key's PIN (keys set to "ask each session").
    /// `request_json` is a `SecretRequest`. Returns the PIN (freed with
    /// `free_string`), or NULL if cancelled.
    pub ask_secret: extern "C" fn(ctx: *mut c_void, request_json: *const c_char) -> *mut c_char,
    /// Optional destructor for `ctx`, invoked when the last `Arc<FfiPlatform>`
    /// (including all connection threads) drops.
    pub destroy_ctx: Option<extern "C" fn(ctx: *mut c_void)>,
}

#[derive(serde::Deserialize)]
struct HardwareSignAnswer {
    signature: Option<String>,
    error: Option<String>,
    kind: Option<String>,
}

// The Swift side guarantees its callbacks are thread-safe.
unsafe impl Send for SshushPlatform {}
unsafe impl Sync for SshushPlatform {}

struct FfiPlatform(SshushPlatform);

impl Drop for FfiPlatform {
    fn drop(&mut self) {
        if let Some(destroy) = self.0.destroy_ctx {
            destroy(self.0.ctx);
        }
    }
}

impl DeviceDecapsulator for FfiPlatform {
    fn decapsulate(&self, ct_pq: &[u8], ct_t: &[u8], reason: &str) -> Result<SharedSecrets, String> {
        let reason = CString::new(reason.replace('\0', "")).unwrap_or_default();
        let mut ml_kem = Zeroizing::new([0u8; 32]);
        let mut p256 = Zeroizing::new([0u8; 32]);
        let rc = (self.0.decapsulate)(
            self.0.ctx,
            ct_pq.as_ptr(),
            ct_pq.len(),
            ct_t.as_ptr(),
            ct_t.len(),
            reason.as_ptr(),
            ml_kem.as_mut_ptr(),
            p256.as_mut_ptr(),
        );
        if rc == 0 {
            Ok(SharedSecrets { ml_kem, p256 })
        } else {
            Err(format!("Secure Enclave operation failed ({rc})"))
        }
    }
}

impl Platform for FfiPlatform {
    fn session_public_key(&self) -> Option<DevicePublicKey> {
        let mut buf = [0u8; 1249];
        let n = (self.0.session_public_key)(self.0.ctx, buf.as_mut_ptr(), buf.len());
        (n > 0 && n <= buf.len()).then(|| DevicePublicKey::from_bytes(&buf[..n]).ok()).flatten()
    }

    fn session_decapsulate(&self, ct_pq: &[u8], ct_t: &[u8]) -> Result<SharedSecrets, String> {
        let mut ml_kem = Zeroizing::new([0u8; 32]);
        let mut p256 = Zeroizing::new([0u8; 32]);
        let rc = (self.0.session_decapsulate)(
            self.0.ctx,
            ct_pq.as_ptr(),
            ct_pq.len(),
            ct_t.as_ptr(),
            ct_t.len(),
            ml_kem.as_mut_ptr(),
            p256.as_mut_ptr(),
        );
        if rc == 0 {
            Ok(SharedSecrets { ml_kem, p256 })
        } else {
            Err(format!("session key operation failed ({rc})"))
        }
    }

    fn hardware_sign(&self, request: &HardwareSignRequest<'_>) -> Result<Vec<u8>, HardwareError> {
        use base64::Engine;
        // YubiKey PIV is spoken by the core itself (PC/SC); the PIN never
        // crosses into the app.
        if request.key.kind == HardwareKind::Piv {
            return piv::sign_request(request);
        }
        let json = serde_json::to_string(request).map_err(|e| HardwareError::Failed(e.to_string()))?;
        let json = CString::new(json).map_err(|e| HardwareError::Failed(e.to_string()))?;
        let out = (self.0.hardware_sign)(self.0.ctx, json.as_ptr());
        if out.is_null() {
            return Err(HardwareError::Failed("no answer from the platform".into()));
        }
        let answer = unsafe { CStr::from_ptr(out) }
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str::<HardwareSignAnswer>(s).ok());
        (self.0.free_string)(self.0.ctx, out);
        let answer = answer.ok_or_else(|| HardwareError::Failed("unreadable answer from the platform".into()))?;
        if let Some(sig) = answer.signature {
            return base64::prelude::BASE64_STANDARD
                .decode(sig)
                .map_err(|e| HardwareError::Failed(format!("bad signature encoding: {e}")));
        }
        let why = answer.error.unwrap_or_else(|| "unknown error".into());
        Err(match answer.kind.as_deref() {
            Some("unavailable") => HardwareError::Unavailable(why),
            Some("cancelled") => HardwareError::Cancelled,
            _ => HardwareError::Failed(why),
        })
    }

    fn ask_secret(&self, request: &SecretRequest) -> Option<Zeroizing<String>> {
        let json = CString::new(serde_json::to_string(request).ok()?).ok()?;
        let out = (self.0.ask_secret)(self.0.ctx, json.as_ptr());
        if out.is_null() {
            return None;
        }
        let pin = unsafe { CStr::from_ptr(out) }.to_str().ok().map(|s| Zeroizing::new(s.to_string()));
        // Wipe the platform's copy before handing it back (volatile writes
        // prevent dead-store elimination before `free_string`).
        unsafe {
            let len = libc::strlen(out);
            for i in 0..len {
                std::ptr::write_volatile(out.add(i), 0);
            }
        }
        (self.0.free_string)(self.0.ctx, out);
        pin.filter(|p| !p.is_empty())
    }

    fn hardware_available(&self, key: &HardwareKey) -> bool {
        if key.kind == HardwareKind::Piv {
            return piv::available(key);
        }
        let Ok(json) = CString::new(serde_json::to_string(key).unwrap_or_default()) else { return false };
        (self.0.hardware_available)(self.0.ctx, json.as_ptr())
    }

    fn caller_info(&self, peer: Peer) -> CallerInfo {
        let pid = peer.pid;
        let base = procinfo::caller_info(peer);
        let Ok(base_json) = CString::new(serde_json::to_string(&base).unwrap_or_default()) else {
            return base;
        };
        let out = (self.0.caller_info)(self.0.ctx, pid, base_json.as_ptr());
        if out.is_null() {
            return base;
        }
        let parsed = unsafe { CStr::from_ptr(out) }
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str::<CallerInfo>(s).ok());
        (self.0.free_string)(self.0.ctx, out);
        let Some(mut info) = parsed else { return base };
        // The platform adds signing details and may mark the caller
        // unverified, but can't clear what the kernel told us, and can't
        // install a non-cryptographic (path-based) app_key.
        info.pid = base.pid;
        info.session_id = base.session_id;
        info.audit_token = base.audit_token;
        info.detached = base.detached;
        if base.unverified.is_some() {
            info.unverified = base.unverified;
        }
        if info.unverified.is_some()
            || !info.app_key.as_deref().is_some_and(|k| k.starts_with("dr:") || k.starts_with("sha256:"))
        {
            info.app_key = None;
        }
        info
    }

    fn approve(&self, request: &ApprovalRequest) -> Approval {
        let Ok(json) = CString::new(serde_json::to_string(request).unwrap_or_default()) else {
            return Approval::Deny;
        };
        let out = (self.0.approve)(self.0.ctx, json.as_ptr());
        if out.is_null() {
            return Approval::Deny;
        }
        let answer = unsafe { CStr::from_ptr(out) }
            .to_str()
            .ok()
            .and_then(|s| serde_json::from_str::<Approval>(s).ok())
            .unwrap_or(Approval::Deny);
        (self.0.free_string)(self.0.ctx, out);
        answer
    }

    fn notify(&self, event: &Event) {
        if let Ok(json) = CString::new(serde_json::to_string(event).unwrap_or_default()) {
            (self.0.notify)(self.0.ctx, json.as_ptr());
        }
    }
}

pub struct SshushAgent {
    agent: Arc<Agent>,
    server: Server,
    ssh: Paths,
}

impl SshushAgent {
    /// Regenerate ~/.sshush/ssh_config from the current keys, and bring
    /// ~/.sshush/settings.json up to date. Called after every change, so
    /// editing servers in the app takes effect immediately.
    fn sync_ssh_config(&self) {
        if let Err(e) = self.agent.settings_proposal() {
            eprintln!("sshush: {e}");
        }
        match self.agent.store().list() {
            Ok(keys) => {
                if let Err(e) = sshconfig::sync_managed(&self.ssh, &keys) {
                    eprintln!("sshush: couldn't write {}: {e}", self.ssh.managed.display());
                }
            }
            Err(e) => eprintln!("sshush: couldn't list keys: {e}"),
        }
    }
}

fn to_c(s: String) -> *mut c_char {
    CString::new(s.replace('\0', "")).unwrap_or_default().into_raw()
}

fn ok<T: Serialize>(v: T) -> *mut c_char {
    to_c(serde_json::json!({ "ok": v }).to_string())
}

fn err(e: impl std::fmt::Display) -> *mut c_char {
    to_c(serde_json::json!({ "error": e.to_string() }).to_string())
}

unsafe fn str_arg<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(p) }.to_str().ok()
    }
}

/// Start the agent. Returns NULL on failure and sets `*error_out` (free with
/// `sshush_string_free`).
///
/// # Safety
/// Pointers must be valid for the stated lengths; strings NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_start(
    data_dir: *const c_char,
    socket_path: *const c_char,
    device_public_key: *const u8,
    device_public_key_len: usize,
    platform: SshushPlatform,
    error_out: *mut *mut c_char,
) -> *mut SshushAgent {
    // Take ownership of `platform.ctx` immediately so `destroy_ctx` runs on
    // every exit path (including validation / startup failures) exactly once.
    let platform = Arc::new(FfiPlatform(platform));
    let fail = |msg: String| {
        if !error_out.is_null() {
            unsafe { *error_out = to_c(msg) };
        }
        std::ptr::null_mut()
    };
    let (Some(dir), Some(sock)) = (unsafe { str_arg(data_dir) }, unsafe { str_arg(socket_path) }) else {
        return fail("data_dir and socket_path are required".into());
    };
    if device_public_key.is_null() {
        return fail("device public key is required".into());
    }
    let pk_bytes = unsafe { std::slice::from_raw_parts(device_public_key, device_public_key_len) };
    let device = match DevicePublicKey::from_bytes(pk_bytes) {
        Ok(d) => d,
        Err(e) => return fail(e.to_string()),
    };
    let store = match Store::open(PathBuf::from(dir), device.clone()) {
        Ok(s) => s,
        Err(e) => return fail(e.to_string()),
    };
    let agent = Arc::new(Agent::new(
        store,
        device,
        platform,
        AgentConfig { settings_dir: Path::new(sock).parent().map(Path::to_path_buf), ..AgentConfig::default() },
    ));
    match Server::start(agent.clone(), sock) {
        Ok(server) => {
            let home = std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            let kw = SshushAgent { agent, server, ssh: Paths::new(home, sock) };
            kw.sync_ssh_config();
            // Swap the Include written when the app was called Keyward.
            match sshconfig::migrate_legacy(&kw.ssh) {
                Ok(true) => eprintln!("sshush: updated ~/.ssh/config's Include for the new name"),
                Ok(false) => {}
                Err(e) => eprintln!("sshush: couldn't update ~/.ssh/config: {e}"),
            }
            Box::into_raw(Box::new(kw))
        }
        Err(e) => fail(format!("couldn't listen on {sock}: {e}")),
    }
}

/// # Safety
/// `agent` must come from `sshush_agent_start` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_stop(agent: *mut SshushAgent) {
    if !agent.is_null() {
        let mut a = unsafe { Box::from_raw(agent) };
        a.server.stop();
        a.agent.lock_all();
    }
}

/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_lock_all(agent: *const SshushAgent) {
    if let Some(a) = unsafe { agent.as_ref() } {
        a.agent.lock_all();
    }
}

/// "Cancel" on the app's "Plug in your YubiKey" panel: signatures waiting
/// for a device give up.
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_cancel_device_wait(agent: *const SshushAgent) {
    if let Some(a) = unsafe { agent.as_ref() } {
        a.agent.cancel_device_wait();
    }
}

/// `{"ok": [KeyInfo…]}`
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_list_keys(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    match a.agent.store().list() {
        Ok(keys) => ok(keys),
        Err(e) => err(e),
    }
}

/// `{"ok": {"approved_sessions": n}}`
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_status(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    ok(a.agent.status())
}

/// `{"ok": [ApprovalInfo]}`: remembered approvals that are still active.
///
/// # Safety
/// `agent` must be a live handle from `sshush_agent_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_list_approvals(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    ok(a.agent.approvals())
}

/// Forget one remembered approval, or all of them when `id` is 0. Returns
/// whether anything changed.
///
/// # Safety
/// `agent` must be a live handle from `sshush_agent_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_revoke_approval(agent: *const SshushAgent, id: u64) -> bool {
    let Some(a) = (unsafe { agent.as_ref() }) else { return false };
    a.agent.revoke((id != 0).then_some(id))
}

/// Import an OpenSSH private key. `passphrase` may be NULL. `source` is an
/// optional note of where it came from (e.g. the file path).
///
/// # Safety
/// `agent` must be a live handle; strings NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_import_openssh(
    agent: *const SshushAgent,
    pem: *const c_char,
    passphrase: *const c_char,
    name: *const c_char,
    source: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let (Some(pem), Some(name)) = (unsafe { str_arg(pem) }, unsafe { str_arg(name) }) else {
        return err("pem and name are required");
    };
    let pass = unsafe { str_arg(passphrase) };
    let source = unsafe { str_arg(source) }.map(str::to_string);
    match a.agent.store().import_openssh(pem, pass, name, source) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

/// Create a new Ed25519 key in SSHush. `comment` (may be NULL) ends up in
/// the public key, e.g. "you@your-mac". `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; strings NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_generate_key(
    agent: *const SshushAgent,
    name: *const c_char,
    comment: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let name = unsafe { str_arg(name) }.unwrap_or_default();
    let comment = unsafe { str_arg(comment) }.unwrap_or_default();
    match a.agent.store().generate(name, comment) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

#[derive(serde::Deserialize)]
struct AddHardwareKey {
    name: String,
    #[serde(default)]
    comment: String,
    /// SSH key type, e.g. "ecdsa-sha2-nistp256".
    algorithm: String,
    /// Base64 of the device's public key (SEC1 point for ECDSA).
    public_key: String,
    hardware: HardwareKey,
}

/// Register a hardware-resident key the app just created (e.g. in the
/// Secure Enclave). `request_json`: `{"name", "comment", "algorithm",
/// "public_key": base64, "hardware": HardwareKey}`. `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; `request_json` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_add_hardware_key(
    agent: *const SshushAgent,
    request_json: *const c_char,
) -> *mut c_char {
    use base64::Engine;
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(json) = (unsafe { str_arg(request_json) }) else { return err("request is required") };
    let req: AddHardwareKey = match serde_json::from_str(json) {
        Ok(r) => r,
        Err(e) => return err(format!("invalid request: {e}")),
    };
    let public = match base64::prelude::BASE64_STANDARD.decode(&req.public_key) {
        Ok(p) => p,
        Err(e) => return err(format!("invalid public key: {e}")),
    };
    match a.agent.store().add_hardware(&req.name, &req.comment, &req.algorithm, &public, req.hardware, None) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

/// Plugged-in YubiKeys and the keys in their PIV slots. Doesn't need the
/// PIN. `{"ok": [CardInfo]}` (see `piv::CardInfo`).
#[unsafe(no_mangle)]
pub extern "C" fn sshush_piv_list() -> *mut c_char {
    match piv::list() {
        Ok(cards) => ok(cards),
        Err(e) => err(e),
    }
}

#[derive(serde::Deserialize)]
struct AddPivKey {
    name: String,
    serial: u32,
    /// e.g. "9a".
    slot: String,
    /// Required if the slot has a PIN policy other than "never". Checked
    /// against the YubiKey before it's saved.
    #[serde(default)]
    pin: Option<String>,
    /// Keep the PIN sealed on this Mac (default), or ask for it once per
    /// session. Either way it's checked on the YubiKey before the key is added.
    #[serde(default = "yes")]
    save_pin: bool,
}

fn yes() -> bool {
    true
}

impl Drop for AddPivKey {
    fn drop(&mut self) {
        if let Some(pin) = &mut self.pin {
            zeroize::Zeroize::zeroize(pin);
        }
    }
}

/// Use a key in a YubiKey PIV slot. Checks the PIN on the YubiKey (one try:
/// a wrong PIN comes back as an error saying how many tries are left), then
/// stores the slot reference and the PIN sealed to the device key.
/// `request_json`: `{"name","serial","slot","pin"}`. `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; `request_json` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_add_piv_key(agent: *const SshushAgent, request_json: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(json) = (unsafe { str_arg(request_json) }) else { return err("request is required") };
    let req: AddPivKey = match serde_json::from_str(json) {
        Ok(r) => r,
        Err(e) => return err(format!("invalid request: {e}")),
    };
    let Ok(slot) = u8::from_str_radix(&req.slot, 16) else { return err(format!("bad slot {:?}", req.slot)) };
    // Look first, without the PIN, to learn whether the slot needs one.
    let cards = match piv::list() {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    let Some(card) = cards.iter().find(|c| c.serial == req.serial) else {
        return err(piv::PivError::NotPresent(req.serial));
    };
    let Some(info) = card.slots.iter().find(|s| s.slot == format!("{slot:02x}")) else {
        return err(piv::PivError::EmptySlot(slot));
    };
    let Some(algorithm) = info.ssh_algorithm else {
        return err(format!("slot {} holds a {:?} key; SSHush can use P-256 and Ed25519 keys", info.slot, info.algorithm));
    };
    let hardware = piv::hardware_key(&card.label, card.serial, info, req.save_pin);
    let needs_pin = info.pin_policy != piv::PinPolicy::Never;
    // Before the PIN goes to the YubiKey: a duplicate would waste the check.
    if let Ok(public) = crate::hardware::public_key_from_device(algorithm, &info.public_key, "") {
        match a.agent.store().existing_name(&public) {
            Ok(Some(name)) => return err(crate::store::StoreError::Duplicate(name)),
            Ok(None) => {}
            Err(e) => return err(e),
        }
    }
    let pin = req.pin.as_deref().filter(|p| !p.is_empty());
    if needs_pin {
        // Checked even when it won't be saved, so a typo shows up now rather
        // than on the first push.
        let Some(pin) = pin else { return err("this key needs the YubiKey's PIN") };
        if let Err(e) = piv::check(req.serial, slot, Some(pin)) {
            return err(e);
        }
    }
    let comment = format!("{} slot {}", card.label, info.slot);
    let secret = if hardware.sealed { pin } else { None };
    match a.agent.store().add_hardware(&req.name, &comment, algorithm, &info.public_key, hardware, secret) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

/// Stop saving a YubiKey key's PIN: the sealed copy is deleted, and the
/// PIN is asked once per session from now on. `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; `key_id` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_forget_hardware_secret(agent: *const SshushAgent, key_id: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    a.agent.forget_secret(id);
    match a.agent.store().forget_hardware_secret(id) {
        Ok(info) => ok(info),
        Err(e) => err(e),
    }
}

/// Enter a hardware key's secret again (a YubiKey PIN that was changed or
/// refused), or start saving it. Checked on the YubiKey first (one try), then sealed in place of
/// the old one. `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; strings NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_set_hardware_secret(
    agent: *const SshushAgent,
    key_id: *const c_char,
    secret: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    let Some(secret) = (unsafe { str_arg(secret) }) else { return err("PIN is required") };
    let meta = match a.agent.store().meta(id) {
        Ok(m) => m,
        Err(e) => return err(e),
    };
    let Some(hw) = meta.hardware.filter(|hw| hw.kind == HardwareKind::Piv) else {
        return err("only YubiKey keys have a PIN");
    };
    let (serial, slot) = match piv::parse_handle(&hw.handle) {
        Ok(h) => h,
        Err(e) => return err(e),
    };
    if let Err(e) = piv::check(serial, slot, Some(secret)) {
        return err(e);
    }
    a.agent.forget_secret(id);
    match a.agent.store().set_hardware_secret(id, secret) {
        Ok(info) => ok(info),
        Err(e) => err(e),
    }
}

/// Export as a passphrase-protected OpenSSH key. Shows Touch ID (via
/// `decapsulate`). `{"ok": "<pem>"}`
///
/// # Safety
/// `agent` must be a live handle; strings NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_export_openssh(
    agent: *const SshushAgent,
    key_id: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let (Some(id), Some(pass)) = (unsafe { str_arg(key_id) }, unsafe { str_arg(passphrase) }) else {
        return err("key id and passphrase are required");
    };
    let name = a.agent.store().info(id).map(|i| i.meta.name).unwrap_or_default();
    let identity = a.agent.device_identity(format!("export your SSH key “{name}”"));
    match a.agent.store().export_openssh(id, &identity, pass) {
        Ok(pem) => ok(pem.as_str()),
        Err(e) => err(e),
    }
}

#[derive(serde::Deserialize)]
struct ExportTransfer {
    key_ids: Vec<String>,
    /// The other Mac's `age1tagpq1…` recipient.
    recipient: String,
    /// This Mac's name, shown on the other Mac.
    from: String,
}

/// Encrypt keys and their settings to another Mac (see `transfer.rs`).
/// `request_json`: `{"key_ids": [...], "recipient", "from"}`. Asks for
/// Touch ID once per software key unless the app holds one approval for the
/// whole call. `{"ok": "<armored age file>"}`
///
/// # Safety
/// `agent` must be a live handle; `request_json` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_export_transfer(
    agent: *const SshushAgent,
    request_json: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(json) = (unsafe { str_arg(request_json) }) else { return err("request is required") };
    let req: ExportTransfer = match serde_json::from_str(json) {
        Ok(r) => r,
        Err(e) => return err(format!("invalid request: {e}")),
    };
    let n = req.key_ids.len();
    let identity = a.agent.device_identity(format!("move {n} key{} to another Mac", if n == 1 { "" } else { "s" }));
    let store = a.agent.store();
    match transfer::export(store, a.agent.device_public(), &req.key_ids, &req.recipient, &req.from, &identity) {
        Ok(file) => ok(file.as_str()),
        Err(e) => err(e),
    }
}

/// Open a transfer file made for this Mac (Touch ID) and add its keys.
/// `{"ok": ImportReport}`
///
/// # Safety
/// `agent` must be a live handle; `file` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_import_transfer(agent: *const SshushAgent, file: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(file) = (unsafe { str_arg(file) }) else { return err("file is required") };
    let identity = a.agent.device_identity("import keys from another Mac");
    match transfer::import(a.agent.store(), file.as_bytes(), &identity) {
        Ok(report) => {
            a.sync_ssh_config();
            ok(report)
        }
        Err(e) => err(e),
    }
}

/// # Safety
/// `agent` must be a live handle; `key_id` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_delete_key(agent: *const SshushAgent, key_id: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    a.agent.lock_all();
    match a.agent.store().delete(id) {
        Ok(()) => {
            a.sync_ssh_config();
            ok(true)
        }
        Err(e) => err(e),
    }
}

fn validate_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err("name must be one line of at most 100 characters");
    }
    Ok(name.to_string())
}

/// Replace a key's policy (assigned hosts etc.) and/or name. `policy_json` is a
/// `KeyPolicy`; either argument may be NULL to leave it unchanged.
/// `{"ok": KeyMeta}`
///
/// # Safety
/// `agent` must be a live handle; strings NUL-terminated or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_update_key(
    agent: *const SshushAgent,
    key_id: *const c_char,
    name: *const c_char,
    policy_json: *const c_char,
) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    // Read verified KeyInfo (never raw `<id>.json`) so an unsigned outside edit
    // can never be silently signed during a partial update (e.g. a rename).
    let info = match a.agent.store().info(id) {
        Ok(i) => i,
        Err(e) => return err(e),
    };
    if info.settings == crate::settings::SettingsState::Changed {
        return err("this key's settings file was edited outside SSHush; put the file back before changing settings");
    }
    let mut name_val = info.meta.name;
    let mut policy_val = info.meta.policy;
    if let Some(name) = unsafe { str_arg(name) } {
        match validate_name(name) {
            Ok(n) => name_val = n,
            Err(e) => return err(e),
        }
    }
    if let Some(json) = unsafe { str_arg(policy_json) } {
        match serde_json::from_str::<KeyPolicy>(json) {
            Ok(p) => {
                if let Err(e) = p.validate_hosts() {
                    return err(e);
                }
                policy_val = p;
            }
            Err(e) => return err(format!("invalid policy: {e}")),
        }
    }
    // Saved only once the key has signed the new settings (settings.rs).
    let signed = match a.agent.sign_settings(id, &name_val, &policy_val) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    match a.agent.store().save_settings(id, signed) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info.meta)
        }
        Err(e) => err(e),
    }
}

/// Approve the settings of a key that has none approved yet (new hardware
/// keys, keys brought from another Mac, keys from before signed settings):
/// the key signs them. Not for a key whose file was edited outside SSHush:
/// changes are proposed through the settings file. `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; `key_id` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_approve_settings(agent: *const SshushAgent, key_id: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    let meta = match a.agent.store().meta(id) {
        Ok(m) => m,
        Err(e) => return err(e),
    };
    let approved = meta.signed.as_ref().is_some_and(|s| {
        a.agent.store().public_key(id).is_ok_and(|pk| crate::settings::verify(&pk, s))
    });
    if approved {
        return err("this key's settings are already approved; propose changes in SSHush or in ~/.sshush/settings.json");
    }
    let name = match validate_name(&meta.name) {
        Ok(n) => n,
        Err(e) => return err(e),
    };
    if let Err(e) = meta.policy.validate_hosts() {
        return err(e);
    }
    match a.agent.sign_settings(id, &name, &meta.policy).and_then(|s| a.agent.store().save_settings(id, s).map_err(|e| e.to_string())) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

/// What's waiting in ~/.sshush/settings.json (brings the file up to date
/// first). `{"ok": Proposal}`
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_settings_proposal(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    match a.agent.settings_proposal() {
        Ok(p) => ok(p),
        Err(e) => err(e),
    }
}

/// Approve the changes in the settings file the user was shown (`digest`
/// from the proposal): each key signs its new settings. May prompt; never
/// call it on the main thread. `{"ok": number of keys changed}`
///
/// # Safety
/// `agent` must be a live handle; `digest` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_approve_settings_file(agent: *const SshushAgent, digest: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(digest) = (unsafe { str_arg(digest) }) else { return err("digest is required") };
    match a.agent.approve_settings_file(digest) {
        Ok(n) => {
            a.sync_ssh_config();
            ok(n)
        }
        Err(e) => err(e),
    }
}

/// Throw away the changes waiting in the settings file. `{"ok": true}`
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_reject_settings_file(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    match a.agent.reject_settings_file() {
        Ok(()) => ok(true),
        Err(e) => err(e),
    }
}

/// Undo an outside change: go back to the key's last approved settings.
/// `{"ok": KeyInfo}`
///
/// # Safety
/// `agent` must be a live handle; `key_id` NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_restore_settings(agent: *const SshushAgent, key_id: *const c_char) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    let Some(id) = (unsafe { str_arg(key_id) }) else { return err("key id is required") };
    match a.agent.store().restore_settings(id) {
        Ok(info) => {
            a.sync_ssh_config();
            ok(info)
        }
        Err(e) => err(e),
    }
}

/// `{"ok": SetupStatus}`: whether ~/.ssh/config includes SSHush's file.
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_ssh_setup_status(agent: *const SshushAgent) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    match sshconfig::status(&a.ssh) {
        Ok(s) => ok(s),
        Err(e) => err(e),
    }
}

/// Add (`enable` = true) or remove the Include at the top of ~/.ssh/config.
/// `{"ok": SetupStatus}`
///
/// # Safety
/// `agent` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_agent_ssh_setup(agent: *const SshushAgent, enable: bool) -> *mut c_char {
    let Some(a) = (unsafe { agent.as_ref() }) else { return err("no agent") };
    a.sync_ssh_config();
    let done = if enable { sshconfig::install(&a.ssh) } else { sshconfig::uninstall(&a.ssh) };
    match done.and_then(|()| sshconfig::status(&a.ssh)) {
        Ok(s) => ok(s),
        Err(e) => err(format!("couldn't update {}: {e}", a.ssh.user_config.display())),
    }
}

/// `age1tagpq1…` for a device public key (e.g. to show in the app or to
/// encrypt backups to this Mac with the standard `age` tool).
///
/// # Safety
/// `bytes` must be valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_device_recipient(bytes: *const u8, len: usize) -> *mut c_char {
    if bytes.is_null() {
        return err("no key");
    }
    match DevicePublicKey::from_bytes(unsafe { std::slice::from_raw_parts(bytes, len) }) {
        Ok(pk) => ok(pk.to_recipient_string()),
        Err(e) => err(e),
    }
}

/// # Safety
/// `s` must come from a `sshush_*` function, or be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sshush_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}
