//! The agent: answers ssh-agent requests using the store, policy and platform.

use std::collections::{HashMap, VecDeque};
use std::time::SystemTime;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::encoding::Encode;
use ssh_key::{HashAlg, PrivateKey, PublicKey, Signature};

use crate::classify::{self, Operation};
use crate::hardware::{self, Factor, HardwareError, HardwareKey, HardwareSignRequest, KeyBackend};
use crate::hybrid::{DeviceDecapsulator, DeviceIdentity, DevicePublicKey, SharedSecrets};
use crate::platform::{
    Approval, ApprovalRequest, CallerInfo, Destination, DeviceRequest, Event, Grant, Peer, Platform, SecretRequest,
    Who,
};
use crate::policy::{self, Decision, DestinationInput, KeyPolicy, PolicyInput};
use crate::settings::{self, SettingsState, SignedSettings};
use crate::procinfo;
use crate::proto::{self, Request};
use crate::sessionbind::{self, Binding};
use crate::settingsfile;
use crate::store::{KeyInfo, Store, StoreError};

/// Per-connection state. ssh opens one agent connection per ssh process.
pub struct Connection {
    pub peer: Peer,
    caller: Option<CallerInfo>,
    bindings: Vec<Binding>,
}

impl Connection {
    pub fn new(peer: Peer) -> Self {
        Self {
            peer,
            caller: None,
            bindings: vec![],
        }
    }
}

/// No decrypted keys are kept. A signature decrypts the key in hardware,
/// signs, and drops it (`PrivateKey` zeroizes on drop), so plaintext exists
/// for milliseconds:
/// - first use after unlocking: decrypt with the device key (Touch ID), then
///   re-wrap to the platform's session key and keep only that ciphertext;
/// - after that: decrypt the session copy (hardware, no prompt).
///
/// Locking drops the session copies, and the platform drops the session key.
#[derive(Default)]
struct State {
    /// Remembered approvals ("this app, any repo, until locked", …).
    approvals: Vec<Approved>,
    next_id: u64,
    /// Key id → (session public key it's wrapped to, expected key fingerprint,
    /// age ciphertext). Binding the fingerprint ensures swapping `<id>.pub` can
    /// never reuse an existing session copy.
    wrapped: HashMap<String, (DevicePublicKey, String, Vec<u8>)>,
    /// Hardware keys used since the keys last locked: their `per_unlock`
    /// interaction (Touch ID, PIN) is done. The hardware counterpart of
    /// `wrapped`.
    hardware_unlocked: std::collections::HashSet<String>,
    /// Key id → why the PIN typed last time didn't work, for the next PIN
    /// prompt ("wrong PIN, 2 tries left").
    secret_errors: HashMap<String, String>,
}

/// Lets the session key act as an age identity.
struct SessionDecapsulator<'a>(&'a dyn Platform);

impl DeviceDecapsulator for SessionDecapsulator<'_> {
    fn decapsulate(&self, ct_pq: &[u8], ct_t: &[u8], _reason: &str) -> Result<SharedSecrets, String> {
        self.0.session_decapsulate(ct_pq, ct_t)
    }
}

pub struct AgentConfig {
    /// How long a signature waits for an unplugged YubiKey to be plugged in.
    pub device_wait: Duration,
    /// Where the editable settings file goes (`~/.sshush`); `None` = no
    /// settings file (tests).
    pub settings_dir: Option<std::path::PathBuf>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self { device_wait: Duration::from_secs(60), settings_dir: None }
    }
}

/// Extension requests `sshush` (the CLI) sends over the agent socket.
pub const SETTINGS_STATUS_EXTENSION: &str = "settings-status@sshu.sh";
pub const SETTINGS_REVIEW_EXTENSION: &str = "settings-review@sshu.sh";

/// What the CLI gets back: the settings file's state and the keys.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SettingsStatus {
    pub file: String,
    pub docs: String,
    pub proposal: settingsfile::Proposal,
    pub keys: Vec<KeySummary>,
    /// `review`: whether the app was asked to show the review.
    #[serde(default)]
    pub review_shown: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KeySummary {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub public_key: String,
    pub settings: SettingsState,
    pub policy: KeyPolicy,
}

/// Maximum number of `session-bind@openssh.com` entries accepted on a single
/// connection, preventing unbounded memory growth from a malicious peer.
const MAX_BINDINGS: usize = 16;
/// Minimum interval between `Event::ReviewSettings` notifications for the same
/// proposal digest, stopping a rogue script from hijacking UI focus in a loop.
const REVIEW_NOTIFY_COOLDOWN: Duration = Duration::from_secs(5);
/// At most this many requests wait for a prompt at once (prompts are shown
/// one at a time); more are denied straight away.
const MAX_WAITING_PROMPTS: usize = 8;
/// A caller whose requests were denied this many times within
/// `DENIAL_WINDOW` gets no more prompts until `COOL_DOWN` has passed. Stops a
/// script from flooding prompts until one is approved out of habit.
const MAX_DENIALS: usize = 3;
const DENIAL_WINDOW: Duration = Duration::from_secs(60);
const COOL_DOWN: Duration = Duration::from_secs(60);

/// Prompt flood limits (§7.3 of the design).
#[derive(Default)]
struct PromptGuard {
    waiting: usize,
    /// Caller key → recent denials (newest last).
    denials: HashMap<String, VecDeque<Instant>>,
    /// Caller key → no prompts until then.
    cooling: HashMap<String, Instant>,
}

impl PromptGuard {
    /// Throttling key: the app if known, else the session, else the pid.
    fn key(caller: &CallerInfo) -> String {
        caller
            .app_key
            .clone()
            .or_else(|| caller.session_id.clone())
            .unwrap_or_else(|| format!("pid:{}", caller.pid))
    }

    /// Reserve a prompt slot, or say why not.
    fn enter(&mut self, key: &str, now: Instant) -> Result<(), String> {
        self.cooling.retain(|_, until| now < *until);
        self.denials.retain(|_, list| {
            while list.front().is_some_and(|t| now.duration_since(*t) > DENIAL_WINDOW) {
                list.pop_front();
            }
            !list.is_empty()
        });
        if self.cooling.contains_key(key) {
            return Err("too many denied requests from this app; not asking again for a minute".into());
        }
        if self.waiting >= MAX_WAITING_PROMPTS {
            return Err("too many requests are already waiting for approval".into());
        }
        self.waiting += 1;
        Ok(())
    }

    fn leave(&mut self, key: &str, denied: bool, now: Instant) {
        self.waiting = self.waiting.saturating_sub(1);
        if !denied {
            self.denials.remove(key);
            return;
        }
        let list = self.denials.entry(key.to_string()).or_default();
        list.push_back(now);
        while list.front().is_some_and(|t| now.duration_since(*t) > DENIAL_WINDOW) {
            list.pop_front();
        }
        if list.len() >= MAX_DENIALS {
            self.denials.remove(key);
            self.cooling.insert(key.to_string(), now + COOL_DOWN);
        }
    }
}

pub struct Agent {
    store: Store,
    device: DevicePublicKey,
    platform: Arc<dyn Platform>,
    config: AgentConfig,
    state: Mutex<State>,
    prompts: Mutex<PromptGuard>,
    /// Rate-limit `settings-review@sshu.sh` UI notifications: `(digest, at)`.
    last_review_notify: Mutex<Option<(String, Instant)>>,
    /// Bumped by `cancel_device_wait`: waits that started before give up.
    device_wait_generation: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Status {
    /// How many remembered approvals are active.
    pub approved_sessions: usize,
}

/// A remembered approval.
#[derive(Debug, Clone)]
struct Approved {
    id: u64,
    key_id: String,
    /// SHA-256 fingerprint of the key that was approved; prevents a swapped
    /// `<id>.pub` from inheriting an existing approval.
    key_fingerprint: String,
    key_name: String,
    who: Who,
    /// The session id or app key it's for.
    who_key: String,
    who_label: String,
    /// Limited to this repository (its key), if set.
    repo_key: Option<String>,
    repo_name: Option<String>,
    expires: Option<Instant>,
    created: SystemTime,
    last_used: SystemTime,
    uses: u32,
}

impl Approved {
    fn live(&self, now: Instant) -> bool {
        self.expires.is_none_or(|t| now < t)
    }

    /// Whether this approval covers a request with `(key_id, key_fingerprint)`
    /// from `caller`.
    fn covers(&self, key_id: &str, key_fingerprint: &str, caller: &CallerInfo) -> bool {
        if self.key_id != key_id || self.key_fingerprint != key_fingerprint {
            return false;
        }
        let who = match self.who {
            Who::Session => caller.trusted_session_id(),
            Who::App => caller.trusted_app_key(),
        };
        if who != Some(&self.who_key) {
            return false;
        }
        match &self.repo_key {
            None => true,
            Some(k) => caller.repo.as_ref().is_some_and(|r| &r.key == k),
        }
    }
}

/// An active approval, for the app's list.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ApprovalInfo {
    pub id: u64,
    pub key_id: String,
    pub key_name: String,
    pub who: Who,
    /// "Claude", "Claude Code session", "Terminal tab", …
    pub who_label: String,
    /// The session id or app key it matches (`CallerInfo::trusted_session_id`
    /// / `trusted_app_key`), so the app can tell which activity it covers.
    pub who_key: String,
    /// The repository it's limited to; None = any.
    pub repo: Option<String>,
    /// That repository's key (`RepoRef::key`).
    pub repo_key: Option<String>,
    /// Seconds left; None = until the keys lock.
    pub expires_in: Option<u64>,
    /// Unix seconds.
    pub created_at: u64,
    pub last_used_at: u64,
    pub uses: u32,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// How the "who" of a grant is described.
fn who_label(who: Who, caller: &CallerInfo) -> String {
    let app = caller.app_name.clone().unwrap_or_else(|| "this app".into());
    match who {
        Who::App => app,
        Who::Session => match (&caller.ai_agent, caller.session_id.as_deref()) {
            (Some(ai), _) => format!("{ai} session"),
            (None, Some(s)) if s.starts_with("sid:") => format!("{app} tab"),
            _ => format!("{app} session"),
        },
    }
}

impl Agent {
    pub fn new(store: Store, device: DevicePublicKey, platform: Arc<dyn Platform>, config: AgentConfig) -> Self {
        Self {
            store,
            device,
            platform,
            config,
            state: Mutex::new(State::default()),
            prompts: Mutex::new(PromptGuard::default()),
            last_review_notify: Mutex::new(None),
            device_wait_generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    fn settings_paths(&self) -> Option<settingsfile::Paths> {
        self.config.settings_dir.as_deref().map(|dir| settingsfile::Paths::new(dir, self.store.dir()))
    }

    /// Bring the settings file up to date (after any change) and return
    /// what's waiting in it for the user's approval.
    pub fn settings_proposal(&self) -> Result<settingsfile::Proposal, String> {
        let Some(paths) = self.settings_paths() else { return Ok(Default::default()) };
        let keys = self.store.list().map_err(|e| e.to_string())?;
        paths.sync(&keys).map_err(|e| format!("couldn't update {}: {e}", paths.file.display()))
    }

    /// The user approved the changes in the settings file they were shown
    /// (`digest`): each key signs its new settings. Prompts like any use of
    /// the keys, so never call it on the app's main thread.
    pub fn approve_settings_file(&self, digest: &str) -> Result<usize, String> {
        let proposal = self.settings_proposal()?;
        if !proposal.errors.is_empty() {
            return Err(proposal.errors.join("\n"));
        }
        if proposal.digest.as_deref() != Some(digest) {
            return Err("The settings file changed while you were looking at it. Review it again.".into());
        }
        for change in &proposal.changes {
            let signed = self.sign_settings(&change.id, &change.name, &change.policy)?;
            self.store.save_settings(&change.id, signed).map_err(|e| e.to_string())?;
        }
        self.settings_proposal()?;
        Ok(proposal.changes.len())
    }

    /// Throw away the changes waiting in the settings file.
    pub fn reject_settings_file(&self) -> Result<(), String> {
        let Some(paths) = self.settings_paths() else { return Ok(()) };
        let keys = self.store.list().map_err(|e| e.to_string())?;
        paths.reject(&keys).map_err(|e| format!("couldn't update {}: {e}", paths.file.display()))
    }

    fn settings_status(&self) -> Result<SettingsStatus, String> {
        let proposal = self.settings_proposal()?;
        let paths = self.settings_paths().ok_or("this agent has no settings file")?;
        let keys = self.store.list().map_err(|e| e.to_string())?;
        Ok(SettingsStatus {
            file: paths.file.display().to_string(),
            docs: paths.docs.display().to_string(),
            proposal,
            keys: keys
                .iter()
                .map(|k| KeySummary {
                    id: k.meta.id.clone(),
                    name: k.meta.name.clone(),
                    fingerprint: k.meta.fingerprint.clone(),
                    kind: settingsfile::kind(k),
                    public_key: k.public_key.clone(),
                    settings: k.settings,
                    policy: k.meta.policy.clone(),
                })
                .collect(),
            review_shown: false,
        })
    }

    /// `sshush status` / `sshush review`. Not through a forwarded agent: a
    /// remote machine has no business opening reviews on this Mac.
    fn settings_extension(&self, conn: &mut Connection, review: bool) -> Vec<u8> {
        if conn.bindings.iter().any(|b| b.forwarded) {
            return proto::failure();
        }
        let mut status = match self.settings_status() {
            Ok(s) => s,
            Err(e) => {
                debug(&format!("settings status failed: {e}"));
                return proto::failure();
            }
        };
        if review && status.proposal.errors.is_empty() && !status.proposal.changes.is_empty() {
            let digest = status.proposal.digest.clone().unwrap_or_default();
            let now = Instant::now();
            let should_notify = {
                let mut last = self.last_review_notify.lock().unwrap();
                let suppressed = last
                    .as_ref()
                    .is_some_and(|(d, at)| *d == digest && now.duration_since(*at) < REVIEW_NOTIFY_COOLDOWN);
                if !suppressed {
                    *last = Some((digest, now));
                }
                !suppressed
            };
            if should_notify {
                let caller = self.caller(conn);
                self.platform.notify(&Event::ReviewSettings { caller });
            }
            status.review_shown = true;
        }
        proto::success_with(&serde_json::to_vec(&status).expect("serialize"))
    }

    /// This Mac's device recipient public key.
    pub fn device_public(&self) -> &DevicePublicKey {
        &self.device
    }

    pub fn device_identity(&self, reason: impl Into<String>) -> DeviceIdentity<'_> {
        DeviceIdentity {
            public: self.device.clone(),
            decapsulator: self.platform.as_ref(),
            reason: reason.into(),
        }
    }

    /// Forget session approvals (screen lock, sleep, "Lock all"). The
    /// platform drops its authenticated device session on the Locked event.
    pub fn lock_all(&self) {
        let mut s = self.state.lock().unwrap();
        s.approvals.clear();
        s.wrapped.clear();
        s.hardware_unlocked.clear();
        s.secret_errors.clear();
        drop(s);
        self.platform.notify(&Event::Locked);
    }

    pub fn status(&self) -> Status {
        let s = self.state.lock().unwrap();
        let now = Instant::now();
        Status { approved_sessions: s.approvals.iter().filter(|a| a.live(now)).count() }
    }

    /// Active approvals, newest first.
    pub fn approvals(&self) -> Vec<ApprovalInfo> {
        let mut s = self.state.lock().unwrap();
        let now = Instant::now();
        s.approvals.retain(|a| a.live(now));
        s.approvals
            .iter()
            .rev()
            .map(|a| ApprovalInfo {
                id: a.id,
                key_id: a.key_id.clone(),
                key_name: a.key_name.clone(),
                who: a.who,
                who_label: a.who_label.clone(),
                who_key: a.who_key.clone(),
                repo: a.repo_name.clone(),
                repo_key: a.repo_key.clone(),
                expires_in: a.expires.map(|t| t.saturating_duration_since(now).as_secs()),
                created_at: unix(a.created),
                last_used_at: unix(a.last_used),
                uses: a.uses,
            })
            .collect()
    }

    /// Forget one approval (`id`), or all of them (`None`). Unlike locking,
    /// unlocked keys stay unlocked; the next request just asks again.
    pub fn revoke(&self, id: Option<u64>) -> bool {
        let mut s = self.state.lock().unwrap();
        let before = s.approvals.len();
        match id {
            Some(id) => s.approvals.retain(|a| a.id != id),
            None => s.approvals.clear(),
        }
        let changed = s.approvals.len() != before;
        drop(s);
        if changed {
            self.platform.notify(&Event::ApprovalsChanged);
        }
        changed
    }

    /// Remember `grant` for `caller` using key `(key_id, key_fingerprint)`.
    /// Returns false (and remembers nothing) if the caller can't be identified
    /// that way.
    fn remember(
        &self,
        grant: Grant,
        key_id: &str,
        key_fingerprint: &str,
        key_name: &str,
        caller: &CallerInfo,
    ) -> bool {
        let who_key = match grant.who {
            Who::Session => caller.trusted_session_id(),
            Who::App => caller.trusted_app_key(),
        };
        let Some(who_key) = who_key.cloned() else { return false };
        let (repo_key, repo_name) = if grant.this_repo {
            match &caller.repo {
                Some(r) => (Some(r.key.clone()), Some(r.name.clone())),
                None => return false,
            }
        } else {
            (None, None)
        };
        let now = SystemTime::now();
        let mut s = self.state.lock().unwrap();
        s.next_id += 1;
        let id = s.next_id;
        // A new answer for the same who/where replaces the old one.
        s.approvals.retain(|a| {
            !(a.key_id == key_id
                && a.key_fingerprint == key_fingerprint
                && a.who == grant.who
                && a.who_key == who_key
                && a.repo_key == repo_key)
        });
        s.approvals.push(Approved {
            id,
            key_id: key_id.to_string(),
            key_fingerprint: key_fingerprint.to_string(),
            key_name: key_name.to_string(),
            who: grant.who,
            who_key,
            who_label: who_label(grant.who, caller),
            repo_key,
            repo_name,
            expires: grant.seconds.map(|secs| Instant::now() + Duration::from_secs(secs.max(1))),
            created: now,
            last_used: now,
            uses: 1,
        });
        true
    }

    fn caller(&self, conn: &mut Connection) -> CallerInfo {
        if conn.caller.is_none() {
            conn.caller = Some(self.platform.caller_info(conn.peer));
        }
        let mut caller = conn.caller.clone().unwrap();
        // The connection can outlive the process that opened it (or the
        // process can exec something else and keep the socket), so check on
        // every request that it's still the process we described.
        if caller.unverified.is_none() && !procinfo::peer_is_current(&conn.peer) {
            caller.unverified = Some("the process that connected has exited or changed".into());
            conn.caller = Some(caller.clone());
        }
        caller
    }

    pub fn handle(&self, conn: &mut Connection, msg: &[u8]) -> Vec<u8> {
        let request = match Request::parse(msg) {
            Ok(r) => r,
            Err(_) => return proto::failure(),
        };
        match request {
            Request::RequestIdentities => self.identities(conn),
            Request::Sign { key_blob, data, flags } => self.sign(conn, &key_blob, &data, flags),
            Request::Extension { name, contents } if name == sessionbind::EXTENSION_NAME => {
                // Match OpenSSH PROTOCOL.agent: cap bindings and refuse any new
                // binding once a non-forwarding auth binding has been set.
                if conn.bindings.len() >= MAX_BINDINGS || conn.bindings.iter().any(|b| !b.forwarded) {
                    debug("session-bind rejected: binding limit or already bound for auth");
                    return proto::failure();
                }
                match sessionbind::parse_and_verify(&contents) {
                    Ok(binding) => {
                        if conn
                            .bindings
                            .iter()
                            .any(|b| b.session_id == binding.session_id && b.host_key_fingerprint != binding.host_key_fingerprint)
                        {
                            debug("session-bind rejected: conflicting host key for session id");
                            return proto::failure();
                        }
                        debug(&format!("session-bind ok: {} forwarded={}", binding.host_key_fingerprint, binding.forwarded));
                        conn.bindings.push(binding);
                        proto::success()
                    }
                    Err(e) => {
                        debug(&format!("session-bind rejected: {e}"));
                        proto::failure()
                    }
                }
            }
            Request::Extension { name, .. } if name == SETTINGS_STATUS_EXTENSION => self.settings_extension(conn, false),
            Request::Extension { name, .. } if name == SETTINGS_REVIEW_EXTENSION => self.settings_extension(conn, true),
            Request::Extension { .. } | Request::Other(_) => proto::failure(),
            Request::Management(kind) => {
                let caller = self.caller(conn);
                self.platform.notify(&Event::Refused {
                    request: management_name(kind).into(),
                    caller,
                });
                proto::failure()
            }
        }
    }

    fn identities(&self, conn: &mut Connection) -> Vec<u8> {
        let Ok(keys) = self.store.list() else {
            return proto::failure();
        };
        let conn_forwarded = conn.bindings.iter().any(|b| b.forwarded);
        let destination = conn.bindings.last().map(|b| b.host_key_fingerprint.clone());
        let mut answer = vec![];
        // Keys whose YubiKey isn't plugged in go last: other keys get tried
        // first, and signing with one of these asks to plug it in.
        let mut unplugged = vec![];
        for k in &keys {
            // Never advertise keys that disallow forwarding to a forwarded agent.
            if conn_forwarded && !k.meta.policy.allow_forwarded {
                continue;
            }
            // When we know the server, only offer keys that may be used for it.
            // This also keeps ssh under the server's MaxAuthTries.
            if let Some(fp) = &destination {
                let hosts = &k.meta.policy.hosts;
                if !hosts.is_empty() && !hosts.iter().any(|h| &h.host_key_fingerprint == fp) {
                    continue;
                }
            }
            let mut missing = false;
            if let KeyBackend::Hardware(hw) = k.meta.backend() {
                if !self.platform.hardware_available(hw) {
                    // A missing removable key is still offered when it's
                    // clearly the one for the job: local signing (no server)
                    // or a server it's assigned to. Not to every server, or
                    // each login would ask to plug in the YubiKey.
                    let wanted = match &destination {
                        None => true,
                        Some(fp) => k.meta.policy.hosts.iter().any(|h| &h.host_key_fingerprint == fp),
                    };
                    if !hw.kind.removable() || !wanted {
                        continue;
                    }
                    missing = true;
                }
            }
            if let Ok(pk) = PublicKey::from_openssh(&k.public_key) {
                if let Ok(blob) = pk.key_data().encode_vec() {
                    let entry = (blob, k.meta.name.clone());
                    if missing { unplugged.push(entry) } else { answer.push(entry) }
                }
            }
        }
        answer.extend(unplugged);
        proto::identities_answer(&answer)
    }

    fn find_key(&self, key_blob: &[u8]) -> Option<KeyInfo> {
        let keys = self.store.list().ok()?;
        keys.into_iter().find(|k| {
            PublicKey::from_openssh(&k.public_key)
                .ok()
                .and_then(|pk| pk.key_data().encode_vec().ok())
                .is_some_and(|blob| blob == key_blob)
        })
    }

    fn sign(&self, conn: &mut Connection, key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let caller = self.caller(conn);
        let Some(key) = self.find_key(key_blob) else {
            return proto::failure();
        };
        let operation = classify::classify(data);
        if matches!(&operation, Operation::Sshsig { namespace } if namespace == settings::NAMESPACE) {
            debug("deny: settings namespace is SSHush's own");
            self.platform.notify(&Event::Denied {
                key_name: Some(key.meta.name.clone()),
                reason: "that kind of signature is reserved for SSHush itself".into(),
                caller,
            });
            return proto::failure();
        }
        // Only settings the key itself signed count (see `settings.rs`). A
        // key whose file was edited outside SSHush keeps working on the
        // settings it signed (`Store::list` reports those); one that never
        // signed any is refused.
        if key.settings == SettingsState::Unapproved {
            let reason =
                format!("its settings haven't been approved yet; approve them in SSHush (Keys → “{}”)", key.meta.name);
            debug(&format!("deny: {reason}"));
            self.platform.notify(&Event::Denied { key_name: Some(key.meta.name.clone()), reason, caller });
            return proto::failure();
        }

        let Ok(expected_public) = PublicKey::from_openssh(&key.public_key) else {
            return proto::failure();
        };
        let expected_fingerprint = expected_public.fingerprint(HashAlg::Sha256).to_string();
        let Some(signed_settings) = key.meta.signed.as_ref() else {
            let reason =
                format!("its settings haven't been approved yet; approve them in SSHush (Keys → “{}”)", key.meta.name);
            debug(&format!("deny: {reason}"));
            self.platform.notify(&Event::Denied { key_name: Some(key.meta.name.clone()), reason, caller });
            return proto::failure();
        };

        // For SSH userauth, the public key inside SSH_MSG_USERAUTH_REQUEST must
        // match the key requested in SSH_AGENTC_SIGN_REQUEST.
        if let Operation::Auth { public_key: Some(auth_pk), .. } = &operation {
            if auth_pk.as_slice() != key_blob {
                debug("deny: userauth public key doesn't match requested signing key");
                self.platform.notify(&Event::Denied {
                    key_name: Some(key.meta.name.clone()),
                    reason: "login data names a different key than requested".into(),
                    caller,
                });
                return proto::failure();
            }
        }

        // Sticky forwarding flag for the entire connection: once any hop was
        // forwarded, every subsequent request on this socket is forwarded,
        // regardless of whether `destination` matched a bound session.
        let conn_forwarded = conn.bindings.iter().any(|b| b.forwarded);

        // A login's session id must match a session ssh bound to a verified
        // host key on this connection; that's how we know the destination.
        let destination = match &operation {
            Operation::Auth { session_id, .. } => conn
                .bindings
                .iter()
                .find(|b| &b.session_id == session_id)
                .map(|b| Destination {
                    host_key_fingerprint: b.host_key_fingerprint.clone(),
                    host_name: key
                        .meta
                        .policy
                        .hosts
                        .iter()
                        .find(|h| h.host_key_fingerprint == b.host_key_fingerprint)
                        .map(|h| h.name.clone()),
                    forwarded: b.forwarded || conn_forwarded,
                }),
            _ => None,
        };

        // For host-bound logins, the host key in the signed data must be the
        // one ssh bound this session to; otherwise refuse.
        if let (Operation::Auth { session_id, hostbound_key: Some(hk), .. }, Some(_)) = (&operation, &destination) {
            let bound = conn.bindings.iter().find(|b| &b.session_id == session_id);
            let matches = bound.is_some_and(|b| b.host_key.key_data().encode_vec().ok().as_deref() == Some(hk.as_slice()));
            if !matches {
                debug("deny: host-bound key doesn't match session-bind");
                self.platform.notify(&Event::Denied {
                    key_name: Some(key.meta.name.clone()),
                    reason: "login data names a different server than ssh reported".into(),
                    caller,
                });
                return proto::failure();
            }
        }

        // A remembered approval that covers this request, if any.
        let covering = {
            let mut s = self.state.lock().unwrap();
            let now = Instant::now();
            s.approvals.retain(|a| a.live(now));
            s.approvals
                .iter()
                .find(|a| a.covers(&key.meta.id, &expected_fingerprint, &caller))
                .map(|a| a.id)
        };
        let session_approved = covering.is_some();

        let decision = policy::decide(&PolicyInput {
            policy: key.meta.policy.clone(),
            operation: operation.clone(),
            destination: destination.as_ref().map(DestinationInput::from),
            forwarded: conn_forwarded,
            caller: caller.clone(),
            session_approved,
        });

        let mut grant: Option<Grant> = None;
        let prompted = matches!(decision, Decision::Ask);
        match decision {
            Decision::Deny(reason) => {
                debug(&format!("deny: {reason}; op={operation:?} bindings={}", conn.bindings.len()));
                self.platform.notify(&Event::Denied {
                    key_name: Some(key.meta.name.clone()),
                    reason,
                    caller,
                });
                return proto::failure();
            }
            Decision::Ask => {
                let guard_key = PromptGuard::key(&caller);
                if let Err(reason) = self.prompts.lock().unwrap().enter(&guard_key, Instant::now()) {
                    debug(&format!("deny without prompting: {reason}"));
                    self.platform.notify(&Event::Denied {
                        key_name: Some(key.meta.name.clone()),
                        reason,
                        caller,
                    });
                    return proto::failure();
                }
                let answer = self.platform.approve(&ApprovalRequest {
                    key_id: key.meta.id.clone(),
                    key_name: key.meta.name.clone(),
                    key_fingerprint: expected_fingerprint.clone(),
                    key_hardware: key.meta.hardware.as_ref().map(|h| h.kind),
                    key_device: key.meta.hardware.as_ref().and_then(|h| h.device.clone()),
                    operation: operation.clone(),
                    destination: destination.clone(),
                    forwarded: conn_forwarded,
                    caller: caller.clone(),
                });
                self.prompts.lock().unwrap().leave(&guard_key, answer == Approval::Deny, Instant::now());
                match answer {
                    Approval::Deny => {
                        self.platform.notify(&Event::Denied {
                            key_name: Some(key.meta.name.clone()),
                            reason: "denied by you".into(),
                            caller,
                        });
                        return proto::failure();
                    }
                    Approval::Unavailable => {
                        self.platform.notify(&Event::Denied {
                            key_name: Some(key.meta.name.clone()),
                            reason: "couldn't ask: the screen is locked or you're not at this Mac".into(),
                            caller,
                        });
                        return proto::failure();
                    }
                    Approval::Remember(g) => grant = Some(g),
                    Approval::Once => {}
                }
            }
            Decision::Allow => {}
        }

        let reason = format!(
            "use your SSH key “{}”{}",
            key.meta.name,
            describe_for_prompt(&operation, destination.as_ref())
        );
        let signed = match key.meta.backend() {
            KeyBackend::Software => match self.with_key(
                &key.meta.id,
                &expected_public,
                Some(signed_settings),
                &reason,
                |k| k.try_sign(data),
            ) {
                Ok(Ok(sig)) => Ok(sig),
                _ => Err("couldn't unlock the key".to_string()),
            },
            KeyBackend::Hardware(hw) => {
                let request = DeviceRequest {
                    operation: operation.clone(),
                    destination: destination.clone(),
                    forwarded: conn_forwarded,
                    caller: caller.clone(),
                };
                self.sign_hardware(&key, hw, data, flags, &reason, &request)
            }
        };
        let signature = match signed {
            Ok(sig) => sig,
            Err(reason) => {
                self.platform.notify(&Event::Denied {
                    key_name: Some(key.meta.name.clone()),
                    reason,
                    caller,
                });
                return proto::failure();
            }
        };
        let blob = match Signature::encode_vec(&signature) {
            Ok(b) => b,
            Err(_) => return proto::failure(),
        };
        // Only remember the approval once the key actually unlocked and signed,
        // so a cancelled Touch ID prompt doesn't leave the session approved.
        if let Some(g) = grant {
            if self.remember(g, &key.meta.id, &expected_fingerprint, &key.meta.name, &caller) {
                self.platform.notify(&Event::ApprovalsChanged);
            }
        } else if let Some(id) = covering {
            let mut s = self.state.lock().unwrap();
            if let Some(a) = s.approvals.iter_mut().find(|a| a.id == id) {
                a.last_used = SystemTime::now();
                a.uses += 1;
            }
        }
        let host = destination.as_ref().and_then(|d| d.host_name.as_deref());
        let git = matches!(&operation, Operation::Sshsig { namespace } if namespace == "git");
        if let Err(e) = self.store.record_use(&key.meta.id, host, git) {
            debug(&format!("couldn't record usage: {e}"));
        }
        self.platform.notify(&Event::Signed {
            key_name: key.meta.name.clone(),
            operation,
            destination,
            caller,
            prompted,
        });
        proto::sign_response(&blob)
    }

    /// Have the key sign `name` and `policy` as its approved settings (see
    /// `settings.rs`). Uses the key like any signature: Touch ID if the keys
    /// are locked (the app holds one approval around this), PIN and touch
    /// for a YubiKey. Doesn't save; [`Store::save_settings`] does.
    pub fn sign_settings(&self, id: &str, name: &str, policy: &KeyPolicy) -> Result<SignedSettings, String> {
        let key = self.store.info(id).map_err(|e| e.to_string())?;
        let public = PublicKey::from_openssh(&key.public_key).map_err(|e| e.to_string())?;
        let reason = format!("change the settings of your SSH key “{}”", key.meta.name);
        match key.meta.backend() {
            KeyBackend::Software => self
                .with_key(id, &public, None, &reason, |k| settings::sign(k, name, policy))
                .map_err(|_| "couldn't unlock the key".to_string())?,
            KeyBackend::Hardware(hw) => {
                let data = settings::signed_data(&public, name, policy);
                let request = DeviceRequest {
                    operation: Operation::Sshsig { namespace: settings::NAMESPACE.into() },
                    destination: None,
                    forwarded: false,
                    caller: CallerInfo { app_name: Some("SSHush".into()), ..CallerInfo::default() },
                };
                let signature = self.sign_hardware(&key, hw, &data, 0, &reason, &request)?;
                settings::from_device(&public, name, policy, signature)
            }
        }
    }

    /// Forward a signature to the key's device. The first use after the keys
    /// lock asks the platform to do the key's `per_unlock` interaction (Touch
    /// ID, PIN), like the device-key unlock of a software key; later ones
    /// don't, until the next lock. The result is checked against the public
    /// key, so a confused device can't make us hand out a bad signature.
    fn sign_hardware(
        &self,
        key: &KeyInfo,
        hw: &HardwareKey,
        data: &[u8],
        flags: u32,
        reason: &str,
        context: &DeviceRequest,
    ) -> Result<Signature, String> {
        let public = PublicKey::from_openssh(&key.public_key).map_err(|e| e.to_string())?;
        if hw.secret_rejected {
            return Err(format!(
                "{} refused the saved PIN; enter it again in SSHush (Keys → “{}”)",
                hw.kind.label(),
                key.meta.name
            ));
        }
        let device = hw.device.clone().unwrap_or_else(|| hw.kind.label().to_string());
        let mut unlock = !self.state.lock().unwrap().hardware_unlocked.contains(&key.meta.id);
        let mut secret = None;
        // "Ask for the PIN each session": typed once per unlock, kept only
        // as a session-key copy (saved below, once the device accepts it).
        let asked = !hw.sealed && hw.interaction.per_unlock.contains(&Factor::Pin);
        if asked {
            secret = Some(self.asked_secret(key, &device, reason, context)?);
            unlock = false;
        } else if hw.sealed {
            // Opening the secret is the unlock (Touch ID via the device key,
            // or the session copy), exactly as for a software key. Done
            // before waiting for an unplugged device: the approval prompt's
            // Touch ID is reused for it, and doesn't last while the user goes
            // looking for their YubiKey.
            secret = Some(zeroize::Zeroizing::new(
                self.with_secret(&key.meta.id, &key.meta.fingerprint, reason, |plain| {
                    String::from_utf8(plain.to_vec()).ok()
                })
                .map_err(|_| "couldn't unlock the key".to_string())?,
            ));
            unlock = false;
        }
        if hw.kind.removable() && !self.platform.hardware_available(hw) {
            self.wait_for_device(&key.meta.name, hw, &device, context)?;
        }
        let request = HardwareSignRequest {
            key_id: &key.meta.id,
            key_name: &key.meta.name,
            key: hw,
            algorithm: hardware::signature_algorithm(&public, flags),
            data,
            reason,
            unlock,
            secret: secret.as_ref().map(|s| s.as_str()),
        };
        // The device waits for a touch: say so (the app shows a hint).
        let touch = hw.interaction.per_signature.contains(&Factor::Touch);
        if touch {
            self.platform.notify(&Event::TouchDevice {
                key_name: key.meta.name.clone(),
                device: device.clone(),
                request: context.clone(),
            });
        }
        let result = self.platform.hardware_sign(&request);
        if asked && result.is_ok() {
            if let Some(pin) = &secret {
                self.keep_session_copy(&key.meta.id, &key.meta.fingerprint, pin.as_bytes());
            }
        }
        drop(secret);
        if touch {
            self.platform.notify(&Event::TouchDone { key_name: key.meta.name.clone() });
        }
        let raw = result.map_err(|e| match e {
            HardwareError::Cancelled => "couldn't unlock the key".to_string(),
            HardwareError::Unavailable(why) => format!("the key's device isn't available ({why})"),
            HardwareError::SecretRejected(why) if asked => {
                // Not saved anywhere: the next signature asks again, saying why.
                let mut s = self.state.lock().unwrap();
                s.wrapped.remove(&key.meta.id);
                s.secret_errors.insert(key.meta.id.clone(), why.clone());
                format!("{device} refused the PIN ({why})")
            }
            HardwareError::SecretRejected(why) => {
                // Never try a wrong PIN twice: the YubiKey locks after three.
                self.state.lock().unwrap().wrapped.remove(&key.meta.id);
                if let Err(e) = self.store.mark_secret_rejected(&key.meta.id) {
                    debug(&format!("couldn't mark the PIN rejected: {e}"));
                }
                format!("{device} refused the saved PIN ({why}); enter it again in SSHush")
            }
            HardwareError::Failed(why) => format!("{} couldn't sign: {why}", hw.kind.label()),
        })?;
        let signature = hardware::signature_from_device(&public, &raw).map_err(|e| e.to_string())?;
        signature::Verifier::verify(&public, data, &signature)
            .map_err(|_| format!("{} returned a signature that doesn't verify", hw.kind.label()))?;
        self.state.lock().unwrap().hardware_unlocked.insert(key.meta.id.clone());
        Ok(signature)
    }

    /// The PIN of a key set to "ask each session": the session copy if it
    /// was typed since the keys locked, else a prompt.
    fn asked_secret(
        &self,
        key: &KeyInfo,
        device: &str,
        reason: &str,
        context: &DeviceRequest,
    ) -> Result<zeroize::Zeroizing<String>, String> {
        if let Some(plain) = self.session_copy(&key.meta.id, &key.meta.fingerprint) {
            if let Ok(pin) = std::str::from_utf8(&plain) {
                return Ok(zeroize::Zeroizing::new(pin.to_string()));
            }
        }
        let previous_error = self.state.lock().unwrap().secret_errors.remove(&key.meta.id);
        let request = SecretRequest {
            key_id: key.meta.id.clone(),
            key_name: key.meta.name.clone(),
            device: device.to_string(),
            reason: reason.to_string(),
            previous_error,
            request: context.clone(),
        };
        self.platform.ask_secret(&request).ok_or_else(|| "no PIN entered".to_string())
    }

    /// Ask the user to plug in the key's device and wait for it, up to
    /// `config.device_wait` or until [`Agent::cancel_device_wait`].
    fn wait_for_device(
        &self,
        key_name: &str,
        hw: &HardwareKey,
        device: &str,
        context: &DeviceRequest,
    ) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let generation = self.device_wait_generation.load(Ordering::SeqCst);
        self.platform.notify(&Event::PlugInDevice {
            key_name: key_name.to_string(),
            device: device.to_string(),
            request: context.clone(),
        });
        let deadline = Instant::now() + self.config.device_wait;
        let outcome = loop {
            if self.platform.hardware_available(hw) {
                break Ok(());
            }
            if self.device_wait_generation.load(Ordering::SeqCst) != generation {
                break Err(format!("cancelled while waiting for {device}"));
            }
            if Instant::now() >= deadline {
                break Err(format!("{device} wasn't plugged in"));
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        self.platform.notify(&Event::PlugInDone { key_name: key_name.to_string() });
        outcome
    }

    /// The user cancelled "Plug in your YubiKey": stop every signature
    /// waiting for a device.
    pub fn cancel_device_wait(&self) {
        self.device_wait_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// A sealed hardware secret changed (YubiKey PIN entered again): forget
    /// the session copy of the old one.
    pub fn forget_secret(&self, id: &str) {
        self.state.lock().unwrap().wrapped.remove(id);
    }

    /// Decrypt in hardware, verify cryptographic binding to `expected_public`
    /// (and `signed_settings`, when signing for a client), use, drop. See [`State`].
    fn with_key<T>(
        &self,
        id: &str,
        expected_public: &PublicKey,
        signed_settings: Option<&SignedSettings>,
        reason: &str,
        f: impl FnOnce(&PrivateKey) -> T,
    ) -> Result<T, StoreError> {
        let fp = expected_public.fingerprint(HashAlg::Sha256).to_string();
        self.with_secret(id, &fp, reason, |plain| {
            let pem = std::str::from_utf8(plain).ok()?;
            let key = PrivateKey::from_openssh(pem).ok()?;
            // Cryptographically bind `<id>.age` to the public key that was
            // matched and whose signed settings were evaluated.
            if key.public_key().key_data() != expected_public.key_data() {
                debug("deny: decrypted private key does not match public key");
                return None;
            }
            if let Some(signed) = signed_settings {
                if !settings::verify(key.public_key(), signed) {
                    debug("deny: signed settings do not verify against decrypted key");
                    return None;
                }
            }
            Some(f(&key)) // key zeroized on drop
        })
    }

    /// Decrypt `<id>.age` (an OpenSSH key, or a sealed hardware handle),
    /// pass it to `f`, drop it. Uses the session copy if there is one (no
    /// prompt); otherwise the device key (the Touch ID unlock), then keeps a
    /// copy wrapped to the session key. `f` returns None if the plaintext is
    /// unusable.
    fn with_secret<T>(
        &self,
        id: &str,
        fingerprint: &str,
        reason: &str,
        f: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<T, StoreError> {
        if let Some(plain) = self.session_copy(id, fingerprint) {
            return match f(&plain) {
                Some(out) => Ok(out),
                None => {
                    // Unusable plaintext: `f` is spent, so don't retry.
                    self.state.lock().unwrap().wrapped.remove(id);
                    Err(StoreError::Decrypt)
                }
            };
        }
        // Device key: this is the Touch ID unlock.
        let plain = self.store.decrypt(id, &self.device_identity(reason))?;
        let out = f(&plain).ok_or(StoreError::Decrypt)?;
        self.keep_session_copy(id, fingerprint, &plain);
        Ok(out)
    }

    /// The session-key copy of a key's secret, if there is one (no prompt).
    fn session_copy(&self, id: &str, fingerprint: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let spk = self.platform.session_public_key()?;
        let ct = {
            let s = self.state.lock().unwrap();
            s.wrapped
                .get(id)
                .filter(|(pk, fp, _)| pk == &spk && fp == fingerprint)
                .map(|(_, _, ct)| ct.clone())
        }?;
        let identity = DeviceIdentity {
            public: spk,
            decapsulator: &SessionDecapsulator(self.platform.as_ref()),
            reason: String::new(),
        };
        match age::decrypt(&identity, &ct) {
            Ok(plain) => Some(zeroize::Zeroizing::new(plain)),
            Err(e) => {
                debug(&format!("session copy unusable ({e}); unlocking again"));
                self.state.lock().unwrap().wrapped.remove(id);
                None
            }
        }
    }

    /// Keep `plain` wrapped to the session key until the keys lock.
    fn keep_session_copy(&self, id: &str, fingerprint: &str, plain: &[u8]) {
        let Some(spk) = self.platform.session_public_key() else { return };
        match crate::hybrid::encrypt_to_device(&spk, plain) {
            Ok(ct) => {
                self.state
                    .lock()
                    .unwrap()
                    .wrapped
                    .insert(id.to_string(), (spk, fingerprint.to_string(), ct));
            }
            Err(e) => debug(&format!("couldn't wrap to session key: {e}")),
        }
    }

    /// Fingerprint helper for callers that only have a public key.
    pub fn fingerprint(pk: &PublicKey) -> String {
        pk.fingerprint(HashAlg::Sha256).to_string()
    }
}

pub(crate) fn debug(msg: &str) {
    if std::env::var_os("SSHUSH_DEBUG").is_some() {
        eprintln!("[sshush] {msg}");
    }
}

fn describe_for_prompt(op: &Operation, dest: Option<&Destination>) -> String {
    match (op, dest) {
        (Operation::Auth { .. }, Some(d)) => match &d.host_name {
            Some(name) => format!(" to log in to {name}"),
            None => format!(" to log in to a server ({})", d.host_key_fingerprint),
        },
        (Operation::Auth { .. }, None) => " to log in to a server".into(),
        (Operation::Sshsig { namespace }, _) if namespace == "git" => " to sign a git commit".into(),
        (Operation::Sshsig { namespace }, _) => format!(" to sign data ({namespace})"),
        (Operation::Unknown, _) => " to sign data".into(),
    }
}

fn management_name(kind: u8) -> &'static str {
    match kind {
        proto::SSH_AGENTC_ADD_IDENTITY | proto::SSH_AGENTC_ADD_ID_CONSTRAINED => "add a key",
        proto::SSH_AGENTC_REMOVE_IDENTITY => "remove a key",
        proto::SSH_AGENTC_REMOVE_ALL_IDENTITIES => "remove all keys",
        proto::SSH_AGENTC_LOCK | proto::SSH_AGENTC_UNLOCK => "lock the agent with a password",
        _ => "manage smartcard keys",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::software::SoftwareDevice;
    use crate::hardware::HardwareKind;
    use crate::softplatform::{ApproveMode, SoftPlatform};
    use crate::wire::Writer;

    fn sign_request(blob: &[u8]) -> Vec<u8> {
        let mut data = Writer::new();
        data.raw(b"SSHSIG").string(b"git").string(b"").string(b"sha512").string(&[7u8; 64]);
        let data = data.into_inner();
        let mut w = Writer::new();
        w.u8(13).string(blob).string(&data).u32(0);
        w.into_inner()
    }

    fn approvals(p: &SoftPlatform) -> usize {
        p.log.lock().unwrap().iter().filter(|l| l.starts_with("approve")).count()
    }

    #[test]
    fn timed_session_approval_expires() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let info = store.generate("k", "").unwrap();
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();

        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowFor(1)));
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        assert_eq!(approvals(&platform), 1, "second request is covered by the approval");
        let prompted: Vec<bool> = platform.log.lock().unwrap().iter()
            .filter(|l| l.contains(r#""event":"signed""#))
            .map(|l| l.contains(r#""prompted":true"#))
            .collect();
        assert_eq!(prompted, [true, false], "the first signature was asked for, the second remembered");

        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        assert_eq!(approvals(&platform), 2, "asks again once the approval expires");

        agent.lock_all();
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        assert_eq!(approvals(&platform), 3, "locking forgets approvals");
    }

    #[test]
    fn unlocks_once_then_uses_the_session_copy() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let info = store.generate("k", "").unwrap();
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();
        let platform = Arc::new(SoftPlatform::new(
            SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(),
            ApproveMode::AllowForSession,
        ));
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        let unlocks = |p: &SoftPlatform| p.log.lock().unwrap().iter().filter(|l| l.starts_with("unlock:")).count();

        for _ in 0..3 {
            assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        }
        assert_eq!(unlocks(&platform), 1, "device key used once; then the session copy");

        agent.lock_all();
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
        assert_eq!(unlocks(&platform), 2, "locking drops the session copy");
    }

    fn namespaced_request(blob: &[u8], namespace: &str) -> Vec<u8> {
        let mut data = Writer::new();
        data.raw(b"SSHSIG").string(namespace.as_bytes()).string(b"").string(b"sha512").string(&[7u8; 64]);
        let data = data.into_inner();
        let mut w = Writer::new();
        w.u8(13).string(blob).string(&data).u32(0);
        w.into_inner()
    }

    #[test]
    fn the_settings_file_proposes_and_only_what_was_shown_is_approved() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path().join("store"), device.public_key()).unwrap();
        let id = store.generate("k", "").unwrap().meta.id;
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let config = AgentConfig { settings_dir: Some(dir.path().join("home")), ..AgentConfig::default() };
        let agent = Agent::new(store, device.public_key(), platform.clone(), config);
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        // The CLI's status request writes the file and its docs.
        let mut w = Writer::new();
        w.u8(27).string(SETTINGS_STATUS_EXTENSION.as_bytes());
        let reply = agent.handle(&mut conn, &w.into_inner());
        assert_eq!(reply[0], proto::SSH_AGENT_SUCCESS);
        let status: SettingsStatus = serde_json::from_slice(crate::wire::Reader::new(&reply[1..]).string().unwrap()).unwrap();
        assert!(status.proposal.is_empty() && status.keys.len() == 1);
        let file = dir.path().join("home/settings.json");
        assert!(dir.path().join("home/SETTINGS.md").exists());

        // An agent edits the file: a proposal, not in effect.
        let edit = |forwarded: bool| {
            let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            raw["keys"][0]["policy"]["allow_forwarded"] = forwarded.into();
            std::fs::write(&file, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        };
        edit(true);
        let shown = agent.settings_proposal().unwrap();
        assert_eq!(shown.changes.len(), 1);
        assert!(!agent.store().meta(&id).unwrap().policy.allow_forwarded);

        // Edited again after the user looked: approving what they saw fails.
        let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        raw["keys"][0]["name"] = "sneaky".into();
        std::fs::write(&file, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        assert!(agent.approve_settings_file(shown.digest.as_deref().unwrap()).unwrap_err().contains("changed while"));

        // Rejecting puts the file back; a fresh proposal is approved and signed.
        agent.reject_settings_file().unwrap();
        assert!(agent.settings_proposal().unwrap().is_empty());
        edit(true);
        let shown = agent.settings_proposal().unwrap();
        assert_eq!(agent.approve_settings_file(shown.digest.as_deref().unwrap()).unwrap(), 1);
        let info = &agent.store().list().unwrap()[0];
        assert!(info.meta.policy.allow_forwarded && info.settings == SettingsState::Approved);
        assert!(agent.settings_proposal().unwrap().is_empty());
    }

    #[test]
    fn settings_changed_outside_sshush_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let id = store.generate("k", "").unwrap().meta.id;
        let blob = store.public_key(&id).unwrap().key_data().encode_vec().unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14, "new keys start approved");

        // Something edits the file directly: loosen the rules.
        let path = dir.path().join("keys").join(format!("{id}.json"));
        let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        raw["policy"]["allow_forwarded"] = true.into();
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let info = &agent.store().list().unwrap()[0];
        assert_eq!(info.settings, SettingsState::Changed);
        assert!(!info.meta.policy.allow_forwarded, "the approved copy is what counts");
        assert!(info.outside_edit.as_ref().unwrap().policy.allow_forwarded, "the edit is only shown");
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14, "still works, on its approved settings");

        // Restoring puts the approved copy back in the file.
        agent.store().restore_settings(&id).unwrap();
        assert!(!agent.store().meta(&id).unwrap().policy.allow_forwarded);
        assert_eq!(agent.store().list().unwrap()[0].settings, SettingsState::Approved);

        // Or approve a change: the key signs it.
        let mut policy = agent.store().meta(&id).unwrap().policy;
        policy.allow_forwarded = true;
        let signed = agent.sign_settings(&id, "renamed", &policy).unwrap();
        let info = agent.store().save_settings(&id, signed).unwrap();
        assert_eq!((info.meta.name.as_str(), info.settings), ("renamed", SettingsState::Approved));
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);

        // Breaking the signature too: never approved; restore refuses.
        let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        raw["signed"]["policy"]["allow_forwarded"] = false.into();
        raw["policy"]["allow_forwarded"] = false.into();
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        assert_eq!(agent.store().list().unwrap()[0].settings, SettingsState::Unapproved);
        assert!(agent.store().restore_settings(&id).is_err());
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 5);
    }

    #[test]
    fn nobody_else_gets_a_settings_signature() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let id = store.generate("k", "").unwrap().meta.id;
        let blob = store.public_key(&id).unwrap().key_data().encode_vec().unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.handle(&mut conn, &namespaced_request(&blob, settings::NAMESPACE))[0], 5);
        assert_eq!(approvals(&platform), 0, "refused without asking");
    }

    #[test]
    fn a_new_hardware_key_is_refused_until_it_signs_its_settings() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let (point, hw) = platform.create_hardware_key(false).unwrap();
        let id = store.add_hardware("hw", "", "ecdsa-sha2-nistp256", &point, hw, None).unwrap().meta.id;
        let blob = store.public_key(&id).unwrap().key_data().encode_vec().unwrap();
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.store().list().unwrap()[0].settings, SettingsState::Unapproved);
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 5);

        // The device signs them (through the platform, like any signature).
        let policy = KeyPolicy::default();
        let signed = agent.sign_settings(&id, "hw", &policy).unwrap();
        assert_eq!(agent.store().save_settings(&id, signed).unwrap().settings, SettingsState::Approved);
        assert!(count(&platform, "hw-sign: hw") >= 1);
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], 14);
    }

    /// An agent with one hardware key on the stand-in device.
    fn hardware_agent(mode: ApproveMode, per_signature: bool) -> (Agent, Arc<SoftPlatform>, Vec<u8>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), mode));
        let (point, hw) = platform.create_hardware_key(per_signature).unwrap();
        let handle = hw.handle.clone();
        let info = store.add_hardware("hw", "", "ecdsa-sha2-nistp256", &point, hw, None).unwrap();
        approve(&store, &platform, &info.meta.id, &handle);
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        (agent, platform, blob, dir)
    }

    /// Approve a stand-in hardware key's settings during setup, without
    /// prompts (as if the user had approved them in the app).
    fn approve(store: &Store, platform: &SoftPlatform, id: &str, handle: &str) {
        let meta = store.meta(id).unwrap();
        let public = store.public_key(id).unwrap();
        let data = settings::signed_data(&public, &meta.name, &meta.policy);
        let raw = platform.sign_with_handle(handle, &data).unwrap();
        let sig = hardware::signature_from_device(&public, &raw).unwrap();
        store.save_settings(id, settings::from_device(&public, &meta.name, &meta.policy, sig).unwrap()).unwrap();
    }

    fn count(p: &SoftPlatform, prefix: &str) -> usize {
        p.log.lock().unwrap().iter().filter(|l| l.starts_with(prefix)).count()
    }

    #[test]
    fn hardware_key_signs_through_the_platform_and_unlocks_once() {
        let (agent, platform, blob, _dir) = hardware_agent(ApproveMode::AllowForSession, false);
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        let request = sign_request(&blob);
        for _ in 0..3 {
            let answer = agent.handle(&mut conn, &request);
            assert_eq!(answer[0], proto::SSH_AGENT_SIGN_RESPONSE);
            // The answer is an SSH signature that verifies against the key.
            let mut r = crate::wire::Reader::new(&answer[1..]);
            let sig = Signature::try_from(r.string().unwrap()).unwrap();
            assert_eq!(sig.algorithm().as_str(), "ecdsa-sha2-nistp256");
            let pk = PublicKey::from_bytes(&blob).unwrap();
            let Request::Sign { data, .. } = Request::parse(&request).unwrap() else { panic!() };
            signature::Verifier::verify(&pk, &data, &sig).unwrap();
        }
        assert_eq!(count(&platform, "hw-sign"), 3);
        // The handle is sealed: Touch ID (device key) once to open it, then
        // the session copy; the device itself isn't asked to prompt.
        assert_eq!(count(&platform, "unlock:"), 1, "Touch ID once, then remembered until the keys lock");
        assert_eq!(count(&platform, "hw-unlock"), 0);

        agent.lock_all();
        assert_eq!(agent.handle(&mut conn, &request)[0], proto::SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(count(&platform, "unlock:"), 2, "locking asks again");
    }

    #[test]
    fn piv_style_key_uses_the_sealed_pin_and_never_retries_a_wrong_one() {
        // A key whose handle names the slot and whose sealed secret is a PIN.
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let (point, mut hw) = platform.create_hardware_key(false).unwrap();
        hw.interaction.per_signature = vec![Factor::Touch];
        *platform.pin.lock().unwrap() = Some("123456".into());
        let info = store.add_hardware("yk", "", "ecdsa-sha2-nistp256", &point, hw.clone(), Some("123456")).unwrap();
        approve(&store, &platform, &info.meta.id, &hw.handle);
        assert_eq!(info.meta.hardware.as_ref().unwrap().handle, hw.handle, "the handle stays readable");
        let id = info.meta.id.clone();
        let blob = store.public_key(&id).unwrap().key_data().encode_vec().unwrap();
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        for _ in 0..2 {
            assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);
        }
        assert_eq!(count(&platform, "unlock:"), 1, "the PIN is opened with Touch ID once");
        assert_eq!(count(&platform, "hw-pin"), 2, "and given to the device every time");
        let touches: Vec<String> =
            platform.log.lock().unwrap().iter().filter(|l| l.contains("touch_device")).cloned().collect();
        assert_eq!(touches.len(), 2, "the app is told to show the touch hint");
        // With what it's for, so the hint can say who's asking.
        let event: serde_json::Value = serde_json::from_str(&touches[0]).unwrap();
        assert_eq!(event["operation"]["kind"], "sshsig");
        assert!(event["caller"]["pid"].is_number());

        // The PIN was changed elsewhere: one refusal, then no more tries.
        *platform.pin.lock().unwrap() = Some("654321".into());
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        assert_eq!(count(&platform, "hw-pin"), 3);
        assert!(agent.store().meta(&id).unwrap().hardware.unwrap().secret_rejected);
        for _ in 0..3 {
            assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        }
        assert_eq!(count(&platform, "hw-pin"), 3, "a refused PIN is never sent again");

        // Entering the new PIN clears it.
        agent.forget_secret(&id);
        let info = agent.store().set_hardware_secret(&id, "654321").unwrap();
        assert!(!info.meta.hardware.unwrap().secret_rejected);
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(count(&platform, "hw-pin"), 4);
    }

    #[test]
    fn pin_asked_each_session_is_kept_in_memory_only_once_it_works() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let (point, mut hw) = platform.create_hardware_key(false).unwrap();
        // "Ask for the PIN each session": nothing sealed, PIN per unlock.
        hw.sealed = false;
        hw.interaction.per_unlock = vec![Factor::Pin];
        *platform.pin.lock().unwrap() = Some("123456".into());
        let handle = hw.handle.clone();
        let info = store.add_hardware("yk", "", "ecdsa-sha2-nistp256", &point, hw, None).unwrap();
        approve(&store, &platform, &info.meta.id, &handle);
        let id = info.meta.id.clone();
        assert!(!dir.path().join("keys").join(format!("{id}.age")).exists(), "no PIN on disk");
        let blob = store.public_key(&id).unwrap().key_data().encode_vec().unwrap();
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        let sign = |conn: &mut Connection| agent.handle(conn, &sign_request(&blob))[0];

        // Cancelled: nothing signed, nothing remembered.
        assert_eq!(sign(&mut conn), proto::SSH_AGENT_FAILURE);
        // A typo: refused, not kept, and the next prompt says why.
        *platform.typed_pin.lock().unwrap() = Some("000000".into());
        assert_eq!(sign(&mut conn), proto::SSH_AGENT_FAILURE);
        assert!(!agent.store().meta(&id).unwrap().hardware.unwrap().secret_rejected, "nothing saved to mark");
        *platform.typed_pin.lock().unwrap() = Some("123456".into());
        assert_eq!(sign(&mut conn), proto::SSH_AGENT_SIGN_RESPONSE);
        assert!(platform.log.lock().unwrap().iter().any(|l| l == "ask-pin: wrong PIN"));
        // Then no more prompts until the keys lock.
        assert_eq!(sign(&mut conn), proto::SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(count(&platform, "ask-pin"), 3);
        assert_eq!(count(&platform, "unlock:"), 0, "no Touch ID unlock: there's nothing sealed");
        agent.lock_all();
        assert_eq!(sign(&mut conn), proto::SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(count(&platform, "ask-pin"), 4, "locking forgets it");
    }

    #[test]
    fn hardware_key_that_checks_every_signature() {
        let (agent, platform, blob, _dir) = hardware_agent(ApproveMode::AllowForSession, true);
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        for _ in 0..2 {
            assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);
        }
        assert_eq!(count(&platform, "hw-unlock"), 2, "the device asks every time");
        assert_eq!(count(&platform, "unlock:"), 0, "an unsealed handle needs no device-key unlock");
    }

    #[test]
    fn unplugged_hardware_key_is_not_offered_or_used() {
        let (agent, platform, blob, _dir) = hardware_agent(ApproveMode::AllowForSession, false);
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        let list = |agent: &Agent, conn: &mut Connection| agent.handle(conn, &[proto::SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(&list(&agent, &mut conn)[1..5], &1u32.to_be_bytes());

        platform.hardware_present.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(&list(&agent, &mut conn)[1..5], &0u32.to_be_bytes());
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        let denied = platform.log.lock().unwrap().iter().any(|l| l.contains("isn't available"));
        assert!(denied, "the denial says why");
    }

    /// A key on a stand-in YubiKey that's unplugged, and an agent that waits
    /// `wait` for it.
    fn unplugged_token_agent(wait: Duration) -> (Arc<Agent>, Arc<SoftPlatform>, Vec<u8>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::AllowForSession));
        let (point, mut hw) = platform.create_hardware_key(false).unwrap();
        hw.kind = HardwareKind::SoftwareTestToken;
        let handle = hw.handle.clone();
        let info = store.add_hardware("yk", "", "ecdsa-sha2-nistp256", &point, hw, None).unwrap();
        approve(&store, &platform, &info.meta.id, &handle);
        store.generate("soft", "").unwrap();
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();
        platform.hardware_present.store(false, std::sync::atomic::Ordering::Relaxed);
        let agent = Arc::new(Agent::new(store, device.public_key(), platform.clone(), AgentConfig { device_wait: wait, ..AgentConfig::default() }));
        (agent, platform, blob, dir)
    }

    fn events(p: &SoftPlatform, name: &str) -> usize {
        p.log.lock().unwrap().iter().filter(|l| l.contains(&format!("\"event\":\"{name}\""))).count()
    }

    #[test]
    fn unplugged_yubikey_is_offered_last_and_signing_waits_for_it() {
        let (agent, platform, blob, _dir) = unplugged_token_agent(Duration::from_secs(10));
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        // Still listed (no server: local signing), after the software key.
        let list = agent.handle(&mut conn, &[proto::SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(&list[1..5], &2u32.to_be_bytes());
        let mut r = crate::wire::Reader::new(&list[5..]);
        let (_first, _) = (r.string().unwrap(), r.string().unwrap());
        assert_eq!(r.string().unwrap(), blob.as_slice(), "the unplugged key comes last");

        // Plugged in while waiting: the signature goes through.
        let p = platform.clone();
        let plug = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            p.hardware_present.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let started = Instant::now();
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);
        plug.join().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!((events(&platform, "plug_in_device"), events(&platform, "plug_in_done")), (1, 1));
    }

    #[test]
    fn waiting_for_a_yubikey_times_out_or_is_cancelled() {
        let (agent, platform, blob, _dir) = unplugged_token_agent(Duration::from_millis(600));
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        assert!(platform.log.lock().unwrap().iter().any(|l| l.contains("wasn't plugged in")));
        assert_eq!(count(&platform, "hw-sign"), 0);

        let (agent, platform, blob, _dir) = unplugged_token_agent(Duration::from_secs(30));
        let a = agent.clone();
        let cancel = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            a.cancel_device_wait();
        });
        let started = Instant::now();
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        cancel.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "Cancel stops the wait");
        assert_eq!(events(&platform, "plug_in_done"), 1);
    }

    #[test]
    fn cancelled_hardware_unlock_signs_nothing() {
        // Deny mode: the approval prompt says no before the device is asked.
        let (agent, platform, blob, _dir) = hardware_agent(ApproveMode::Deny, false);
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        assert_eq!(count(&platform, "hw-sign"), 0);
    }

    fn caller(session: &str, app: &str, repo: Option<&str>) -> CallerInfo {
        CallerInfo {
            pid: 1,
            session_id: Some(session.into()),
            ai_agent: session.starts_with("ai:").then(|| "Claude Code".to_string()),
            app_name: Some("Claude".into()),
            app_key: Some(app.into()),
            repo: repo.map(|k| crate::repo::RepoRef { key: k.into(), name: k.into(), ..Default::default() }),
            ..Default::default()
        }
    }

    fn approved(who: Who, who_key: &str, repo: Option<&str>) -> Approved {
        Approved {
            id: 1,
            key_id: "k".into(),
            key_fingerprint: "SHA256:fp".into(),
            key_name: "k".into(),
            who,
            who_key: who_key.into(),
            who_label: String::new(),
            repo_key: repo.map(str::to_string),
            repo_name: None,
            expires: None,
            created: SystemTime::now(),
            last_used: SystemTime::now(),
            uses: 0,
        }
    }

    #[test]
    fn app_approval_covers_every_session_of_that_app() {
        let a = approved(Who::App, "dr:claude", None);
        assert!(a.covers("k", "SHA256:fp", &caller("ai:Claude Code:1", "dr:claude", None)));
        assert!(a.covers("k", "SHA256:fp", &caller("ai:Claude Code:2", "dr:claude", Some("github.com/x/y"))));
        assert!(!a.covers("k", "SHA256:other", &caller("ai:Claude Code:1", "dr:claude", None)), "swapped pubkey");
        assert!(!a.covers("k", "SHA256:fp", &caller("sid:5", "dr:terminal", None)), "other app");
        assert!(!a.covers("other-key", "SHA256:fp", &caller("ai:Claude Code:1", "dr:claude", None)), "other key");
        // Path-based app_keys are never trusted for whole-app approvals.
        let path_caller = caller("sid:5", "exe:/usr/bin/ssh", None);
        assert!(path_caller.trusted_app_key().is_none());
    }

    #[test]
    fn session_approval_covers_only_that_session() {
        let a = approved(Who::Session, "ai:Claude Code:1", None);
        assert!(a.covers("k", "SHA256:fp", &caller("ai:Claude Code:1", "dr:claude", None)));
        assert!(!a.covers("k", "SHA256:fp", &caller("ai:Claude Code:2", "dr:claude", None)));
    }

    #[test]
    fn repo_approval_covers_only_that_repo() {
        let a = approved(Who::App, "dr:claude", Some("github.com/org/a"));
        assert!(a.covers("k", "SHA256:fp", &caller("s", "dr:claude", Some("github.com/org/a"))));
        assert!(!a.covers("k", "SHA256:fp", &caller("s", "dr:claude", Some("github.com/org/b"))));
        assert!(!a.covers("k", "SHA256:fp", &caller("s", "dr:claude", None)), "no repo isn't any repo");
    }

    #[test]
    fn untrusted_callers_get_nothing() {
        let app = approved(Who::App, "dr:tmux", None);
        let session = approved(Who::Session, "sid:9", None);

        // Detached (tmux, background jobs): whole-app approvals only.
        let mut detached = caller("sid:9", "dr:tmux", None);
        detached.detached = true;
        assert!(app.covers("k", "SHA256:fp", &detached));
        assert!(!session.covers("k", "SHA256:fp", &detached));

        // Relayed from a VM or container: nothing.
        let mut vm = caller("sid:9", "dr:tmux", None);
        vm.vm = Some("Docker Desktop".into());
        assert!(!app.covers("k", "SHA256:fp", &vm));
        assert!(!session.covers("k", "SHA256:fp", &vm));

        // Unverified: nothing.
        let mut unverified = caller("sid:9", "dr:tmux", None);
        unverified.unverified = Some("changed".into());
        assert!(!app.covers("k", "SHA256:fp", &unverified));
        assert!(!session.covers("k", "SHA256:fp", &unverified));
    }

    #[test]
    fn repeated_denials_cool_down_the_caller() {
        let mut g = PromptGuard::default();
        let t = Instant::now();
        for i in 0..MAX_DENIALS {
            assert!(g.enter("app", t).is_ok(), "prompt {i}");
            g.leave("app", true, t);
        }
        assert!(g.enter("app", t).is_err(), "cooling down after repeated denials");
        assert!(g.enter("other", t).is_ok(), "other apps still get prompts");
        g.leave("other", false, t);
        assert!(g.enter("app", t + COOL_DOWN + Duration::from_secs(1)).is_ok(), "cool-down ends");
    }

    #[test]
    fn approval_resets_denials_and_old_denials_expire() {
        let mut g = PromptGuard::default();
        let t = Instant::now();
        for _ in 0..MAX_DENIALS - 1 {
            g.enter("app", t).unwrap();
            g.leave("app", true, t);
        }
        g.enter("app", t).unwrap();
        g.leave("app", false, t);
        g.enter("app", t).unwrap();
        g.leave("app", true, t);
        assert!(g.enter("app", t).is_ok(), "the approval reset the count");
        g.leave("app", true, t + DENIAL_WINDOW * 2);
        assert!(g.enter("app", t + DENIAL_WINDOW * 2).is_ok(), "older denials fell out of the window");
    }

    #[test]
    fn waiting_prompts_are_capped() {
        let mut g = PromptGuard::default();
        let t = Instant::now();
        for i in 0..MAX_WAITING_PROMPTS {
            assert!(g.enter(&format!("app{i}"), t).is_ok());
        }
        assert!(g.enter("one-more", t).is_err());
        g.leave("app0", false, t);
        assert!(g.enter("one-more", t).is_ok());
    }

    #[test]
    fn denied_requests_stop_prompting_after_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let info = store.generate("k", "").unwrap();
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::Deny));
        let agent = Agent::new(store, device.public_key(), platform.clone(), AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });
        for _ in 0..MAX_DENIALS + 2 {
            assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);
        }
        assert_eq!(approvals(&platform), MAX_DENIALS, "no prompts during the cool-down");
    }

    #[test]
    fn remembers_and_revokes_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::Deny));
        let agent = Agent::new(store, device.public_key(), platform, AgentConfig::default());

        let c = caller("ai:Claude Code:1", "dr:claude", Some("github.com/org/a"));
        let grant = |who, this_repo| Grant { who, this_repo, seconds: None };
        assert!(agent.remember(grant(Who::App, true), "k", "SHA256:fp", "Key", &c));
        assert!(agent.remember(grant(Who::Session, false), "k", "SHA256:fp", "Key", &c));
        // Same who/where again replaces rather than duplicates.
        assert!(agent.remember(grant(Who::App, true), "k", "SHA256:fp", "Key", &c));
        let list = agent.approvals();
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().find(|a| a.who == Who::App).unwrap().repo.as_deref(), Some("github.com/org/a"));
        assert_eq!(list.iter().find(|a| a.who == Who::Session).unwrap().who_label, "Claude Code session");
        // What each one matches on, so the app can filter activity by it.
        let app = list.iter().find(|a| a.who == Who::App).unwrap();
        assert_eq!(app.who_key, "dr:claude");
        assert_eq!(app.repo_key.as_deref(), Some("github.com/org/a"));
        let session = list.iter().find(|a| a.who == Who::Session).unwrap();
        assert_eq!(session.who_key, "ai:Claude Code:1");
        assert_eq!(session.repo_key, None);

        // Can't remember "this repo" without a repo.
        assert!(!agent.remember(grant(Who::App, true), "k", "SHA256:fp", "Key", &caller("s", "dr:x", None)));

        assert!(agent.revoke(Some(list[0].id)));
        assert_eq!(agent.approvals().len(), 1);
        assert!(agent.revoke(None));
        assert!(agent.approvals().is_empty());
    }

    #[test]
    fn pub_swap_cannot_bypass_signed_settings_or_policy() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let info = store.generate("victim", "").unwrap();
        let id = info.meta.id.clone();
        let platform = Arc::new(SoftPlatform::new(
            SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(),
            ApproveMode::AllowForSession,
        ));
        let agent = Agent::new(store, device.public_key(), platform, AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        // Warm up the session copy & approval with the real key.
        let real_blob = agent.store().public_key(&id).unwrap().key_data().encode_vec().unwrap();
        assert_eq!(agent.handle(&mut conn, &sign_request(&real_blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);

        // Attacker swaps `<id>.pub` and `<id>.json` with their own keypair and
        // a self-signed permissive policy, keeping `<id>.age` (the victim key).
        let attacker = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), ssh_key::Algorithm::Ed25519).unwrap();
        let attacker_pub = attacker.public_key();
        let attacker_blob = attacker_pub.key_data().encode_vec().unwrap();
        let permissive = KeyPolicy { allow_forwarded: true, allow_git_signing: true, ..KeyPolicy::default() };
        let forged_signed = settings::sign(&attacker, "victim", &permissive).unwrap();
        std::fs::write(
            dir.path().join("keys").join(format!("{id}.pub")),
            format!("{}\n", attacker_pub.to_openssh().unwrap()),
        )
        .unwrap();
        let mut meta = agent.store().meta(&id).unwrap();
        meta.policy = permissive;
        meta.signed = Some(forged_signed);
        agent.store().save_meta(&meta).unwrap();

        // Must refuse to sign with `<id>.age` because its decrypted key doesn't
        // match `<id>.pub` or the forged settings signature.
        assert_eq!(agent.handle(&mut conn, &sign_request(&attacker_blob))[0], proto::SSH_AGENT_FAILURE);
    }

    #[test]
    fn forwarded_connection_denies_sshsig_unbound_auth_and_hides_keys() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let info = store.generate("local-only", "").unwrap();
        let blob = store.public_key(&info.meta.id).unwrap().key_data().encode_vec().unwrap();
        let platform = Arc::new(SoftPlatform::new(
            SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(),
            ApproveMode::AllowForSession,
        ));
        let agent = Agent::new(store, device.public_key(), platform, AgentConfig::default());
        let mut conn = Connection::new(Peer { pid: std::process::id() as i32, audit_token: None });

        // First approve on this connection while not forwarded.
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_SIGN_RESPONSE);

        // Bind a forwarded hop (`is_forwarding = true`).
        let host = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), ssh_key::Algorithm::Ed25519).unwrap();
        let sig: Signature = host.try_sign(b"hop1-session").unwrap();
        let mut bind = Writer::new();
        bind.u8(proto::SSH_AGENTC_EXTENSION)
            .string(sessionbind::EXTENSION_NAME.as_bytes())
            .string(&host.public_key().to_bytes().unwrap())
            .string(b"hop1-session")
            .string(&sig.encode_vec().unwrap())
            .u8(1);
        assert_eq!(agent.handle(&mut conn, &bind.into_inner())[0], proto::SSH_AGENT_SUCCESS);

        // Non-forwardable key must not be listed on a forwarded connection.
        let list = agent.handle(&mut conn, &[proto::SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(&list[1..5], &0u32.to_be_bytes());

        // SSHSIG (destination = None) must be denied.
        assert_eq!(agent.handle(&mut conn, &sign_request(&blob))[0], proto::SSH_AGENT_FAILURE);

        // Unbound Auth (destination = None) must be denied even on an unrestricted key.
        let mut auth = Writer::new();
        auth.string(b"other-session")
            .u8(50)
            .string(b"git")
            .string(b"ssh-connection")
            .string(b"publickey")
            .u8(1)
            .string(b"ssh-ed25519")
            .string(&blob);
        let mut req = Writer::new();
        req.u8(proto::SSH_AGENTC_SIGN_REQUEST).string(&blob).string(&auth.into_inner()).u32(0);
        assert_eq!(agent.handle(&mut conn, &req.into_inner())[0], proto::SSH_AGENT_FAILURE);
    }
}
