//! The interface between the platform-neutral core and the OS.
//!
//! On macOS the Swift app implements this through the C ABI in [`crate::ffi`];
//! tests and the development binary use [`crate::softplatform`].

use serde::{Deserialize, Serialize};

use crate::classify::Operation;
use crate::hardware::{HardwareError, HardwareKey, HardwareSignRequest};
use crate::hybrid::{DeviceDecapsulator, DevicePublicKey, SharedSecrets};
pub use crate::repo::RepoRef;

/// The process on the other end of the socket, from the kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Peer {
    pub pid: i32,
    /// The peer's audit token (`LOCAL_PEERTOKEN`). `val[7]` is the pid
    /// version, which changes when the pid is reused or the process execs,
    /// so it pins the exact process that connected.
    pub audit_token: Option<[u32; 8]>,
}

impl Peer {
    pub fn pid_version(&self) -> Option<i32> {
        self.audit_token.map(|t| t[7] as i32)
    }
}

/// Who is asking. Built by the platform from the peer process of the socket.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallerInfo {
    pub pid: i32,
    /// Stable id for "this terminal tab / this AI agent session / this app".
    /// Approvals are remembered per session. `None` means "can't tell", which
    /// always prompts.
    pub session_id: Option<String>,
    /// Human-readable app the request is attributed to (e.g. "Terminal",
    /// "Visual Studio Code", "Claude Code").
    pub app_name: Option<String>,
    pub bundle_id: Option<String>,
    /// Code-signing team id of the responsible app, when verified.
    pub team_id: Option<String>,
    /// Process names from the peer up to the app, e.g. ["ssh", "git", "zsh", "Terminal"].
    #[serde(default)]
    pub chain: Vec<String>,
    /// Set when the request looks like it comes from an AI coding agent
    /// (a hint only: it can make policy stricter, never looser).
    pub ai_agent: Option<String>,
    /// Set when the process talking to the socket is a VM or container host
    /// (Docker Desktop, OrbStack, Podman, a QEMU or Virtualization.framework
    /// VM): the real caller is inside it and we can't see who. A hint only;
    /// such callers are asked every time and never use remembered approvals.
    #[serde(default)]
    pub vm: Option<String>,
    /// The same chain with details, for showing in the approval prompt.
    /// Display only: policy never reads it.
    #[serde(default)]
    pub processes: Vec<ProcessEntry>,
    /// The peer's audit token, so the platform can check the code signature
    /// of exactly the process that connected (not whatever has its pid now).
    #[serde(default)]
    pub audit_token: Option<Vec<u32>>,
    /// The chain was cut: a process between the peer and the app exited and
    /// the rest was re-parented to launchd (e.g. `ssh … &` from a closed
    /// shell, or a daemonized helper), so we can't see who started it.
    #[serde(default)]
    pub detached: bool,
    /// Why the caller couldn't be verified (pid reused, process changed,
    /// code signature changed). Such callers never use or get session
    /// approvals.
    #[serde(default)]
    pub unverified: Option<String>,
    /// Stable identity of the app the request comes from, for "whole app"
    /// approvals: the outermost app in the chain (or, for a detached chain,
    /// its top process). The platform replaces the path-based default with
    /// the app's code-signing requirement, so a look-alike can't match.
    #[serde(default)]
    pub app_key: Option<String>,
    /// Which process `app_key` describes.
    #[serde(default)]
    pub app_pid: Option<i32>,
    /// The git repository the request is for, if any.
    #[serde(default)]
    pub repo: Option<RepoRef>,
}

impl CallerInfo {
    /// "Whole app" approvals: only for callers with a verified cryptographic
    /// code-signing identity (`dr:…` designated requirement / cdhash), never
    /// path-based strings (`exe:…` / `bundle:…`), unverified callers, or
    /// requests relayed from a VM or container.
    pub fn trusted_app_key(&self) -> Option<&String> {
        if self.unverified.is_some() || self.vm.is_some() {
            return None;
        }
        self.app_key.as_ref().filter(|k| k.starts_with("dr:") || k.starts_with("sha256:"))
    }

    /// Session approvals only for callers we could pin down.
    pub fn trusted_session_id(&self) -> Option<&String> {
        if self.detached || self.unverified.is_some() || self.vm.is_some() {
            None
        } else {
            self.session_id.as_ref()
        }
    }
}

/// One process in the caller's ancestry (peer first).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: i32,
    pub name: String,
    pub path: Option<String>,
    /// Command line (argv), when readable.
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<String>,
    /// Filled in by the platform (code signing).
    pub bundle_id: Option<String>,
    pub team_id: Option<String>,
    /// "apple", "developer_id", "app_store", "ad_hoc", "unsigned", or "invalid".
    pub signer: Option<String>,
    /// Kernel-unique process id (never reused, unlike pids).
    #[serde(default)]
    pub unique_id: Option<u64>,
    #[serde(default)]
    pub pid_version: Option<i32>,
    /// The code's designated requirement (its stable code-signing identity).
    #[serde(default)]
    pub requirement: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Destination {
    pub host_key_fingerprint: String,
    /// Friendly name from the key's assigned hosts, if it matches one.
    pub host_name: Option<String>,
    pub forwarded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalRequest {
    pub key_id: String,
    pub key_name: String,
    pub key_fingerprint: String,
    /// Where the key lives, for showing it: None for a key SSHush holds
    /// (encrypted to this Mac), else the hardware kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hardware: Option<crate::hardware::HardwareKind>,
    /// The hardware device's name, e.g. "YubiKey 5 (12345678)".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_device: Option<String>,
    pub operation: Operation,
    pub destination: Option<Destination>,
    /// True whenever the connection carries a forwarded `session-bind`, even
    /// when `destination` is None (SSHSIG, Unknown, or unbound Auth).
    #[serde(default)]
    pub forwarded: bool,
    pub caller: CallerInfo,
}

/// Who an approval covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// This Claude Code session, terminal tab, …
    Session,
    /// Everything in the same app (Claude, Terminal, VS Code, …).
    App,
}

/// An approval to remember: who, where, and how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub who: Who,
    /// Only requests for the same git repository.
    #[serde(default)]
    pub this_repo: bool,
    /// None = until the keys lock (screen lock, sleep, log out).
    #[serde(default)]
    pub seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Approval {
    Deny,
    /// Just this request.
    Once,
    /// This request, and later ones the grant covers.
    Remember(Grant),
    /// Nobody can answer right now (screen locked, another user's session is
    /// active), so no prompt was shown. Treated as a deny, but not counted
    /// against the caller and not reported as "denied by you".
    Unavailable,
}

/// What the agent asks the platform for with [`Platform::ask_secret`].
#[derive(Debug, Clone, Serialize)]
pub struct SecretRequest {
    pub key_id: String,
    pub key_name: String,
    /// e.g. "YubiKey 5 (12345678)".
    pub device: String,
    /// "use your SSH key “x” to sign a git commit".
    pub reason: String,
    /// Why the last PIN didn't work, e.g. "wrong PIN (2 tries left …)".
    pub previous_error: Option<String>,
    #[serde(flatten)]
    pub request: DeviceRequest,
}

/// What a hardware key is about to be used for, so "Plug in / Touch your
/// YubiKey" can say who's asking and why (a short form of the approval
/// prompt).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceRequest {
    pub operation: Operation,
    pub destination: Option<Destination>,
    #[serde(default)]
    pub forwarded: bool,
    pub caller: CallerInfo,
}

/// Something worth showing in the menu bar's recent activity.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Signed {
        key_name: String,
        operation: Operation,
        destination: Option<Destination>,
        caller: CallerInfo,
        /// You were asked (and approved) for this one; false = a remembered
        /// approval or the policy allowed it without asking.
        prompted: bool,
    },
    Denied {
        key_name: Option<String>,
        reason: String,
        caller: CallerInfo,
    },
    Refused {
        request: String,
        caller: CallerInfo,
    },
    Locked,
    /// A hardware key's device isn't plugged in; the agent waits for it (see
    /// `AgentConfig::device_wait`). The app shows "Plug in …" with a Cancel
    /// button (`Agent::cancel_device_wait`).
    PlugInDevice {
        key_name: String,
        device: String,
        #[serde(flatten)]
        request: DeviceRequest,
    },
    /// Done waiting for the device (plugged in, cancelled or timed out).
    PlugInDone {
        key_name: String,
    },
    /// A hardware key is waiting for a touch on its device (YubiKey).
    TouchDevice {
        key_name: String,
        device: String,
        #[serde(flatten)]
        request: DeviceRequest,
    },
    /// Done waiting (signed, failed or timed out).
    TouchDone {
        key_name: String,
    },
    /// The list of remembered approvals changed (granted, revoked, expired).
    ApprovalsChanged,
    /// Something (usually an AI agent, via `sshush review`) asks the user to
    /// review the changes waiting in the settings file. The app shows them.
    ReviewSettings {
        caller: CallerInfo,
    },
}

pub trait Platform: DeviceDecapsulator + Send + Sync {
    /// The current *session key*: a hardware key pair (same hybrid
    /// ML-KEM-768 + P-256 form as the device key) that needs no Touch ID and
    /// lives only in memory until the keys lock. After one Touch ID unlock the
    /// core re-wraps the SSH key to it, so later signatures decrypt in
    /// hardware without prompting and without plaintext kept in memory.
    /// `None` = no session keys; every signature decrypts with the device key.
    fn session_public_key(&self) -> Option<DevicePublicKey> {
        None
    }

    /// Decapsulate with the session key (no prompt).
    fn session_decapsulate(&self, _ct_pq: &[u8], _ct_t: &[u8]) -> Result<SharedSecrets, String> {
        Err("no session key".into())
    }

    /// Sign with a hardware-resident key (see [`crate::hardware`]). Returns
    /// the device's raw signature (`hardware::signature_from_device` says
    /// the format). Dispatches on `request.key.kind`. Called without core
    /// locks held; may block for Touch ID or a PIN.
    fn hardware_sign(&self, _request: &HardwareSignRequest<'_>) -> Result<Vec<u8>, HardwareError> {
        Err(HardwareError::Unavailable("this platform has no hardware keys".into()))
    }

    /// Ask the user for a hardware key's secret (its YubiKey PIN), for keys
    /// set to "ask each session" (`Factor::Pin` per unlock, not sealed). The
    /// agent keeps it only as a session-key copy until the keys lock. None =
    /// cancelled. Called without core locks held; blocks for the prompt.
    fn ask_secret(&self, _request: &SecretRequest) -> Option<zeroize::Zeroizing<String>> {
        None
    }

    /// Whether the key's device is there right now (a YubiKey plugged in).
    /// Unavailable keys aren't offered to ssh. Must be quick: called while
    /// listing identities.
    /// For a `sealed` key `key.handle` is empty here (it's only decrypted to
    /// sign), so check the device, not the handle.
    fn hardware_available(&self, _key: &HardwareKey) -> bool {
        true
    }

    fn caller_info(&self, peer: Peer) -> CallerInfo;
    /// Ask the user. Blocks until they answer. Called without any core locks held.
    fn approve(&self, request: &ApprovalRequest) -> Approval;
    fn notify(&self, _event: &Event) {}
}
