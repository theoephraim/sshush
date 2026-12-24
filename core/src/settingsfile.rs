//! The settings file you, or an AI agent working for you, can edit:
//! `~/.sshush/settings.json`, with every key's name and policy. Edits don't
//! take effect by themselves. They're a proposal: the app shows what changed,
//! and only settings the user approves (and the key signs, `settings.rs`)
//! count. The format is documented in `docs/settings-file.md`, which is also
//! written next to the file as `SETTINGS.md`.
//!
//! The file has to stay in step with changes made in the app without turning
//! those into "proposals" to undo them. So the merge is three-way: `base` (in
//! the store, out of the way) is what the file was last brought up to date
//! with. An entry that still matches `base` wasn't edited, so it's simply
//! replaced with the approved settings; one that doesn't is a proposal.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hardware::{HardwareKind, KeyBackend};
use crate::policy::{AssignedHost, KeyPolicy};
use crate::sshconfig::host_pattern;
use crate::store::{KeyInfo, write_atomic};

pub const FILE: &str = "settings.json";
pub const DOCS_FILE: &str = "SETTINGS.md";
const BASE_FILE: &str = "settings-base.json";

/// The format reference (`docs/settings-file.md`).
pub const DOCS: &str = include_str!("../../docs/settings-file.md");

/// The file's `$docs` line: enough for an agent that opens it cold.
pub const HINT: &str = "Edit a key's name or policy, then run `~/.sshush/bin/sshush review --wait` and the user approves or rejects it in SSHush. Format: ~/.sshush/SETTINGS.md";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    #[serde(rename = "$docs", default)]
    pub docs: String,
    pub keys: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Which key. Read-only.
    pub id: String,
    pub name: String,
    /// `SHA256:…` of the public key. Read-only, for recognising the key.
    pub fingerprint: String,
    /// What kind of key and where it lives. Read-only.
    #[serde(rename = "type")]
    pub kind: String,
    pub policy: Policy,
}

/// `KeyPolicy`, spelled out in full and strict: a typo is an error, not a
/// setting that's silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub hosts: Vec<Host>,
    pub allow_git_signing: bool,
    pub ai_agents_ask_every_time: bool,
    pub allow_forwarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub name: String,
    pub host_key_fingerprint: String,
}

impl From<&KeyPolicy> for Policy {
    fn from(p: &KeyPolicy) -> Self {
        Self {
            hosts: p
                .hosts
                .iter()
                .map(|h| Host { name: h.name.clone(), host_key_fingerprint: h.host_key_fingerprint.clone() })
                .collect(),
            allow_git_signing: p.allow_git_signing,
            ai_agents_ask_every_time: p.ai_agents_ask_every_time,
            allow_forwarded: p.allow_forwarded,
        }
    }
}

impl From<&Policy> for KeyPolicy {
    fn from(p: &Policy) -> Self {
        Self {
            hosts: p
                .hosts
                .iter()
                .map(|h| AssignedHost { name: h.name.trim().to_string(), host_key_fingerprint: h.host_key_fingerprint.trim().to_string() })
                .collect(),
            allow_forwarded: p.allow_forwarded,
            ai_agents_ask_every_time: p.ai_agents_ask_every_time,
            allow_git_signing: p.allow_git_signing,
        }
    }
}

impl Entry {
    pub fn approved(key: &KeyInfo) -> Self {
        Self {
            id: key.meta.id.clone(),
            name: key.meta.name.clone(),
            fingerprint: key.meta.fingerprint.clone(),
            kind: kind(key),
            policy: Policy::from(&key.meta.policy),
        }
    }

    fn same_settings(&self, other: &Entry) -> bool {
        self.name == other.name && self.policy == other.policy
    }
}

/// "ED25519, encrypted on this Mac", "ECDSA-P256, Secure Enclave", …
pub fn kind(key: &KeyInfo) -> String {
    let place = match key.meta.backend() {
        KeyBackend::Software => "software key, encrypted to this Mac",
        KeyBackend::Hardware(hw) => match hw.kind {
            HardwareKind::SecureEnclave => "this Mac's Secure Enclave",
            HardwareKind::Piv => "YubiKey",
            HardwareKind::SoftwareTest | HardwareKind::SoftwareTestToken => "test device",
        },
    };
    format!("{}, {place}", key.meta.algorithm)
}

/// A key whose settings in the file differ from the approved ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub id: String,
    /// The approved name (what the user knows it as).
    pub key_name: String,
    pub name: String,
    pub policy: KeyPolicy,
    /// What changes, in words (shared by the app and the CLI).
    pub lines: Vec<String>,
    /// The key's entry in the file, approved → proposed, as diff lines:
    /// `"  "` unchanged, `"- "` removed, `"+ "` added, `"…"` skipped.
    pub diff: Vec<String>,
}

/// What's waiting in the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub changes: Vec<Change>,
    /// Problems that stop the file being reviewed (bad JSON, a typo, an
    /// unknown key). Nothing is shown to the user until they're fixed.
    pub errors: Vec<String>,
    /// Identifies exactly these changes: approving needs it to match, so a
    /// file edited while the user was looking can't slip through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl Proposal {
    fn new(changes: Vec<Change>, errors: Vec<String>) -> Self {
        let digest = (errors.is_empty() && !changes.is_empty()).then(|| {
            let mut h = Sha256::new();
            for c in &changes {
                h.update(serde_json::to_vec(&(&c.id, &c.name, &c.policy)).expect("serialize"));
            }
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        });
        Self { changes, errors, digest }
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.errors.is_empty()
    }
}

/// The result of bringing the file up to date.
#[derive(Debug, PartialEq, Eq)]
pub struct Merge {
    /// New file contents, when they need writing.
    pub write: Option<File>,
    /// New `base`, when it needs writing.
    pub base: Option<Vec<Entry>>,
    pub proposal: Proposal,
}

fn file_of(keys: Vec<Entry>) -> File {
    File { docs: HINT.into(), keys }
}

/// The three-way merge (see the module docs). `current` is the file as
/// read: `None` = missing, `Err` = unreadable.
pub fn merge(approved: &[Entry], base: Option<&[Entry]>, current: Option<Result<File, String>>) -> Merge {
    let file = match current {
        None => {
            return Merge { write: Some(file_of(approved.to_vec())), base: Some(approved.to_vec()), proposal: Proposal::default() };
        }
        Some(Err(e)) => return Merge { write: None, base: None, proposal: Proposal::new(vec![], vec![e]) },
        Some(Ok(f)) => f,
    };

    let mut errors = vec![];
    let mut seen = HashSet::new();
    for e in &file.keys {
        if !seen.insert(e.id.as_str()) {
            errors.push(format!("key \"{}\" is listed twice", e.id));
        } else if !approved.iter().any(|a| a.id == e.id) && !base.is_some_and(|b| b.iter().any(|x| x.id == e.id)) {
            // (An id in `base` but not approved is a key deleted in the app:
            // its entry is dropped below.)
            errors.push(format!(
                "there's no key with id \"{}\" (keys are created and deleted in the SSHush app, not in this file)",
                e.id
            ));
        }
    }

    let mut keys = vec![];
    let mut changes = vec![];
    for a in approved {
        let Some(f) = file.keys.iter().find(|e| e.id == a.id) else {
            keys.push(a.clone()); // a new key, or an entry someone removed
            continue;
        };
        let edited = match base.and_then(|b| b.iter().find(|e| e.id == a.id)) {
            Some(b) => !f.same_settings(b),
            None => !f.same_settings(a),
        };
        if !edited {
            keys.push(a.clone()); // keep up with changes made in the app
            continue;
        }
        let problems = validate(f, a);
        if problems.is_empty() && !f.same_settings(a) {
            let policy = KeyPolicy::from(&f.policy);
            changes.push(Change {
                id: a.id.clone(),
                key_name: a.name.clone(),
                name: f.name.trim().to_string(),
                lines: describe(&a.name, &KeyPolicy::from(&a.policy), f.name.trim(), &policy),
                diff: entry_diff(a, f),
                policy,
            });
        }
        errors.extend(problems);
        keys.push(f.clone());
    }

    if !errors.is_empty() {
        // Leave the file alone: someone may be halfway through editing it.
        return Merge { write: None, base: None, proposal: Proposal::new(vec![], errors) };
    }
    let new = file_of(keys);
    Merge { write: (new != file).then_some(new), base: Some(approved.to_vec()), proposal: Proposal::new(changes, vec![]) }
}

fn validate(f: &Entry, a: &Entry) -> Vec<String> {
    let mut out = vec![];
    let label = format!("key \"{}\"", a.name);
    if f.fingerprint != a.fingerprint {
        out.push(format!("{label}: `fingerprint` is read-only (it should be {})", a.fingerprint));
    }
    if f.kind != a.kind {
        out.push(format!("{label}: `type` is read-only (it should be \"{}\")", a.kind));
    }
    let name = f.name.trim();
    if name.is_empty() {
        out.push(format!("{label}: `name` can't be empty"));
    } else if name.chars().count() > 100 || name.chars().any(char::is_control) {
        out.push(format!("{label}: `name` must be one line of at most 100 characters"));
    }
    for h in &f.policy.hosts {
        if host_pattern(&h.name).is_none() {
            out.push(format!("{label}: \"{}\" isn't a hostname (use e.g. \"github.com\" or \"git.example.com:2222\")", h.name));
        }
        if !is_fingerprint(h.host_key_fingerprint.trim()) {
            out.push(format!(
                "{label}: \"{}\" isn't a host key fingerprint for {} (expected SHA256:… — get them with `sshush host-keys {}`)",
                h.host_key_fingerprint, h.name, h.name
            ));
        }
    }
    out
}

/// `SHA256:` + 43 characters of unpadded base64.
fn is_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:")
        .is_some_and(|b| b.len() == 43 && b.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/'))
}

/// What changes, in words.
pub fn describe(old_name: &str, old: &KeyPolicy, new_name: &str, new: &KeyPolicy) -> Vec<String> {
    let mut out = vec![];
    if old_name != new_name {
        out.push(format!("Name: “{old_name}” → “{new_name}”"));
    }
    let names = |p: &KeyPolicy| p.hosts.iter().map(|h| h.name.clone()).collect::<std::collections::BTreeSet<_>>();
    let (before, after) = (names(old), names(new));
    for host in after.difference(&before) {
        out.push(format!("Server added: {host}"));
    }
    for host in before.difference(&after) {
        out.push(format!("Server removed: {host}"));
    }
    for host in before.intersection(&after) {
        let pins = |p: &KeyPolicy| {
            let mut v: Vec<_> = p.hosts.iter().filter(|h| &h.name == host).map(|h| h.host_key_fingerprint.clone()).collect();
            v.sort();
            v
        };
        if pins(old) != pins(new) {
            out.push(format!("Pinned host keys changed for {host}"));
        }
    }
    if old.hosts.is_empty() != new.hosts.is_empty() {
        out.push(if new.hosts.is_empty() { "Now usable with any server".into() } else { "Now limited to its servers".into() });
    }
    let on = |b: bool| if b { "on" } else { "off" };
    for (label, o, n) in [
        ("Allow git commit signing", old.allow_git_signing, new.allow_git_signing),
        ("Ask every time for AI agents", old.ai_agents_ask_every_time, new.ai_agents_ask_every_time),
        ("Allow use from forwarded agents", old.allow_forwarded, new.allow_forwarded),
    ] {
        if o != n {
            out.push(format!("{label}: {} → {}", on(o), on(n)));
        }
    }
    out
}

/// How many unchanged lines to keep around each change.
const CONTEXT: usize = 3;

/// The editable part of an entry (name and policy) as it reads in the file,
/// approved → proposed.
fn entry_diff(approved: &Entry, proposed: &Entry) -> Vec<String> {
    #[derive(Serialize)]
    struct Editable<'a> {
        name: &'a str,
        policy: &'a Policy,
    }
    let text = |e: &Entry| serde_json::to_string_pretty(&Editable { name: &e.name, policy: &e.policy }).expect("serialize");
    let (old, new) = (text(approved), text(proposed));
    line_diff(&old.lines().collect::<Vec<_>>(), &new.lines().collect::<Vec<_>>())
}

/// Upper bound on `~/.sshush/settings.json` to prevent memory exhaustion.
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound on LCS table cells (`n * m`) in `line_diff`. Above this, fall
/// back to a bounded linear summary diff so a huge proposal can't OOM the agent.
const MAX_DIFF_CELLS: usize = 250_000;
const MAX_FALLBACK_DIFF_LINES: usize = 200;

/// A line diff (longest common subsequence), trimmed to the changes with a
/// few lines of context; skipped runs become `"…"`.
pub fn line_diff(old: &[&str], new: &[&str]) -> Vec<String> {
    let (n, m) = (old.len(), new.len());
    if n.saturating_mul(m) > MAX_DIFF_CELLS {
        let mut out = Vec::new();
        for line in old.iter().take(MAX_FALLBACK_DIFF_LINES / 2) {
            out.push(format!("- {line}"));
        }
        if old.len() > MAX_FALLBACK_DIFF_LINES / 2 {
            out.push("…".into());
        }
        for line in new.iter().take(MAX_FALLBACK_DIFF_LINES / 2) {
            out.push(format!("+ {line}"));
        }
        if new.len() > MAX_FALLBACK_DIFF_LINES / 2 {
            out.push("…".into());
        }
        return out;
    }
    // lcs[i][j]: common lines in old[i..] and new[j..].
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if old[i] == new[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let mut all: Vec<(char, &str)> = vec![];
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && old[i] == new[j] {
            all.push((' ', old[i]));
            i += 1;
            j += 1;
        } else if i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1]) {
            all.push(('-', old[i])); // removed lines first, like diff
            i += 1;
        } else {
            all.push(('+', new[j]));
            j += 1;
        }
    }
    let changed: Vec<usize> = all.iter().enumerate().filter(|(_, (k, _))| *k != ' ').map(|(i, _)| i).collect();
    let near = |i: usize| changed.iter().any(|&c| c.abs_diff(i) <= CONTEXT);
    let mut out = vec![];
    let mut skipped = false;
    for (i, (kind, line)) in all.iter().enumerate() {
        if *kind != ' ' || near(i) {
            out.push(format!("{kind} {line}"));
            skipped = false;
        } else if !skipped {
            out.push("…".into());
            skipped = true;
        }
    }
    out
}

/// Where the files live: the editable file and its docs in `dir`
/// (`~/.sshush`), the merge base in the store.
#[derive(Debug, Clone)]
pub struct Paths {
    pub file: PathBuf,
    pub docs: PathBuf,
    pub base: PathBuf,
}

impl Paths {
    pub fn new(dir: &Path, store_dir: &Path) -> Self {
        Self { file: dir.join(FILE), docs: dir.join(DOCS_FILE), base: store_dir.join(BASE_FILE) }
    }

    fn read(&self) -> Option<Result<File, String>> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&self.file)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => return Some(Err(format!("couldn't read {}: {e}", self.file.display()))),
        };
        if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Some(Err(format!("{} is not a regular file", self.file.display())));
        }
        let mut raw = Vec::new();
        if let Err(e) = file.take(MAX_SETTINGS_FILE_BYTES + 1).read_to_end(&mut raw) {
            return Some(Err(format!("couldn't read {}: {e}", self.file.display())));
        }
        if raw.len() as u64 > MAX_SETTINGS_FILE_BYTES {
            return Some(Err(format!("{FILE} is larger than 1 MiB")));
        }
        Some(serde_json::from_slice(&raw).map_err(|e| format!("{FILE}: {e}")))
    }

    fn read_base(&self) -> Option<Vec<Entry>> {
        serde_json::from_slice(&fs::read(&self.base).ok()?).ok()
    }

    fn docs_up_to_date(&self) -> bool {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&self.docs)
        else {
            return false;
        };
        if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return false;
        }
        let mut raw = Vec::new();
        file.take(DOCS.len() as u64 + 1).read_to_end(&mut raw).is_ok() && raw == DOCS.as_bytes()
    }

    /// Bring the file up to date with the approved settings and return
    /// what's waiting for approval.
    pub fn sync(&self, keys: &[KeyInfo]) -> std::io::Result<Proposal> {
        let approved: Vec<Entry> = keys.iter().map(Entry::approved).collect();
        let base = self.read_base();
        let merge = merge(&approved, base.as_deref(), self.read());
        if let Some(parent) = self.file.parent() {
            fs::create_dir_all(parent)?;
        }
        if !self.docs_up_to_date() {
            write_atomic(&self.docs, DOCS.as_bytes(), 0o644)?;
        }
        if let Some(file) = &merge.write {
            write_atomic(&self.file, &pretty(file), 0o600)?;
        }
        if let Some(base) = &merge.base
            && Some(base) != self.read_base().as_ref()
        {
            write_atomic(&self.base, &serde_json::to_vec_pretty(base).expect("serialize"), 0o600)?;
        }
        Ok(merge.proposal)
    }

    /// Put the approved settings back in the file for the keys with
    /// changes waiting (or the whole file, if it can't be read).
    pub fn reject(&self, keys: &[KeyInfo]) -> std::io::Result<()> {
        let approved: Vec<Entry> = keys.iter().map(Entry::approved).collect();
        let file = match self.read() {
            Some(Ok(mut f)) => {
                for e in f.keys.iter_mut() {
                    if let Some(a) = approved.iter().find(|a| a.id == e.id) {
                        *e = a.clone();
                    }
                }
                f
            }
            _ => file_of(approved.clone()),
        };
        write_atomic(&self.file, &pretty(&file), 0o600)?;
        write_atomic(&self.base, &serde_json::to_vec_pretty(&approved).expect("serialize"), 0o600)?;
        self.sync(keys).map(|_| ())
    }
}

fn pretty(file: &File) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(file).expect("serialize");
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    fn entry(id: &str, name: &str) -> Entry {
        Entry {
            id: id.into(),
            name: name.into(),
            fingerprint: format!("SHA256:{id}"),
            kind: "ED25519, software key, encrypted to this Mac".into(),
            policy: Policy::from(&KeyPolicy::default()),
        }
    }

    #[test]
    fn a_missing_file_is_written_from_the_approved_settings() {
        let approved = vec![entry("a", "work")];
        let m = merge(&approved, None, None);
        assert_eq!(m.write.unwrap().keys, approved);
        assert!(m.proposal.is_empty());
    }

    #[test]
    fn edits_become_a_proposal_and_app_changes_dont() {
        let mut approved = vec![entry("a", "work"), entry("b", "home")];
        let base = approved.clone();

        // An agent edits "a"; meanwhile the user renames "b" in the app.
        let mut file = file_of(approved.clone());
        file.keys[0].policy.allow_forwarded = true;
        approved[1].name = "personal".into();

        let m = merge(&approved, Some(&base), Some(Ok(file.clone())));
        assert_eq!(m.proposal.changes.len(), 1, "only the agent's edit is a proposal");
        let change = &m.proposal.changes[0];
        assert_eq!(change.id, "a");
        assert_eq!(change.lines, vec!["Allow use from forwarded agents: off → on"]);
        assert!(change.diff.contains(&"-     \"allow_forwarded\": false".to_string()), "{:?}", change.diff);
        assert!(change.diff.contains(&"+     \"allow_forwarded\": true".to_string()), "{:?}", change.diff);
        assert!(m.proposal.digest.is_some());
        let written = m.write.unwrap();
        assert_eq!(written.keys[1].name, "personal", "the app's rename is brought into the file");
        assert!(written.keys[0].policy.allow_forwarded, "the proposal stays in the file");

        // The next sync (base = approved now) still sees the proposal.
        let m2 = merge(&approved, m.base.as_deref(), Some(Ok(written.clone())));
        assert_eq!(m2.proposal.changes, m.proposal.changes);
        assert_eq!(m2.write, None);
    }

    #[test]
    fn a_key_deleted_in_the_app_leaves_the_file() {
        let base = vec![entry("a", "work"), entry("gone", "old key")];
        let approved = vec![entry("a", "work"), entry("new", "new key")];
        let mut file = file_of(base.clone());
        file.keys[0].name = "renamed".into(); // a proposal in flight survives
        let m = merge(&approved, Some(&base), Some(Ok(file)));
        assert!(m.proposal.errors.is_empty(), "{:?}", m.proposal.errors);
        let ids: Vec<_> = m.write.unwrap().keys.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids, vec!["a", "new"]);
        assert_eq!(m.proposal.changes.len(), 1);
    }

    #[test]
    fn mistakes_are_errors_and_the_file_is_left_alone() {
        let approved = vec![entry("a", "work")];
        let mut file = file_of(approved.clone());
        file.keys[0].policy.hosts.push(Host { name: "github.com".into(), host_key_fingerprint: "nope".into() });
        file.keys[0].fingerprint = "SHA256:other".into();
        file.keys.push(entry("zzz", "made up"));
        let m = merge(&approved, Some(&approved), Some(Ok(file)));
        assert_eq!((m.write, m.base), (None, None));
        let errors = m.proposal.errors.join("\n");
        assert!(errors.contains("no key with id \"zzz\""), "{errors}");
        assert!(errors.contains("`fingerprint` is read-only"), "{errors}");
        assert!(errors.contains("sshush host-keys github.com"), "{errors}");
        assert!(m.proposal.changes.is_empty() && m.proposal.digest.is_none());

        // Typos in field names don't parse.
        let typo = r#"{"keys":[{"id":"a","name":"w","fingerprint":"SHA256:a","type":"x","policy":{"hosts":[],"allow_git_signing":true,"ai_agents_ask_every_time":false,"allow_forwarded":false,"allow_forwrded":true}}]}"#;
        assert!(serde_json::from_str::<File>(typo).unwrap_err().to_string().contains("allow_forwrded"));
    }

    #[test]
    fn diffs_keep_a_little_context() {
        let old: Vec<String> = (0..20).map(|i| format!("line {i}")).collect();
        let mut new = old.clone();
        new[10] = "changed".into();
        let old: Vec<&str> = old.iter().map(String::as_str).collect();
        let new: Vec<&str> = new.iter().map(String::as_str).collect();
        let d = line_diff(&old, &new);
        assert_eq!(d.first().unwrap(), "…");
        assert_eq!(d.last().unwrap(), "…");
        assert!(d.contains(&"- line 10".to_string()) && d.contains(&"+ changed".to_string()));
        assert!(d.contains(&"  line 7".to_string()) && !d.contains(&"  line 6".to_string()));
    }

    #[test]
    fn a_valid_host_is_accepted_and_described() {
        let approved = vec![entry("a", "work")];
        let mut file = file_of(approved.clone());
        file.keys[0].policy.hosts.push(Host { name: "github.com".into(), host_key_fingerprint: FP.into() });
        let m = merge(&approved, Some(&approved), Some(Ok(file)));
        assert!(m.proposal.errors.is_empty(), "{:?}", m.proposal.errors);
        assert_eq!(m.proposal.changes[0].lines, vec!["Server added: github.com", "Now limited to its servers"]);
    }
}
