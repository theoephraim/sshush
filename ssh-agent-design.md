# Design: Policy-aware SSH agent with hardware-gated keys and remote approval

Status: **Draft / pre-build**. Working name: `agent` (TBD). Current target: **Phase 0** (personal, macOS only, no remote approval; see §2.1).
Last updated: 2026-12-07

---

## 1. Problem

Developers set up SSH keys for GitHub/GitLab during onboarding, and the options are:

- **Plain key files** in `~/.ssh` — any process running as the user can read and use them.
- **Pure Secure Enclave agents** (Secretive, macOS-native `ssh-keychain.dylib`) — the key can't be stolen, but you prompt on every signature (or within Apple's ~5-minute reuse window), you're stuck with P-256, and the key can never leave the device.
- **1Password's SSH agent** — good UX (per-app approval until lock, biometric unlock, synced keys), but needs a 1Password account and offers no policy customization and no remote approval.

We want the 1Password experience: biometric unlock, approve per app or per session, not per signature. We also want:

1. **Caller-aware policy** — decisions based on *who* is really asking (the app, the process chain, the destination, the operation type), not just "some process connected to the socket".
2. **Remote approval** — approve on your phone when you're away from the machine (e.g. an AI agent or background job pushing to git while you're away), with the approval tied to your identity (Cloudflare One / Access).
3. **Remote / non-Mac agents** — the same model should extend to dev boxes, cloud VMs and remote AI agents running Linux.
4. **Transferable keys, by deliberate user action only** — the bar is beating a static key file on disk (§5.3).

**Audience:** a **standalone app**, first just for me, then potentially other Cloudflare employees. It is not part of varlock; some of its features might be added to varlock eventually (§11). Being internal to Cloudflare first means we can lean on Cloudflare identity (Access, WARP, internal GitLab) where it helps (§10), as long as the core still works without it.

## 2. Goals / non-goals

### 2.1 Phases

| Phase | Audience | Scope |
|---|---|---|
| **0 (now)** | Just me | macOS only. Local Touch ID approval only, **no remote approval**. Import/create keys, per-app session policy, menu bar UI. |
| **1** | Cloudflare employees | Onboarding flow (create key, upload to internal GitLab automatically), internal distribution, org default policy, Cloudflare identity hooks (§10). |
| **2** | Cloudflare employees, wider | Remote approval (phone + Access + passkeys), relay for remote/Linux agents, device-to-device transfer. |
| **3** | Maybe beyond Cloudflare | Non-Cloudflare identity providers, Linux agent; possibly some features added to varlock. |

**Designing for later phases without building them:** Phase 0 keeps the seams that later phases need, but implements only the local side of each:
- **Approvers** are an interface; Phase 0 ships only the local Touch ID approver. Remote approval plugs in later.
- **Key blob format** is multi-recipient; Phase 0 writes only the local Secure Enclave recipient.
- **Policy decisions** include `prompt-remote` / `prompt-any` in the schema, but Phase 0 treats them as `prompt-local`.
- **Caller context** is a normalized structure (§6.2) so a Linux collector can produce the same shape.
- **Identity** is optional everywhere: no Cloudflare dependency in the core path.

**Hard constraint: works out of the box against any Git host.** No server-side setup the user may not control: no CA trust, no Enterprise plan, no admin settings. The only thing that touches the host is uploading an ordinary public key (Ed25519) as an auth key and/or signing key, the same as with a plain `~/.ssh/id_ed25519`. Anything that needs host cooperation (certificates) is an optional add-on, never required.

**Hard constraint: post-quantum safe wherever we control the cryptography** (§5.4). Everything we encrypt or exchange uses hybrid post-quantum schemes; the one gap, SSH signature key types, is forced by what Git hosts accept and is designed to be swapped out when they add support. The full design needs **macOS 26 or later** (Secure Enclave ML-KEM); a macOS 15 variant keeps the ML-KEM half in the Keychain instead (§15.2).

### 2.2 Goals by phase

**Goals (Phase 0)**
- Standard `ssh-agent` protocol over a Unix socket; works with `ssh`, `git` (auth + SSHSIG commit signing), and anything else that speaks it.
- Ed25519 keys (and optionally ECDSA/RSA for compatibility).
- Keys encrypted at rest, decrypted only through a hardware-held key (Secure Enclave on macOS).
- One biometric unlock per *session* (defined by policy), not per signature.
- Policy engine evaluating rich caller context.
- Menu bar UI: lock state, recent requests, approve/deny prompts, per-key settings.
- Import from `~/.ssh` and passphrase-protected export (§5.3).

**Goals (Phase 1, Cloudflare employees)**
- Onboarding: create a key and register it with internal GitLab (auth + signing) in one step (§10.2).
- Internal distribution and updates; org-default policy.
- Cloudflare identity hooks (§10).
- YubiKey PIV keys used in place and touch-to-approve (§5.5), so hosts on `yubikey-agent` can move over.

**Goals (Phase 2+)**
- Remote approval via phone, backed by identity (Cloudflare Access + passkey/WebAuthn).
- Linux agent (TPM-backed wrapping, or relay to an approver).
- Device-to-device key transfer and recovery, including a FIDO2 security key as a recovery / unlock recipient (§5.5).
- SSH certificates issued by an identity-bound CA (optional add-on).

**Non-goals**
- Replacing a password manager or general secret storage (that's varlock's domain; integrate, don't duplicate).
- Defending against an attacker with root, or one who can read the agent's memory while it's unlocked (same threat ceiling as 1Password / ssh-agent).
- Windows (for now).

## 3. Threat model

| Adversary | In scope? | Notes |
|---|---|---|
| Malware reading files in `~` (stealer, compromised npm package) | **Yes, primary** | Must not be able to steal key material at rest. Encrypted blobs are useless without the device's Secure Enclave key. |
| Same-user process asking the agent to sign | **Yes** | Can't be fully prevented; policy + prompts + notifications + audit log reduce the risk. Same-user processes can fake most caller signals (see §6.3). |
| Lost / stolen laptop (locked) | Yes | Secure Enclave key requires biometrics / device unlock; agent locks on screen lock. |
| AI coding agent going rogue (push to the wrong repo, force-push) | **Yes** | A key motivation for per-destination / per-operation policy and remote approval. |
| Push fatigue / social engineering on phone approval | Yes | Number matching, rich context, rate limits. |
| Same-user process flooding local prompts until one is approved out of habit | Yes | Capped prompt queue and per-caller rate limit (§7.3). |
| Same-user process faking or answering an approval | Yes | Approvals only come from an in-process Touch ID prompt or a locally verified passkey assertion (§8.1), never from a file, socket or other channel another process can write to (§7.3). |
| Root / kernel compromise, live memory scraping of unlocked agent | No | Out of scope; mitigate with hardened runtime but don't promise. |
| Compromised remote host using a forwarded agent | Partially | Detect forwarding via `session-bind`; policy can deny or require approval. |

## 4. Architecture overview

```
               ┌───────────────────────────── Mac ─────────────────────────────┐
  ssh / git ──►│ agent socket ──► Agent core ──► Policy engine ──► Key store    │
               │                    │   ▲             │              │        │
               │   caller context ──┘   │             ▼              ▼        │
               │   (audit token, chain, │        Approver(s)    SE wrapping key │
               │    session-bind, etc.) │        - local Touch ID  (Secure      │
               │                        │        - menu bar UI      Enclave)    │
               │                        └─────── - remote (phone) ─────┐        │
               └──────────────────────────────────────────────────────┼────────┘
                                                                        │ HTTPS
                                                       ┌────────────────▼─────────────┐
                                                       │ Approval service (Worker +   │
                                                       │ Durable Object, behind CF    │
                                                       │ Access; push to phone;       │
                                                       │ passkey-signed approval)     │
                                                       └──────────────────────────────┘
```

Components, deliberately separable so that non-Mac platforms can swap pieces:

1. **Agent core** — speaks the ssh-agent protocol, manages sessions/locks, emits audit events. Platform-neutral.
2. **Caller context collector** — platform-specific (macOS: audit tokens, code signing, responsibility; Linux: `SO_PEERCRED`, `/proc`, cgroups).
3. **Policy engine** — platform-neutral; pure function `(request, context, state) → decision`.
4. **Key store** — two kinds of backend behind one interface: *wrapped software keys* (encrypted key blobs + a platform wrapper: Secure Enclave, TPM, cloud KMS, passphrase, FIDO2 security key) and *hardware-resident keys* (signing forwarded to a YubiKey or similar; the private key never enters the agent). See §5.5.
5. **Approvers** — local biometric, UI prompt, security-key touch (§5.5), remote/phone. Pluggable.
6. **Approval service** — hosted; identity-bound; optional.

### 4.1 Language / process split (decided: Rust core + Swift)

This is a distinct app. We use the same two languages as varlock's native layer (`packages/encryption-binary-rust`, `packages/encryption-binary-swift`), which lets us borrow code now and keeps adding features to varlock later possible:

- **Rust core (all platforms):** ssh-agent protocol, policy engine, key blob format, short-lived plaintext key handling (`zeroize`; decrypt per signature, §5.2), signing (Ed25519 via the `ssh-key` / `ed25519-dalek` crates), audit log. Written once; Linux and Windows reuse it in Phase 2+ (varlock's Rust key stores are a reference).
- **Swift platform layer (macOS):** Secure Enclave wrap/unwrap, Touch ID prompts (LocalAuthentication), caller identity (audit token, code signature, responsible app, session logic adapted from varlock's `SessionScoper`), screen-lock/sleep events, menu bar UI.
- **One process on macOS:** a signed Swift app that links the Rust core as a static library (C ABI). Keeping it in one process means the decrypted key never crosses a process boundary. The core calls into Swift through a small platform trait: `se_unwrap()`, `prompt_user(request)`, `caller_context(fd)`, `on_lock_event()`. *(Phase 0 implementation note: to allow ad-hoc builds without an Apple Developer Team ID, the device wrapping key's CryptoKit `dataRepresentation` blobs are currently stored as `0600` files in Application Support rather than behind a Keychain code-signing ACL. Hardware `.userPresence` still blocks silent background and offline exfiltration, but does not prevent a same-user process from unwrapping keys if it phishes an interactive Touch ID prompt. See `DeviceKey.swift`.)*
- **Linux / Windows (Phase 2+):** the same Rust core in a standalone binary with Rust implementations of that platform trait (TPM, Secret Service, Windows Hello, `SO_PEERCRED`, `/proc`).
- **Always reachable:** the agent must answer whenever ssh asks, so it runs as a login item / launchd LaunchAgent (registered via `SMAppService`), with the socket at a stable path for `IdentityAgent`. launchd socket activation is an option if we want it to start on demand.
- **No CLI.** All setup and configuration happens in the Swift app's UI (§4.3). ssh and git talk to the agent socket as usual; nothing else needs a command-line tool. (The app bundles one internal signing helper for git, §4.4.2; users never run it.)
- **Tests:** policy behavior is pinned with **JSON test vectors** (context in → decision out) so each platform's context collector can be checked against the same expectations.
- Secretive's `SecretAgentKit` (MIT) is a reference for ssh-agent protocol edge cases.

### 4.2 Code to borrow from varlock's Swift daemon

This app doesn't depend on varlock; we copy and adapt (varlock is MIT-licensed).

From reading `packages/encryption-binary-swift/swift/Sources` (main branch, 2026-12-02):

| varlock file | What it does today | Use for the SSH agent |
|---|---|---|
| `SecureEnclaveManager.swift` | CryptoKit `SecureEnclave.P256.KeyAgreement` key, `.userPresence` ACL optional, ECIES-style encrypt/decrypt | **Reuse as the device wrapping key** (§5.1). |
| `SessionScoping/SessionScoper.swift` (+ tests, `ProcessProvider` abstraction) | Derives a stable session ID per terminal TTY, multiplexer pane, process-tree anchor, or AI session (`CLAUDE_CODE_SESSION_ID`, `CODEX_THREAD_ID`) | **Reuse** as the "session" for `allow-for-session` (§7.1). Already handles the AI-agent cases. |
| `SessionManager.swift` | Caches one `LAContext` per session, relying on `touchIDAuthenticationAllowableReuseDuration` (300 s); invalidates on sleep/screen lock | **Change:** this is where the 5-minute limit comes from. The SSH agent instead re-wraps the key to a no-prompt Secure Enclave session key after one Touch ID unlock and enforces its own session lifetime (§5.2). Worth considering for varlock too. |
| `PeerIdentity.swift` | `LOCAL_PEERPID` + binary-name allowlist (self-described defense in depth) | **Replace** with audit token + code-signature checks (§6.1). Also a possible upstream improvement for varlock. |
| `IPCServer.swift` | Unix socket server with lock file, stale-daemon takeover, `0600` socket | The SSH socket lives in the Rust core; port the lock-file and stale-daemon takeover logic (or reuse the Rust daemon's equivalent in `daemon.rs`). |
| `StatusBarMenu.swift` | Menu bar item | Extend for SSH key status and recent requests. |
| CI: `build-native-macos`, `notarize-native-macos` | Developer ID signing, hardened runtime, notarization | Reuse for distribution (Q2, Q19). |

If features move into varlock later, two differences to resolve:
- **Lifetime:** varlock's daemon exits after 30 min of inactivity; an SSH agent must always be reachable. Option: launchd socket activation, so the socket always exists and launchd starts the daemon on demand.
- **Session model:** varlock re-prompts per session every 5 minutes; the SSH agent keeps keys unlocked per its own rules. Both can coexist (per-feature policy), but the code paths differ.

### 4.3 App UI and configuration (no CLI)

Everything is configured in the app: a **menu bar popover** for day-to-day status, and a **settings window** (SwiftUI) for managing keys and rules.

**Menu bar popover**
- Lock state per key (locked / unlocked until …), "Lock all now".
- Last few requests: who asked (responsible app, process chain), which key, which destination, allowed/denied.
- Pending approval prompts.

**Settings window**

| Pane | What you can do |
|---|---|
| **Keys** | List keys (name, type, fingerprint, created, last used, exported-before flag). Create a new Ed25519 key, import from `~/.ssh`, rename, delete. Copy the public key. Export (§5.3, fresh Touch ID). |
| **Key detail → Destinations** | Which hosts this key is for (e.g. `gitlab.com`, internal GitLab, `github.com`), and for each: auth and/or commit signing. Shows each host's pinned host key (§4.3.1). "Test connection" button runs `ssh -T` against the host and shows the result. |
| **Key detail → Approval** | Unlock method (Touch ID / password), how long it stays unlocked (until screen lock, a duration, every request), which apps are allowed without asking, whether AI agents always prompt. Presets: "Relaxed", "Default", "Strict". |
| **Rules (advanced)** | The full rule list (§7.2) as an ordered table with an editor, for cases the per-key settings don't cover. |
| **Activity** | Searchable audit log; filter by key, app, destination, decision. |
| **Setup** | Status of `~/.ssh/config` and git signing integration with a preview of exactly what will change, plus "Apply" / "Undo". Login item on/off. |

#### 4.3.1 Destinations: how a key gets used for the right host

Two separate things, both set up from the Destinations pane:

1. **Telling ssh which key to offer.** With several keys in an agent, ssh offers them one by one, and servers can drop the connection after too many tries (`MaxAuthTries`, default 6). The app manages its own file, `~/.ssh/<app>/config`, pulled in with a single `Include` line at the top of `~/.ssh/config`. For each destination it writes:
   ```
   Host gitlab.com
     IdentityAgent ~/Library/…/agent.sock
     IdentityFile ~/.ssh/<app>/keys/gitlab-work.pub   # public key only
     IdentitiesOnly yes
     KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com   # post-quantum only (§5.4); omitted for hosts with a classical exception
   ```
   Pointing `IdentityFile` at a public key makes ssh ask the agent for exactly that key. The app only ever edits its own file plus the one `Include` line, always with a preview and an undo.
2. **Enforcing it in the agent.** The agent checks the destination from `session-bind` (the server's host key) against the key's allowed destinations, so a key can't be used for a host it isn't assigned to, even if some other ssh config offers it. Host keys are pinned when the destination is added (from `known_hosts` or a first test connection), and the pane shows them.

**Git commit signing** is configured per destination where possible: the app sets `gpg.format ssh`, `user.signingkey`, `commit.gpgsign` globally for the default key, and can add `includeIf "hasconfig:remote.*.url:…"` blocks so repos for a given host sign with that host's key. Done by running `git config`, previewed first. Git signs by running `ssh-keygen -Y sign`, which finds the agent through the `SSH_AUTH_SOCK` environment variable, **not** through `~/.ssh/config`, so signing needs its own route to our agent (§4.4).

#### 4.3.2 Where config lives, and protecting it

- Config is stored in the app's Application Support folder as a versioned JSON (or property list) file. The UI is the only intended editor; hand-editing is possible but unsupported.
- **Tamper protection:** a same-user process could edit the file to "allow everything". So the agent only accepts config that carries a valid MAC from a key that requires Touch ID to use (e.g. derived through the Secure Enclave), and the UI asks for Touch ID when saving changes that **loosen** policy (new allowed app, longer unlock time, new destination). Tightening changes don't need it. An invalid config makes the agent fall back to "prompt for everything" and shows a warning.
- **Built (`core/src/settings.rs`), differently from the sketch above:** each key's name and policy are signed **by that SSH key itself** (SSHSIG, namespace `settings@sshu.sh`, which the agent refuses to sign for any client). `<id>.json` keeps the last approved copy with its signature, so the core can tell *approved*, *changed outside SSHush* (approved copy intact: restore or approve the change) and *unapproved* (no valid signature). The agent refuses to sign with a key that isn't approved; that check runs before any prompt. Why not the MAC-key-in-an-age-file idea: age encrypts to a public key, so anyone can write a replacement MAC-key file of their own and re-MAC a forged config. A signature by the key needs the key (Touch ID, or the YubiKey's PIN and touch) to make, and only the public key to check, so verifying costs no prompt. Every settings change needs Touch ID, not only loosening ones: the app's settings lock asks once and covers changes for 5 minutes or until the keys lock (`AppModel.changeSettings`), and the same approval unlocks the key to sign. New software keys sign their defaults on creation; hardware keys are approved right after they're added. Later: a key whose `<id>.json` was edited is no longer refused; `Store::list` reports the signed copy, so the agent, the generated ssh config and the UI all run on the approved settings, and the edit is only shown (with "put the file back"). Changes are *proposed* instead, in `~/.sshush/settings.json` (`core/src/settingsfile.rs`, format in `docs/settings-file.md`): a readable file with no signatures, three-way merged against a base copy kept in the store so changes made in the app never look like proposals. The app watches it, notifies, and shows a review panel; approving (always Touch ID, even inside the settings-lock window) has each key sign exactly the changes shown (a digest guards against the file changing meanwhile); rejecting puts the file back. The `sshush` CLI (`core/src/bin/sshush.rs`, linked at `~/.sshush/bin/sshush`) asks for a review over the agent socket (extensions `settings-status@sshu.sh` / `settings-review@sshu.sh`, refused through forwarded agents) and with `--wait` reports the outcome, so an AI agent can propose a change and learn whether it was accepted. Not covered: rolling back a whole `<id>.json` to an earlier approved version, prompt-default preferences (UserDefaults), and the generated ssh/git files (which only choose which agent to talk to).
- **Org defaults (Phase 1):** managed preferences via MDM (a configuration profile for the app's preferences domain), read natively by the Swift app. Managed values show as locked in the UI.

### 4.4 Coexistence with existing keys and agents

Principle: **take over only the hosts the user assigns to us, leave everything else exactly as it was, and make every change reversible.**

#### 4.4.1 Routing: which agent ssh uses for which host

ssh talks to one agent per connection, chosen by `IdentityAgent` (falling back to `SSH_AUTH_SOCK`). For each `ssh_config` option, **the first value found wins**. So:

- The app's `Include ~/.ssh/<app>/config` line goes at the **very top** of `~/.ssh/config`, before any `Host` block. Our per-destination `Host` entries (§4.3.1) then win over a later `Host *` from 1Password or Secretive (both tell users to add `Host * IdentityAgent …`).
- Hosts we don't manage keep their current agent. We **don't** set `SSH_AUTH_SOCK` or a `Host *` entry by default. An opt-in "Use for all hosts" setting adds `Host * IdentityAgent <ours>` at the end of our include file.
- `IdentityFile` is cumulative, so a user's own `Host *` `IdentityFile ~/.ssh/id_ed25519` still gets tried after our key. The Setup pane flags this, and offers to remove the line once that key is imported.
- The Setup pane also detects and explains things that bypass ssh config: `core.sshCommand` in git config, `GIT_SSH_COMMAND`, and per-repo overrides.

#### 4.4.2 Commit signing route

Because `ssh-keygen -Y sign` uses `SSH_AUTH_SOCK`, not ssh config:
- The app bundles a tiny signing helper (inside the app bundle, not a user-facing CLI) and sets git's `gpg.ssh.program` to it. The helper runs the system `ssh-keygen -Y sign` with `SSH_AUTH_SOCK` pointing at our socket, so signing reaches our agent without changing the global environment. 1Password does the same with `op-ssh-sign`.
- If `gpg.ssh.program` already points somewhere else (e.g. 1Password's `op-ssh-sign`), the Setup pane shows it and offers to switch; per-repo `includeIf` blocks can leave some repos with the other tool.
- Verification (`git log --show-signature`) doesn't need an agent; the app can write `gpg.ssh.allowedSignersFile` with our public keys so local verification works.
- **Built:** the helper is `~/.sshush/git-sign`. All per-Mac settings (`gpg.format`, `gpg.ssh.program`, `user.signingkey`, `gpg.ssh.allowedSignersFile`, `commit.gpgsign`, `tag.gpgsign`) go in a generated `~/.sshush/gitconfig`, and `~/.gitconfig` gets only `[include] path = ~/.sshush/gitconfig`. git skips missing includes, so a `~/.gitconfig` shared through dotfiles works on Macs with and without SSHush, and each Mac signs with its own key. Undo removes the line and the file. If a setting later in `~/.gitconfig` overrides ours, Setup says which.

#### 4.4.3 Bringing existing keys in

| Where the key is now | What the app does |
|---|---|
| `~/.ssh/id_*` file, no passphrase | Import (§5.3); offer to delete the file. |
| `~/.ssh/id_*` file with a passphrase | Ask for the passphrase once, import, offer to delete the file. Also offer to remove the copy macOS saved in the Keychain (`UseKeychain yes`). |
| Loaded in the system `ssh-agent` only | Can't be read out of the agent; import from the file instead. |
| 1Password | "Import from 1Password" lists SSH Key items via the 1Password CLI (`op item list --categories "SSH Key"`), then reads the chosen one with `op read "op://<vault>/<item>/private key?ssh-format=openssh"`. Needs the CLI installed with "Integrate with 1Password CLI" on; 1Password asks the user to approve. The key stays in 1Password too. |
| Secretive / Secure Enclave keys | Can't be exported by design. Either keep using that agent for those hosts (routing above), or create a new key here and rotate. |
| YubiKey PIV keys (`yubikey-agent`) or FIDO2 `sk-*` keys | Can't be exported either, but from Phase 1 the agent can use them where they are: register the token as a hardware-resident key (§5.5) and route its hosts here. Until then, keep the existing agent for those hosts. |

**Deleting the old file isn't a guarantee.** On APFS and SSDs, deleting or overwriting a file doesn't reliably erase the old data, and the key may also be in backups (Time Machine, cloud sync of dotfiles). So the app offers two choices:
- **Import and keep the same key** (no host changes; the old copy may still exist somewhere), or
- **Import and rotate** (recommended): create a new key, add it to each destination host, test, then remove the old public key from those hosts. For internal GitLab this can be automated in Phase 1 (§10.2); for other hosts the app shows a step-by-step checklist.

#### 4.4.4 Agent protocol: what other tools can and can't do through our socket

- **Allowed:** list public keys (`ssh-add -l` / `-L`), sign (subject to policy), `session-bind` and other read-only extensions.
- **Refused:** adding keys (`ssh-add <file>`), removing keys (`ssh-add -d` / `-D`), and the agent's own password lock (`ssh-add -x`). Keys are only managed in the app, so malware can't quietly add a key or remove one. The app shows a notification explaining where to manage keys if someone tries.
- **Listing is per destination:** when a request carries `session-bind`, the agent can list only the keys assigned to that host, which also avoids `MaxAuthTries` problems. *(verify in spike 4 that ssh sends `session-bind` before asking for the key list.)*

#### 4.4.5 Apps with their own SSH clients

Some apps don't use the system `ssh` or don't read `IdentityAgent` (e.g. JetBrains IDEs and some Git GUIs, which use `SSH_AUTH_SOCK` or their own SSH code). Apps launched from the Dock don't inherit shell environment variables either. Options in the Setup pane:
- Opt-in "Make this the default agent for apps": sets `SSH_AUTH_SOCK` for the login session with `launchctl setenv` (replacing the macOS system agent for every app). Off by default because it affects other tools.
- A short list of known apps and the setting each needs, with a "Test" for the ones we can detect.

#### 4.4.6 Undo and uninstall

- "Undo all setup" removes the `Include` line, restores git config values from the backup taken before the first change, and removes `gpg.ssh.program` if we set it.
- Keys aren't deleted on uninstall; they stay encrypted in Application Support, readable only on this Mac. Before uninstalling, the app prompts to export (§5.3) or, from Phase 2, confirms that a recovery key exists.

## 5. Key model

### 5.1 Envelope encryption (decided: `age` file format)

Each SSH key is stored as an **[age](https://age-encryption.org/v1) file** (`keys/<id>.age` in the app's Application Support folder) instead of a custom format.

**Why age**
- It is already exactly the envelope we want: a random file key encrypts the payload, and the file key is wrapped separately for each of one or more *recipients* (stanzas in the header). The header is authenticated with the file key, so stanzas can't be swapped or stripped without detection.
- It's a small, published, audited spec with a mature Rust crate (`age`), which lets us define our own recipient type in Rust through its `Recipient` / `Identity` traits, with no plugin binary and no extra process.
- Recovery and backups use age's **stock post-quantum recipient** (`mlkem768x25519`, age ≥ 1.3), so a backup can be decrypted anywhere with the standard `age` tool, even if this app no longer exists.
- Versioning is built in (`age-encryption.org/v1` header line); new recipient types are new stanza tags, no migration.

**Layout**
- **Device wrapping key pair:** one per Mac, created on first launch, **both halves in the Secure Enclave**: an **ML-KEM-768** key (`SecureEnclave.MLKEM768`, macOS 26+) and a **P-256** key-agreement key (`SecureEnclave.P256.KeyAgreement`). Non-exportable, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, access control `.privateKeyUsage` + `.biometryAny` or `.userPresence` (Q3). Unwrapping needs **both**, so it stays safe as long as either algorithm holds (§5.4).
- **Payload:** the SSH private key in standard unencrypted OpenSSH format (`openssh-key-v1`), so a decrypted backup is directly usable by `ssh`.
- **Not in the file:** name, destinations, approval settings, export history, `exportable` flag. These live in the MAC-protected config (§4.3.2). The age file holds only key material.
- **Public key** is kept next to it as `keys/<id>.pub` (needed for `IdentityFile` in §4.3.1, and so listing keys never requires an unlock).

**Recipients**

| Recipient | Stanza | Phase | Notes |
|---|---|---|---|
| This Mac's Secure Enclave | custom **hybrid** tag: ML-KEM-768 encapsulation to the SE ML-KEM key **plus** P-256 ECDH (ephemeral × SE P-256 key) → both shared secrets combined in one HKDF (X-Wing-style combiner, binding both ciphertexts and public keys) → ChaCha20-Poly1305 wrap of the file key. Declares age's `postquantum` label. | 0 | Both decapsulation and ECDH run inside the Secure Enclave, gated by the ACL (Q3). The Rust core calls Swift for this one operation: `se_unwrap(mlkem_ciphertext, p256_ephemeral) → (ss_pq, ss_ec)`. *(verify)* whether a post-quantum fork of `age-plugin-se` already defines a stanza we could match exactly; if not, use our own tag. |
| Recovery key | stock age **post-quantum hybrid** recipient (`mlkem768x25519`, `age1pq1…`, age ≥ 1.3) | 2 | Generated once, shown/printed for offline storage; decryptable with the standard `age` tool. age refuses to mix post-quantum and classic recipients in one file, which suits us: every recipient we use is post-quantum. |
| Another Mac | same custom SE stanza with that Mac's public key | 2 | Device-to-device transfer = re-wrap the file key for the new device (§5.3). |
| Linux TPM | custom tag | 2+ | |
| FIDO2 security key (YubiKey) | custom tag: FIDO2 `hmac-secret` output → HKDF → ChaCha20-Poly1305 wrap of the file key | 2 | Symmetric, so post-quantum safe. Portable recovery and multi-device unlock. Details and the AND-mode variant in §5.5. |

**Passphrase caveat:** age's passphrase (`scrypt`) recipient must be the **only** stanza in a file, so it can't sit alongside the SE stanza. Passphrase protection is therefore only for **exported** files, not for the stored copy. Exports stay as planned in §5.3: a passphrase-protected OpenSSH key (for `ssh-keygen` compatibility) or a passphrase `age` file.

**Writes are atomic:** write to a temp file, `fsync`, rename over the old file; keep the previous version until the new one has been decrypted successfully once.

### 5.2 Unlock lifecycle

```
LOCKED ──(request needs key; local biometric or remote approval)──► UNLOCKED(key, session)
UNLOCKED ──(screen lock | sleep | idle timeout | max lifetime | manual lock)──► LOCKED (zeroize)
```

- **No decrypted key is kept in memory.** Every signature decrypts the key, signs, and drops it (`PrivateKey` zeroizes on drop), so plaintext exists for milliseconds per request (`with_key` in `core/src/agent.rs`).
- **Session key.** On the first unlock the app creates a second hybrid key pair (ML-KEM-768 + P-256, same form as the device key) in the Secure Enclave with `.privateKeyUsage` only: no Touch ID requirement, usable only while the Mac is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), and held only in the app's memory, never written anywhere (`SessionKey` in `DeviceKey.swift`).
- **First use after unlocking:** the device key unwraps the age file key (one Touch ID prompt), the agent signs, then re-encrypts the SSH key to the session key and keeps only that ciphertext.
- **Later uses:** the session key decrypts the copy in hardware with no prompt; sign; drop.
- **Locking** drops the session key, so the wrapped copies become unreadable for good. The session key also expires after at most 12 hours (`PlatformBridge.maxSession`). Without a session key (before macOS 26, or the software platform), every signature decrypts with the device key.
- **What this buys:** a memory read between signatures finds ciphertext and a Secure Enclave key handle, not the SSH key. **What it doesn't:** a process that can read or inject into the agent while it's unlocked can still catch a key mid-signature or ask the session key to decrypt. *(verify)* whether the session key's CryptoKit `dataRepresentation`, if read from memory, is usable by another same-user process on this Mac (same question as Q3); if so, the window lasts until lock.
- Session scope is per key, configurable: `until-screen-lock` (default), `duration`, `per-request` (sensitive keys).
- Being unlocked does **not** mean every caller is approved — the policy engine still decides per request (§6).

### 5.3 Import, export and transfer

**Baseline principle: beat the static key file.** The thing we replace is an unencrypted `~/.ssh/id_ed25519` that any same-user process can copy silently. A key that can only leave the agent when the user deliberately exports it is already a large improvement, so keys are **exportable by default**.

Rules for export:
- **Only through the app's UI**, never through the agent socket or any API another process can call. Requires a fresh biometric check (no session reuse) plus an explicit confirmation.
- **Output is encrypted by default:** to another device's Secure Enclave key (device-to-device), to an `age`/recovery recipient, or as a passphrase-protected OpenSSH key file (`ssh-keygen` compatible). Exporting an unencrypted key requires an extra "I understand" step.
- **Audited:** the key's metadata records each export (when, which format, to where), shown in the UI, so the user knows whether the key may exist elsewhere.
- Per-key `exportable: false` for users who want Secretive-style hardware-bound keys. This can be switched from true to false but never back.
- **Built: hardware-bound Secure Enclave keys.** "New Key" offers *Ed25519 (portable, can be exported)* or *Hardware-bound P-256 (can never leave this Mac)*. The second is a CryptoKit `SecureEnclave.P256.Signing` key, an `ecdsa-sha2-nistp256` SSH key (GitHub and GitLab accept it for login and commit signing). It's the first hardware-resident backend (§5.5 (b)), so `exportable` is false by construction: the app hides Export and says the key can't be backed up, only replaced, and suggests a second key on important servers. Two variants:
  - *Default:* no Secure Enclave ACL (`.privateKeyUsage` only), with the key's `dataRepresentation` **sealed** in `<id>.age` (encrypted to the device key like a software key). Same prompts as software keys: Touch ID on the first use after the keys lock (hardware-enforced, via the device key), then the session-key copy (§5.2) until the next lock. Sealing is needed because a no-ACL blob is a capability: on 2026-12-09 a separate unsigned binary of the same user signed with a copied blob, no prompt (Q3). Sealed, the file alone is useless, and the key still can't leave the Secure Enclave.
  - *"Ask for Touch ID on every signature":* ACL `.privateKeyUsage` + `.userPresence`, so the Secure Enclave itself requires Touch ID per signature; the blob is stored as is (the ACL protects it).

Import:
- **Import existing `~/.ssh` keys** (Phase 0): read the file, wrap it, offer to securely delete the original and rewrite `~/.ssh/config` to point at the agent. This upgrades existing users on day one with no new key to upload anywhere.

Transfer methods:
- **Phase 0: passphrase-protected OpenSSH file**, essentially free to build and works with any tool.
- **Later, device-to-device:** target device publishes its SE public key (QR / local network / approval service); source re-wraps the age file key for it; optionally requires phone approval. The unencrypted key never leaves memory.
- **Built: "Move to Another Mac" (`core/src/transfer.rs`, `MoveKeys.swift`).** The receiving Mac shows its device recipient (`age1tagpq1…`) under Keys → Add Key → Import from Another Mac. On the sending Mac, the user ticks any number of keys and pastes that code; one Touch ID covers all of them (`PlatformBridge.oneTouch`), and the app writes one ASCII-armored age file (or copies it as text, which Universal Clipboard carries) encrypted to the receiving Mac only, so it can travel any way. Contents per key: software keys carry the private key plus name and policy, and are recorded as exports (`format: "another-mac"`). YubiKey keys carry the slot reference and policy but no PIN, so the new Mac asks for it each session until it's saved there. Secure Enclave keys carry policy only, as a template: after import the app offers to create replacements with the same name and rules. Keys already present (same fingerprint) are left alone. Not yet: which key signs git commits isn't carried, and there's no live sync of settings (see the dotfiles discussion: changes from outside the app would need approval).
- **Later, recovery:** optional recovery recipient generated at key creation; user stores it offline.
- **Certificates are not an alternative for the default path.** They need the host to trust our CA (GitHub: Enterprise Cloud only; GitLab: an admin setting on self-managed instances, and a group-level paid-tier feature on GitLab.com). That breaks the out-of-the-box constraint (§2), so certificates are an optional add-on for orgs that control their hosts.
- Without certificates, the choice for multiple devices is: **(1) one key per device**, each uploaded to each host (n×m uploads), or **(2) one key shared across devices** via deliberate export (one upload per host). Both are supported; the user chooses.

### 5.4 Post-quantum safety

Rule: **anything an attacker could record today and decrypt later must use hybrid post-quantum cryptography now.** Signatures only need to be unforgeable at the time they're checked, so they can wait for host support, but the design must make swapping them easy.

| Area | Today's choice | Post-quantum status |
|---|---|---|
| Stored keys (age files, §5.1) | Hybrid ML-KEM-768 + P-256, both in the Secure Enclave; ChaCha20-Poly1305 | ✅ Safe. Symmetric parts are fine against quantum attacks at these sizes. |
| Recovery / backup recipient | age `mlkem768x25519` | ✅ Safe. |
| Security-key recipient (§5.5, Phase 2) | FIDO2 `hmac-secret` → HKDF → ChaCha20-Poly1305 | ✅ Safe (symmetric). PIV-based wrapping is deliberately not offered: it's classical ECDH. |
| Device-to-device transfer (Phase 2) | Re-wrap to the target Mac's hybrid SE public keys | ✅ Safe. |
| Exports with a passphrase | OpenSSH `bcrypt_pbkdf` + AES-256, or age `scrypt` | ✅ Safe (symmetric only). |
| Config tamper check (§4.3.2) | Signature by the SSH key itself (Ed25519 or ECDSA P-256, SSHSIG) | ⚠️ Signature, so not record-now-decrypt-later; moves to post-quantum with the keys. |
| SSH transport to Git hosts | The ssh client negotiates key exchange, not the agent. *(Phase 0 implementation note: `core/src/sshconfig.rs` currently leaves `KexAlgorithms` at OpenSSH's defaults—which already negotiate post-quantum `mlkem768x25519-sha256` / `sntrup761x25519-sha512@openssh.com` with supporting hosts like github.com and gitlab.com—rather than forcing a `KexAlgorithms` override that would break classical-only hosts.)* | ✅ Safe where the host supports it. ⚠️ **Internal GitLab doesn't** (classical `ecdh-sha2-nistp256`, Q25), so it needs a per-host exception with a visible warning until it's upgraded. |
| **SSH auth and commit-signing keys** | Ed25519, because that's what GitHub and GitLab accept. Post-quantum SSH signatures (e.g. `ssh-mldsa44-ed25519@openssh.com`) are still experimental drafts with no Git-host support. | ⚠️ **Not post-quantum, unavoidably.** Not exposed to record-now-decrypt-later: forging a signature needs a quantum computer at the time of the attack. **Agility:** the key type is a field in the core, the agent can hold several keys per destination, and the app will offer "add a post-quantum key and migrate" once hosts accept one (ML-DSA keys can live in the Secure Enclave: `SecureEnclave.MLDSA65`). |
| TLS to our own services (Phase 1–2: registry, approval service) | `URLSession` on macOS 26 with hybrid `X25519MLKEM768`, which Cloudflare's edge supports | ✅ Safe; *(verify)* how to require it in the client. |
| Passkey approvals (Phase 2) | WebAuthn ECDSA P-256 | ⚠️ Signature, so not record-now-decrypt-later; switch when post-quantum passkeys exist. |

Consequences:
- **macOS 26** for Secure Enclave ML-KEM; on macOS 15 the ML-KEM half lives in the data protection Keychain (§15.2).
- No classical-only fallback for anything we encrypt. If the Secure Enclave ML-KEM key can't be created, setup fails with a clear message instead of silently downgrading.
- Commit signatures made today with Ed25519 could in principle be forged once large quantum computers exist. That's a property of Git hosting, not of this app; noted so it isn't mistaken for a gap we could close.

### 5.5 Hardware security keys (YubiKey)

Not in Phase 0. The seams that matter now are the two key-store backends (§4 item 4) and the approver interface. A security key can fill three roles; they're independent and listed in priority order.

**(a) Unlock / recovery recipient (Phase 2, with recovery).** Wrap the age file key with a secret derived from the FIDO2 **`hmac-secret`** extension (YubiKey 5 and most current FIDO2 keys).
- **Why `hmac-secret` and not PIV:** the output is a symmetric secret (HMAC-SHA-256 keyed inside the token), so the stored file stays post-quantum safe (§5.4). PIV-based wrapping (as in `age-plugin-yubikey`) is P-256 / X25519 ECDH, which is classical only and would break the "no classical-only encryption" rule.
- **Stanza:** credential ID (not secret) + random salt; unwrap = ask the token for `hmac-secret(salt)` with PIN + touch → HKDF → ChaCha20-Poly1305. The CTAP2 PIN/UV protocol uses P-256 ECDH, but only over the local USB/NFC link at unwrap time; nothing an attacker records from the file depends on it. *(verify)* whether `age-plugin-fido2-hmac`'s stanza format is worth matching so backups open with stock tools.
- **Uses:** a recovery recipient on a keyring instead of (or alongside) the printed `age1pq1…` key; unlocking the same blobs on another Mac without a device-to-device handshake.
- **OR vs AND.** age stanzas are alternatives: any one recipient unlocks the file. For keys that should need *both* this Mac and the token, add a combined stanza that feeds the Secure Enclave shared secrets and the `hmac-secret` output into one HKDF (same combiner pattern as the hybrid SE stanza). Offered as a per-key "require security key" setting; it can be turned on and, like `exportable: false`, only off again after a fresh check of both factors.

**(b) Hardware-resident SSH keys (Phase 1).** The private key lives on the token; the agent forwards sign requests to it and applies the same policy, routing and audit log on top.

> **Implemented (PIV, 2026-12-09):** `core/src/piv.rs` speaks PIV over PC/SC from the Rust core, so the PIN never crosses into the app. It uses existing P-256 / Ed25519 slot keys (made by `yubikey-agent` or `ykman`); generating keys on the YubiKey isn't done yet. The PIN is typed once at setup, checked on the YubiKey, and stored as the key's *sealed secret* (encrypted to the device key, opened by the normal Touch ID unlock). Each signature runs as select → verify PIN → sign → reset card, so no other process can sign using our PIN check. A refused PIN is never retried: the key is marked `secret_rejected` until the PIN is entered again. Touch-policy slots show a "Touch your YubiKey" panel while waiting. Tested 2026-12-09 on a YubiKey 5 (firmware 5.4.3, P-256 key in 9a, PIN once, touch always, made with `ykman`): slot listing, PIN check and sealing, `ssh-keygen -Y sign` / `-Y verify`, and SSH login through `sshush-dev`. Empty slots answer GET METADATA with `6A88`, not `6A82`. Also tested in the app: adding the slot key (PIN once), Touch ID approval, the touch panel, and `ssh-keygen -Y sign` through the real agent. **Unplugged YubiKey:** its keys stay listed (last) for local signing and for servers they're assigned to; signing shows "Plug in …" (Cancel, 60 s timeout) and continues once it's plugged in. The saved PIN is opened before waiting, while the approval's Touch ID is still fresh (tested: lock → sign → Touch ID → plug in → touch → signed).
- **PIV keys** (what `yubikey-agent` uses, see §15.1). PIN cached per session and touch policy `cached` or `never` fit the per-session model. Key types: ECDSA P-256 / P-384 and RSA; Ed25519 only on YubiKey firmware 5.7+. Accessed through CryptoTokenKit on macOS or PC/SC directly *(verify which works unsandboxed without extra entitlements)*. Most relevant for Cloudflare: folding in the servers that use `yubikey-agent` today gives them the same routing and audit as everything else.
- **FIDO2 `sk-ed25519` / `sk-ecdsa` keys.** Accepted by GitHub and GitLab. A touch on every signature (unless created with `no-touch-required`, which the server must also allow), so this is opt-in for keys that should be strict. Needs a CTAP2 client in the Rust core.
- Both are non-exportable by nature: treated as `exportable: false` keys (§5.3), and the UI says the key can't be backed up, only replaced.

**Backend abstraction (built, with the Secure Enclave as the first backend).** Every stored key is either a *software* key (an OpenSSH key in `<id>.age`, decrypted in the agent to sign) or a *hardware-resident* key described by a `HardwareKey` in its metadata (`core/src/hardware.rs`):
- `kind`: `secure_enclave` today; `piv` and `fido2` next. Also `software_test`, a stand-in device in `softplatform.rs` used by unit tests, `sshush-dev create-hardware` and `scripts/test-with-openssh.sh` (real `ssh` login and `ssh-keygen -Y verify`).
- `handle`: stable, opaque, backend-defined reference (SE: `dataRepresentation`; PIV: serial + slot; FIDO2: credential id + application). `sealed: true` stores it encrypted to the device key, for handles that are capabilities in themselves (§5.3).
- `interaction`: what the device needs, as data: `per_unlock` (once until the keys lock: Touch ID, a PIV PIN) and `per_signature` (enforced by the device each time: SE `.userPresence` ACL, PIV touch policy `always`, FIDO2 touch). Factors are `user_presence`, `pin`, `touch`.
- `device`: label for the UI ("<Mac name>'s Secure Enclave", later "YubiKey 5C (12345678)").

The core never assumes a key type: it builds the public key from the device's native encoding (`public_key_from_device`: SEC1 point for ECDSA P-256/384/521, 32 bytes for Ed25519), asks the platform to sign (`Platform::hardware_sign` with the SSH algorithm, the full message, the prompt reason and an `unlock` flag for "first use since the keys locked"), turns the raw result into SSH wire format (`signature_from_device`: ECDSA `r ‖ s` → `mpint r, mpint s`), and **verifies it against the public key** before answering. `Platform::hardware_available` keeps keys whose device is missing (unplugged YubiKey) out of identity lists and out of `MaxAuthTries`. Policy, approvals, routing and the audit log are unchanged for hardware keys. Over the C ABI these are the `hardware_sign` / `hardware_available` callbacks and `sshush_agent_add_hardware_key` (`core/include/sshush.h`); on the Swift side `HardwareKeys.swift` dispatches on `kind`.

Adding YubiKey PIV is then: a `Piv` kind, a creation/import path that reads the slot's public key and calls `add_hardware`, and a `hardware_sign` / `hardware_available` case (CryptoTokenKit in Swift, or PC/SC in Rust behind the same trait method). Still open for it: RSA keys need the sign request's flags to pick `rsa-sha2-256/512` (`hardware::signature_algorithm` takes them already) and an RSA arm in `signature_from_device`; P-384 needs ssh-key's `p384` feature for the verification step.

**(c) Approver (Phase 1).** A touch on a registered security key approves a pending request when Touch ID isn't available (closed laptop on an external keyboard, or as a second factor for `per-request` keys). Implemented as a FIDO2 assertion over a fresh challenge that binds the request details, so a touch for one request can't approve another. Plugs into the approver interface; doesn't touch the key model.

## 6. Caller identity and context

### 6.1 Signals (macOS)

| Signal | Source | Trust |
|---|---|---|
| Peer audit token | `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` | High (avoids PID reuse races) |
| Peer code signature | `SecCodeCopyGuestWithAttributes` (audit token) → team ID, bundle ID, designated requirement | High, but the peer is usually Apple's `/usr/bin/ssh` |
| Responsible app | `responsibility_get_pid_responsible_for_pid` (private, used by TCC) → code-sign check | Fairly high |
| Process chain | `proc_pidinfo` / `PROC_PIDTBSDINFO` walking `ppid` | Hint (orphans re-parented to launchd; same-user process can arrange its own ancestry) |
| argv / cwd of chain | `KERN_PROCARGS2`, `PROC_PIDVNODEPATHINFO` | Hint (easy to fake) |
| Destination host key, forwarding flag | `session-bind@openssh.com` extension (OpenSSH ≥ 8.9) | High |
| Operation | Auth signature vs SSHSIG; SSHSIG namespace (`git`, `file`, …) | High |
| Environment | VM/container (socket mounted into Docker/Lima/OrbStack shows up as the VM process); forwarded hop chain | Varies |
| Process age, request count | Peer start time (`proc_pidinfo`); requests from this caller in the current session | Hint (a process a few seconds old, or one making many sign requests, is worth a stricter decision or a note in the prompt) |

**Check the caller on every request, not just at connect.** A client can connect, then `exec` into a different program and keep using the same connection. The audit token includes a `pidversion` that changes on exec, so on each sign request the agent checks that the peer's current `pidversion` still matches the token captured at connect. If it doesn't, the request is treated as coming from an unknown caller (weak trust), and the audit log records the mismatch. ssh-agent-guard documents this gap in its Linux design, where identity is read once at `accept`.

### 6.2 Normalized context (what policy sees)

```yaml
request:
  key: gitlab-work
  op: auth | sign
  namespace: git          # for SSHSIG
  destination:
    host_key: SHA256:…    # from session-bind
    known_host: gitlab.com   # resolved via known_hosts, hint
    forwarded: false
    hops: []
caller:
  peer:        { path: /usr/bin/ssh, team: apple, signed: true }
  responsible: { bundle: com.anthropic.claude, team: XXXXXXXX, signed: true }
  chain:       [ssh, git, node, zsh, Claude]
  hints:       { argv: "git push origin main", cwd: "~/src/foo", repo_remote: "gitlab.com/org/foo" }
  trust_level: strong | weak     # derived
```

### 6.3 Trust rule

**Security decisions can only use high-trust signals** (responsible app's code signature, destination host key, operation, key). **Hint signals can only make things stricter or improve prompt text**, never grant access to a key marked sensitive on their own. Reason: any same-user process can fake argv, cwd, environment and (with some effort) its process chain.

## 7. Policy engine

### 7.1 Decisions

`allow` · `allow-for-session` (remember this caller+key+destination until the session ends) · `prompt-local` · `prompt-remote` · `prompt-any` (whichever answers first) · `deny`.

Every decision is audited; `allow` can optionally show a notification. Each audit entry records which rule matched; denials and prompts also record the full rule-by-rule evaluation trace, the caller's process age and its recent request count. The app shows this as "Why was this denied / prompted?" on an entry in the menu bar's recent requests, so a policy can be debugged without a CLI.

### 7.2 Rule shape (sketch)

```yaml
keys:
  gitlab-work:
    unlock: biometric
    session: until-screen-lock
    exportable: false

rules:
  - match: { key: gitlab-work, op: auth, destination.known_host: gitlab.com,
             caller.responsible.team: [APPLE_TERMINAL, ITERM, VSCODE] }
    decision: allow-for-session

  - match: { key: gitlab-work, op: sign, namespace: git }
    decision: allow-for-session

  - match: { caller.chain_contains: [claude, codex, cursor-agent] }   # hint → stricter only
    decision: prompt-any
    prompt: "AI agent {chain} wants to {op} {destination}"

  - match: { destination.forwarded: true }
    decision: prompt-remote

  - match: { caller.environment: [container, vm] }   # socket mounted into Docker/Lima/OrbStack
    decision: prompt-local                           # default; never allow-for-session

  - default: prompt-local
```

Shown as YAML for readability. In practice rules are edited in the app (§4.3) and stored as JSON; most users only touch the per-key Destinations and Approval panes, which generate these rules.

### 7.3 Prompt handling

- **One prompt at a time.** Local prompts are shown one after another, never stacked. The queue is capped (e.g. 8 waiting); requests past the cap are denied at once and logged.
- **Per-caller rate limit.** A caller that keeps triggering prompts (e.g. more than 3 denied or timed-out prompts in a minute) has further requests denied without a prompt for a cool-down period, and the menu bar shows a warning. This blocks prompt flooding meant to get an approval by habit.
- **When a local prompt can't be shown.** Cases: the screen is locked, the Mac is asleep with an external display, or the user is logged in over SSH or Screen Sharing and isn't at the Mac. `prompt-local` then becomes `prompt-remote` if remote approval is set up (Phase 2), otherwise `deny`. It never silently becomes `allow`. An unreachable phone counts as a deny for that request too, so the result is the same with or without Phase 2. (Clavix's phone-approval PR makes the opposite choice, falling back to the desktop dialog; that only works when someone is at the Mac.) Related: Q15.
- **Where approvals can come from.** Only an in-process Touch ID / LocalAuthentication prompt, a security-key touch over a fresh challenge (§5.5), or a remote approval whose passkey assertion the agent verifies itself (§8.1). The app and core are one process (§4.1), so there's no local IPC to spoof. Anything else the agent exposes (the agent socket, the git signing helper, a future relay in §9) can submit requests but never answer them. Pending approvals are held in memory, not in a state directory: ssh-agent-guard notes that a same-user process can read its PIN pipe and expected responses from its state folder.

## 8. Remote approval (Phase 2)

### 8.1 Flow

1. Agent decides `prompt-remote`; builds an approval request: key, operation, destination, caller summary, short **number-match code**, expiry (e.g. 60 s).
2. Agent POSTs to the approval service (authenticated as the device; service-token or device cert behind Cloudflare Access).
3. Service sends a push to the user's phone (APNs/FCM via a companion app, or Web Push to a PWA → *Q8*).
4. User opens the request and approves with a **passkey (WebAuthn)**; the assertion covers the request hash. The Access session ties it to the user's identity.
5. Agent long-polls / WebSocket (Durable Object) for the result, **verifies the WebAuthn assertion locally** against the user's registered passkey public key (so a compromised service can't approve on its own), then proceeds.

### 8.2 Notes

- Mac-side unlock still needed if the key is LOCKED: remote approval can't use the Secure Enclave without local biometrics, unless the device wrapping key is created *without* a biometric ACL and the agent enforces approval itself (→ *Q3*; this is the main trade-off for "approve while away").
- Timeouts: ssh client waits; git over ssh tolerates ~tens of seconds. Need to measure.
- Anti-fatigue: number matching, rate limiting, "deny + lock all keys" button, no approval without context.

## 9. Remote / non-Mac agents (Phase 2+)

Three models; likely support (a) first, then (b) or (c):

**(a) Agent forwarding with policy.** `ssh -A devbox`; requests from the devbox arrive at the Mac agent with `session-bind` showing `forwarded: true` and the hop chain. Policy can require remote/phone approval for forwarded requests. Pros: no keys on remote hosts. Cons: needs a live SSH session from the Mac; doesn't help detached remote AI agents.

**(b) Relay agent.** A small Linux agent on the remote host exposes a local socket; it relays sign requests over an outbound authenticated channel (Cloudflare Tunnel / Access-protected WebSocket) to the user's Mac agent or approval service. Keys stay on the Mac; approvals via phone. Pros: works for detached/background agents. Cons: Mac must be online and holding the key; adds latency.

**(c) Native Linux agent.** Same core; key wrapped by TPM 2.0 (where available), cloud KMS, or no hardware (passphrase-wrapped, weaker). Uses the same policy engine and approval service; caller context from `SO_PEERCRED`, `/proc/<pid>`, cgroups/containers. Pros: independent of the Mac. Cons: per-host keys to enroll (→ certificates help a lot here).

**(d) Certificates (optional add-on only).** An identity-bound CA issues short-lived certs to per-host keys after approval. This makes enrolling many remote agents cheap, but needs server-side CA trust the user may not control (GitHub Enterprise Cloud; GitLab admin or paid group setting; sshd `TrustedUserCAKeys` on servers you run; Cloudflare Access for Infrastructure for servers behind Access). Not part of the default path (§2).

Given the out-of-the-box constraint, **(b) relay** is the most attractive remote model: the remote host uses the same public key the user already uploaded, with no new keys to enroll and no host settings.

## 10. Cloudflare identity integration (Phase 1+)

The first users beyond me are Cloudflare employees, who already have a Cloudflare Access identity, a WARP-enrolled managed Mac, and the internal GitLab. That lets us remove most of the setup and lifecycle pain **without any Git-host settings** (§2 constraint): we only use APIs and identity the user already has. Everything here is optional; the agent works without it.

Items marked *(verify)* are assumptions about internal setup that need checking.

### 10.1 What identity can give us

| Idea | What it gives | Phase | Notes |
|---|---|---|---|
| **One-step onboarding** | Create key → upload public key to internal GitLab as both auth and signing key → write `~/.ssh/config` | 1 | Uses the user's own GitLab API access; no admin settings (§10.2). Biggest win for new hires. |
| **Key registry tied to identity** | Record (Access identity, device, SE wrapping public key, SSH public keys, created/exported dates) | 1 | Small Worker + D1 behind Access. Lets us answer "which keys does this person have, on which devices?" and drive revocation. |
| **Offboarding / lost device** | Revoke keys in the registry; the tool removes them from GitLab via API; agent refuses to unlock keys marked revoked | 1–2 | Agent-side check is a soft control (key is local); removing the key from GitLab is the real control. |
| **Identity check at unlock** | Agent requires a recent valid Access identity (e.g. registry reachable with a valid Access token in the last N days) before unlocking | 1–2 | Optional policy; must have an offline grace period so a flight doesn't lock you out. |
| **Device posture** | Only unlock on a managed, WARP-enrolled device | 2 | Local WARP status is easy to fake; posture is better checked server-side by Access when the agent talks to the registry. |
| **Org default policy** | Ship sensible default rules (e.g. AI agents prompt, forwarded requests prompt) via MDM or the registry | 1 | Ties to Q6. |
| **Holding Access SSH certificates** | Keep `cloudflared` short-lived SSH certificates and their keys inside the agent instead of as files on disk | 2 | *(verify)* how `cloudflared access ssh-gen` stores keys today; if it writes key files, this is a concrete improvement for SSH to internal servers. |
| **Remote approval** | Access identity + passkey to approve on the phone | 2 | §8. |
| **Audit** | Optionally send audit events to an internal log pipeline | 2+ | Privacy review needed (argv/cwd). Q14. |

### 10.2 Onboarding flow (Phase 1 sketch)

1. Install (internal Homebrew tap or MDM self-service *(verify which)*).
2. First launch opens a setup window in the app: create the Secure Enclave wrapping key (Touch ID), then either import an existing `~/.ssh` key or create a new Ed25519 key.
3. Sign in through Access (browser) to register the device and keys in the registry.
4. Upload the public key to internal GitLab as an **auth and signing** key via the GitLab API. *(verify)* how to authenticate: a personal access token the user pastes once, or the Access JWT if GitLab's API accepts it through Access.
5. Set up ssh and git through the Setup pane (§4.3): add the `Include` line, write the destination entries, and configure git commit signing, all previewed with undo.
6. Run a test `ssh -T` against GitLab and a test signed commit to confirm.

### 10.3 Things to check about the internal setup

- *(verify)* How git over SSH reaches internal GitLab: direct, or via `ProxyCommand cloudflared access ssh`. If via `cloudflared`, caller chains will include it, and `session-bind` should still report GitLab's host key (worth testing).
- *(verify)* Whether an internal SSH key registry or a team that owns developer SSH identity already exists. If so, integrate instead of building §10.1's registry.
- *(verify)* Internal policy on SSH key types, key rotation, and commit signing requirements.
- *(verify)* Whether an internal Developer ID / signing identity is available for distributing a macOS app to employees.

## 11. Possible varlock integration (not planned)

- Agent core as a library/daemon varlock can embed or ship.
- Possible overlap: varlock's secret resolution could use the same device wrapping key / approval service for non-SSH secrets (env vars for AI agents, etc.).
- Keep the core free of macOS assumptions to allow this.

## 12. Open questions

Grouped by the phase that needs the answer. Question IDs are stable, so they're not in numeric order. **Bold = blocks Phase 0.**

### Phase 0 (personal, macOS)

- **Q2 Distribution & signing:** Developer ID, notarization, hardened runtime; does a sandboxed app (like Secretive) limit `responsibility_*` / `proc_pidinfo` on other processes? Probably needs to be unsandboxed or a separate helper. For Phase 0, a locally signed build is enough. *Spike.*
- **Q3 Device wrapping key access control.** With no remote approval in Phase 0, a biometric ACL (`.biometryAny` or `.userPresence`) is the natural choice. Remaining question: is it safe to later switch to a no-ACL key + agent-enforced approval (needed for unlock-by-phone), i.e. does a Keychain access group + code signing keep other same-user processes from using our Secure Enclave key? Design the key-creation code so the ACL is a parameter. Note: varlock stores the CryptoKit key's `dataRepresentation` as a file, not in the Keychain, so no access group applies; with no ACL, any same-user process that reads that file can probably use the key (verify). An access-group-protected key would need to live in the Keychain instead. *Spike.* **Partly answered 2026-12-09 for Secure Enclave keys without an ACL:** a separate, unsigned binary of the same user signed with a copied `SecureEnclave.P256.Signing` `dataRepresentation`, no prompt. So a no-ACL key's blob must be treated as a capability; hardware-bound SSH keys seal it (§5.3). (The session key's blob is never written anywhere, so a copy can't be taken from disk.)
- ~~Q5 LAContext behavior~~: moot; later signatures decrypt with the session key, which needs no `LAContext` (§5.2).
- **Q6 Policy config:** mostly settled by §4.3 (edited in the app, stored as MAC-protected JSON, MDM managed preferences for org defaults). Still open: the exact per-key presets, how "AI agent" detection is presented in the UI, and which MAC key scheme to use for the config file.
- **Q7 Is `responsibility_get_pid_responsible_for_pid` OK to depend on?** Private API; stability across macOS releases; fallback = walk the chain to the first non-Apple, signed app bundle.
- Q15 Locked-screen operation: background jobs and AI agents while the screen is locked. Default: session ends on screen lock. Is "keep working while locked" needed for some keys?
- **Q23 Secure Enclave ML-KEM details:** does `SecureEnclave.MLKEM768` accept the same access control (`.biometryAny` / `.userPresence`) and `LAContext` as the P-256 key, so one Touch ID prompt covers both halves? If it doesn't take an ACL, the P-256 half's ACL still gates unwrapping (both are required), which is acceptable. *Spike.*
- Q26 Security keys (§5.5): which roles ship first after Phase 0? Current lean: hardware-resident PIV keys and touch-to-approve in Phase 1 (to absorb `yubikey-agent`), `hmac-secret` recipient with recovery in Phase 2, `sk-*` keys only on demand.
- **Q24 Rust age crate post-quantum support:** which `age` crate version ships the `mlkem768x25519` recipient and the `postquantum` label for custom stanzas? Fallback: implement the recovery stanza ourselves against the age spec, tested against Go age ≥ 1.3.

### Phase 1 (Cloudflare employees)

- Q17 How should onboarding authenticate to the GitLab API to upload keys: personal access token vs Access JWT? (§10.2)
- Q18 Is there an existing internal SSH key registry or owning team? Integrate vs build (§10.3).
- Q19 Distribution channel for employees (internal Homebrew tap, MDM self-service) and signing identity.
- Q14 Audit log: local only, or optionally shipped to an internal pipeline? Privacy implications of logging argv/cwd.
- Q20 Identity check at unlock: is requiring a recent Access identity worth it, and what offline grace period? (§10.1)

### Phase 2+ (deferred, keep seams open)

- Q8 Phone side: native companion app (APNs) vs PWA + Web Push + passkey. Leaning PWA.
- Q9 Approval service hosting & trust: Workers + Durable Objects behind Access; device authentication; local verification of the WebAuthn assertion (§8.1 step 5) so the service can't approve on its own.
- Q12 Remote-agent model priority: (a) forwarding-with-policy, (b) relay, (c) native Linux. Which use case comes first: devboxes, CI, or remote AI agents?
- Q21 Should the agent hold `cloudflared` short-lived SSH certificates for internal servers? (§10.1)

### Resolved

- ~~Q16 Route to internal GitLab~~: direct. `gitlab.cfdata.org` is reached over plain SSH (port 22, IPv6) with no `cloudflared` ProxyCommand; server software is `GitLab-SSHD`. Checked 2026-12-02.
- ~~Q25 Post-quantum key exchange to internal GitLab~~: **not available.** With a client offering `mlkem768x25519-sha256` and `sntrup761x25519-sha512`, `gitlab.cfdata.org` negotiated classical `ecdh-sha2-nistp256` (checked 2026-12-02). GitLab's docs say gitlab-sshd before 18.2.4 lacks post-quantum key exchange. So "post-quantum only" `KexAlgorithms` would break it: the app must allow a per-host classical exception, shown as a warning (§5.4). Worth raising with the internal GitLab owners.
- ~~Q13 Coexistence~~: per-host routing via a top-of-file `Include`, no global agent change by default, signing through a bundled helper set as `gpg.ssh.program`, import-and-rotate for existing keys, add/remove refused on the socket, full undo (§4.4).
- ~~Q4 Blob format~~: `age` v1 files, payload = unencrypted OpenSSH key, metadata kept in the config; custom hybrid (ML-KEM-768 + P-256) Secure Enclave stanza implemented in Rust via the `age` crate's traits, stock post-quantum `mlkem768x25519` for recovery (§5.1, §5.4).
- ~~Q22 Separate app or inside varlock?~~: a distinct app. varlock may get similar features eventually; §4.2 lists what would need reconciling.
- ~~Q1 Core language~~: Rust core (protocol, policy, key format, in-memory keys) + Swift platform layer on macOS, in one process via a static library. Same two languages as varlock's native layer (§4.1).
- ~~Q10 Server-side certificate support~~: certificates need host-side settings (GitHub Enterprise Cloud, GitLab admin or paid group setting), so they're an optional add-on, not part of the default path. See §2, §5.3.
- ~~Q11 Transferable keys~~: the bar is "beat the static key file", so keys are exportable by default, but only by deliberate user action in the UI with a fresh biometric check, encrypted output by default, and an export history. Phase 0 ships import from `~/.ssh` and passphrase-protected OpenSSH export; device-to-device re-wrap and recovery recipients come later (§5.3).

## 13. Proposed spikes before building

For Phase 0:
1. **Secure Enclave access control:** with a biometric ACL, and with no ACL / access-group-only, check whether another same-user binary can use our Secure Enclave keys (Q3).
2. **Caller context collector** prototype: from a socket connection, print audit token → responsible app → chain → argv/cwd, inside and outside the app sandbox (Q2, Q7). Also confirm that a client which connects and then `exec`s is detected by the per-request `pidversion` check (§6.1).
3. **Secure Enclave hybrid unwrap:** create `SecureEnclave.MLKEM768` + P-256 keys with one ACL, round-trip a hybrid age stanza through Rust ↔ Swift, measure the prompt count (Q23, Q24).
4. **`session-bind` parsing:** confirm what macOS's bundled OpenSSH sends, with and without agent forwarding, and through a `cloudflared` ProxyCommand (Q16); check that it arrives before the key-list request (§4.4.4).
5. **Coexistence check:** on a Mac with 1Password's agent configured, confirm the top-of-file `Include` wins for managed hosts and that the signing helper route works with `git commit -S` (§4.4.1–4.4.2).

Later:
6. Remote approval loop latency: fake approval service + PWA passkey, measure end-to-end time against `git push` timeouts (Phase 2).

## 14. Prior art

- Secretive (MIT) — Secure Enclave keys, agent protocol, caller identification.
- macOS 26 `ssh-keychain.dylib` + `sc_auth` — native Secure Enclave keys (`sk-ecdsa`).
- 1Password SSH agent — UX reference (per-app authorization until lock).
- `age` / `age-plugin-se` — multi-recipient envelope format, Secure Enclave recipient.
- age ≥ 1.3 post-quantum recipients (`mlkem768x25519`); CryptoKit `SecureEnclave.MLKEM768` / `MLDSA65` (macOS 26).
- Cloudflare Access short-lived SSH certificates; Access for Infrastructure.
- `pam_ssh_agent_auth` — reusing the agent for sudo on remote hosts.
- ssh-agent-guard (BSD-3, Linux, beta) — policy proxy in front of an existing agent: caller identity from `/proc`, first-match YAML rules, YubiKey touch or PIN to confirm, per-request audit files with a rule trace. Source of the prompt-queue cap, per-request caller check and "why was this decided" ideas (§6.1, §7.1, §7.3).
- guardian-agent (Stanford, unmaintained) — per-command policy for forwarded agents; needs a patched OpenSSH. Earliest serious attempt at forwarded-agent policy (§9a).
- `ssh-add -h` (OpenSSH ≥ 8.9 destination restrictions) and `ssh-agent-filter` — protocol-level host allowlist and key filtering; neither can tell callers apart.

## 15. Milestone 0: using it for my own key

Goal: replace the onboarding key on this Mac with the agent as quickly as possible, with the core security properties in place and the rest deferred.

### 15.1 Current setup on this Mac (checked 2026-12-02)

- **macOS 15.8.3** (Apple silicon), OpenSSH 9.9p2. **No Secure Enclave ML-KEM** (that needs macOS 26), see §15.2.
- Command Line Tools only (Swift 6.1, no Xcode); **no Rust toolchain**.
- `~/.ssh/config` is managed by Cloudflare's setup scripts: a `Match all` block that includes `~/.ssh/cloudflare/config`.
- That file gives `Host *.cfdata.org` the onboarding key `~/.ssh/cloudflare/id_ed25519` (with `UseKeychain yes`, so its passphrase is in the macOS Keychain). **This is the key to import.**
- SSH to Cloudflare servers (`*.ssh.cfdata.org` and the `36*` / `348*` / `349*` hosts) goes through `cloudflared` and a separate **yubikey-agent**. **Leave all of these untouched**: Milestone 0 manages only `gitlab.cfdata.org`.

### 15.2 Post-quantum on macOS 15

Secure Enclave ML-KEM is macOS 26 only. Two options:
- **(a) Upgrade to macOS 26** *(check whether Cloudflare IT allows it yet)*. Then the design works as written.
- **(b) macOS 15 variant:** the ML-KEM-768 half is a software key (Rust `ml-kem`) kept in the **data protection Keychain** (`ThisDeviceOnly`, user-presence ACL). Keychain items are encrypted with symmetric keys held by the Secure Enclave, so this stays post-quantum safe at rest and device-bound; the P-256 half stays in the Secure Enclave. The stanza records which variant it is, and the app re-wraps to Secure Enclave ML-KEM after an upgrade to macOS 26. Needs a signed build with a keychain access group entitlement.

### 15.3 Scope

| In Milestone 0 | Deferred |
|---|---|
| Rust core: agent protocol (list, sign, SSHSIG, `session-bind` parsing), age file with hybrid stanza, per-signature decrypt via session key with zeroize, lock on screen lock/sleep | Rule editor, Activity pane, config tamper check (§4.3.2) |
| Swift app: Secure Enclave and Keychain keys, Touch ID unlock, one "unlocked until screen lock" setting, menu bar with lock state and "Lock all" | Per-app approval rules, AI-agent rules, presets |
| Settings: list keys, import from file, copy public key, export (passphrase OpenSSH) | Create-new-key and rotate flows, Destinations pane |
| Setup: add `Include` above the `Match all` block, `Host gitlab.cfdata.org` entry with `IdentityAgent`, `IdentityFile` (public key) and `IdentitiesOnly`; git signing helper; preview and undo | `includeIf` per-host signing, app-default `SSH_AUTH_SOCK`, other hosts |
| Agent refuses add/remove/lock requests | Destination enforcement by host key |

### 15.4 Steps

1. **Toolchain:** install Xcode and Rust (`rustup`); pick a signing identity (personal Apple Developer team is enough for local use, Q2/Q19).
2. **Prototypes 1, 3, 4** from §13 (Secure Enclave ACLs, hybrid unwrap, `session-bind`), on macOS 15 with option (b) or on 26.
3. **Rust core** with JSON test vectors; test against `ssh-add -l`, `ssh -T`, and `ssh-keygen -Y sign` using a throwaway key.
4. **Swift app** linking the core; Touch ID unlock; menu bar.
5. **Import** `~/.ssh/cloudflare/id_ed25519` (passphrase from the Keychain prompt).
6. **Setup:** write the config changes with preview; verify `ssh -T git@gitlab.cfdata.org` and a signed commit.
7. **Run it for a week** with the old key file kept as a fallback, then rotate: new key in the app, add to GitLab, remove the old key from GitLab and disk.

Check before step 6: whether Cloudflare's setup scripts rewrite `~/.ssh/config` on later runs, which could drop our `Include` line. The app should detect a missing line and offer to restore it.

