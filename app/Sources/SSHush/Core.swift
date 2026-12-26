// Swift wrapper around the Rust core's C ABI (core/include/sshush.h).

import CSSHush
import Darwin
import Foundation

/// Wipe a temporary Swift `Data` buffer containing key material or shared secrets.
private func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { buf in
        if let base = buf.baseAddress, buf.count > 0 {
            _ = memset_s(base, buf.count, 0, buf.count)
        }
    }
}

struct CoreError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// MARK: - Types mirrored from the core (snake_case JSON)

struct AssignedHost: Codable, Hashable, Identifiable {
    var name: String
    var hostKeyFingerprint: String
    var id: String { hostKeyFingerprint + name }
}

struct KeyPolicy: Codable, Equatable {
    var hosts: [AssignedHost] = []
    var allowForwarded = false
    var aiAgentsAskEveryTime = false
    var allowGitSigning = true
}

struct ExportRecord: Codable, Hashable {
    var at: UInt64
    var format: String
    /// "another-mac": the start of the other Mac's code.
    var to: String?
}

struct OutsideEdit: Codable, Equatable {
    var name: String
    var policy: KeyPolicy
}

/// What's waiting in ~/.sshush/settings.json (core: `settingsfile::Proposal`).
struct SettingsProposal: Codable, Equatable {
    var changes: [Change] = []
    /// Mistakes that stop it being reviewed (shown to whoever edited it, by
    /// the CLI; the app only mentions them).
    var errors: [String] = []
    /// Approving needs this: exactly the changes the user saw.
    var digest: String?

    struct Change: Codable, Equatable, Identifiable {
        var id: String
        var keyName: String
        var name: String
        var policy: KeyPolicy
        var lines: [String]
        /// The entry in the file, approved → proposed: "  " same, "- " removed,
        /// "+ " added, "…" skipped.
        var diff: [String] = []
    }

    var hasChanges: Bool { !changes.isEmpty && errors.isEmpty && digest != nil }
}

struct SignedSettings: Codable, Equatable {
    var name: String
    var policy: KeyPolicy
    var signature: String
}

/// What importing a file from another Mac did (`transfer.rs`).
struct TransferReport: Codable {
    var from: String
    var keys: [Item]

    struct Item: Codable {
        var name: String
        /// "software" | "piv" | "secure_enclave"
        var kind: String
        /// "imported" | "already_here" | "needs_new_key"
        var outcome: String
        var keyId: String?
        var existingName: String?
        /// For needs_new_key: the replacement's servers and rules.
        var policy: KeyPolicy?
        var everySignature: Bool?
    }
}

struct KeyInfo: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var algorithm: String
    var fingerprint: String
    var comment: String
    var createdAt: UInt64
    var importedFrom: String?
    var policy: KeyPolicy
    var exports: [ExportRecord]
    var publicKey: String
    var publicKeyPath: String
    var usage: KeyUsage
    /// Set for hardware-resident keys (Secure Enclave, later YubiKey).
    var hardware: HardwareKeyRef?
    /// False for hardware keys: they can never leave their device.
    var exportable: Bool
    /// "approved" | "changed" (edited outside SSHush) | "unapproved"; the
    /// agent only uses approved keys (core/src/settings.rs).
    var settings: String
    /// The last approved name and policy, signed by the key.
    var signed: SignedSettings?
    /// "changed": what the key's file says instead (ignored; `name` and
    /// `policy` are the approved ones).
    var outsideEdit: OutsideEdit?

    var isHardware: Bool { hardware != nil }
    var needsReview: Bool { settings != "approved" }

    struct KeyUsage: Codable, Hashable {
        var lastUsed: UInt64?
        var hosts: [String: UInt64]
        var gitSigning: UInt64?
    }

    static func == (a: KeyInfo, b: KeyInfo) -> Bool {
        a.id == b.id && a.name == b.name && a.policy == b.policy && a.usage == b.usage
            && a.settings == b.settings && a.hardware == b.hardware && a.exports == b.exports
            && a.outsideEdit == b.outsideEdit
    }
    func hash(into h: inout Hasher) { h.combine(id) }
}

/// Where a hardware-resident key lives (core: `hardware::HardwareKey`).
struct HardwareKeyRef: Codable, Hashable {
    /// "secure_enclave" or "piv" (later "fido2").
    var kind: String
    /// Backend-defined reference; for the Secure Enclave, the key's base64
    /// `dataRepresentation`. Empty in listings when `sealed`: the core keeps
    /// it encrypted to the device key and fills it in only to sign.
    var handle: String
    /// The key has a sealed secret (Touch ID to open): the Secure Enclave
    /// blob, or a YubiKey PIN.
    var sealed: Bool = false
    /// The YubiKey refused the saved PIN; SSHush won't use it until it's
    /// entered again.
    var secretRejected: Bool?
    var device: String?
    var interaction: Interaction

    /// Factors: "user_presence" | "pin" | "touch".
    struct Interaction: Codable, Hashable {
        /// Asked on first use after the keys lock, then remembered.
        var perUnlock: [String]
        /// The device asks on every signature.
        var perSignature: [String]
    }
}

/// What the core asks a hardware key to sign (`hardware_sign` in sshush.h).
struct HardwareSignRequest: Codable {
    var keyId: String
    var keyName: String
    var key: HardwareKeyRef
    var algorithm: String
    /// The full message; the device hashes it as `algorithm` says.
    var data: Data
    var reason: String
    /// First use since the keys locked: do the key's per-unlock interaction.
    var unlock: Bool
    /// The decrypted sealed secret; for the Secure Enclave, the key's blob.
    var secret: String?
}

/// What the core asks `askSecret` for (core: `platform::SecretRequest`).
struct SecretRequest: Codable {
    var keyId: String
    var keyName: String
    /// e.g. "YubiKey 5 (12345678)".
    var device: String
    /// "use your SSH key “x” to sign a git commit".
    var reason: String
    /// Why the last PIN didn't work, e.g. "wrong PIN (2 tries left …)".
    var previousError: String?
    var operation: Operation?
    var destination: Destination?
    var forwarded: Bool? = nil
    var caller: CallerInfo?
}

/// A plugged-in YubiKey (core: `piv::CardInfo`).
struct PivCard: Codable {
    var serial: UInt32
    var version: String
    var reader: String
    /// e.g. "YubiKey 5 (12345678)".
    var label: String
    var slots: [PivSlot]
    var pinRetries: UInt8?
}

struct PivSlot: Codable {
    /// e.g. "9a".
    var slot: String
    var label: String
    /// "ecc_p256" | "ecc_p384" | "ed25519" | "rsa" | "other"
    var algorithm: String
    /// Nil if SSHush can't use the key.
    var sshAlgorithm: String?
    var publicKey: String
    var pinPolicy: String   // never | once | always
    var touchPolicy: String // never | always | cached
    var policiesKnown: Bool

    var algorithmLabel: String {
        ["ecc_p256": "P-256", "ecc_p384": "P-384", "ed25519": "Ed25519", "rsa": "RSA"][algorithm] ?? algorithm
    }
}

struct KeyMeta: Codable {
    var id: String
    var name: String
    var policy: KeyPolicy
}

struct AgentStatus: Codable {
    var approvedSessions: Int
}

struct CallerInfo: Codable {
    var pid: Int32
    var sessionId: String?
    var appName: String?
    var bundleId: String?
    var teamId: String?
    var chain: [String]
    var aiAgent: String?
    /// The request came through a VM or container host (Docker Desktop,
    /// OrbStack, …); the real caller is inside it.
    var vm: String?
    var processes: [ProcessEntry]
    var auditToken: [UInt32]?
    /// An ancestor exited and the chain was re-parented to launchd.
    var detached: Bool = false
    /// Why the caller couldn't be verified, if it couldn't.
    var unverified: String?
    /// Identity for "whole app" approvals; the app sets it to the code-signing
    /// requirement of the app process (`appPid`).
    var appKey: String?
    var appPid: Int32?
    var repo: RepoRef?

    /// The session approvals can apply to; none for callers we couldn't pin down.
    /// Never for requests relayed from a VM or container (matches the core).
    var trustedSessionId: String? { detached || unverified != nil || vm != nil ? nil : sessionId }
    /// The app identity "whole app" approvals can use (cryptographic `dr:…` /
    /// `sha256:…` identities only, matching the core; never path-based keys).
    var trustedAppKey: String? {
        guard unverified == nil, vm == nil, let k = appKey,
              k.hasPrefix("dr:") || k.hasPrefix("sha256:")
        else { return nil }
        return k
    }

    var displayName: String {
        if let vm { return "something inside \(vm)" }
        if let ai = aiAgent { return appName.map { "\(ai) (in \($0))" } ?? ai }
        return appName ?? chain.first ?? "pid \(pid)"
    }
}

struct ProcessEntry: Codable, Hashable {
    var pid: Int32
    var name: String
    var path: String?
    var args: [String]
    var cwd: String?
    var bundleId: String?
    var teamId: String?
    var signer: String?
    var uniqueId: UInt64?
    var pidVersion: Int32?
    /// Designated requirement: the code's stable signing identity.
    var requirement: String?

    var commandLine: String {
        args.isEmpty ? name : args.map { $0.contains(" ") ? "'\($0)'" : $0 }.joined(separator: " ")
    }

    /// The command name without its directory (`git`, not
    /// `/opt/homebrew/bin/git`).
    var commandName: String {
        args.first.map { ($0 as NSString).lastPathComponent } ?? name
    }

    /// `commandLine` for display: the program by name, paths under the home
    /// folder as `~/…`.
    var shortCommandLine: String {
        guard !args.isEmpty else { return name }
        return ([commandName] + args.dropFirst().map { arg in
            let a = arg.hasPrefix("/") ? (arg as NSString).abbreviatingWithTildeInPath : arg
            return a.contains(" ") ? "'\(a)'" : a
        }).joined(separator: " ")
    }

    /// Everything after the program name, as in `shortCommandLine`.
    var shortArguments: String {
        let line = shortCommandLine
        return line.count > commandName.count ? String(line.dropFirst(commandName.count + 1)) : ""
    }
}

struct Operation: Codable {
    var kind: String            // "auth" | "sshsig" | "unknown"
    var user: String?
    var namespace: String?
}

struct Destination: Codable {
    var hostKeyFingerprint: String
    var hostName: String?
    var forwarded: Bool
}

struct ApprovalRequest: Codable {
    var keyId: String
    var keyName: String
    var keyFingerprint: String
    /// Nil for a key SSHush holds; else `HardwareKeyKind` ("piv", …).
    var keyHardware: String?
    var keyDevice: String?
    var operation: Operation
    var destination: Destination?
    /// True whenever the connection carries a forwarded `session-bind`, even
    /// if `destination` is nil.
    var forwarded: Bool? = nil
    var caller: CallerInfo
}

struct CoreEvent: Codable {
    // signed | denied | refused | locked | touch_device | touch_done | plug_in_device | plug_in_done
    var event: String
    /// For "touch_device" / "plug_in_device": e.g. "YubiKey 5 (12345678)".
    var device: String?
    var keyName: String?
    var operation: Operation?
    var destination: Destination?
    var caller: CallerInfo?
    var reason: String?
    var request: String?
    /// For "signed": you were asked for this one (vs. remembered or allowed).
    var prompted: Bool?
}

struct SSHSetupStatus: Codable {
    enum Include: String, Codable { case installed, misplaced, notInstalled = "not_installed" }
    var include: Include
    var userConfigPath: String
    var managedPath: String
    var managedContents: String
    var backupPath: String?
}

/// Who a remembered approval covers.
enum ApprovalWho: String, Codable {
    /// This Claude Code session, terminal tab, …
    case session
    /// Everything in the same app.
    case app
}

enum ApprovalAnswer: Equatable {
    case deny
    case once
    /// Remember: who, only this repo?, for how long (nil = until the keys lock).
    case remember(who: ApprovalWho, thisRepo: Bool, seconds: Int?)
    /// No prompt could be shown (screen locked, another user's session active).
    case unavailable

    /// JSON expected by the core (see sshush.h).
    var json: String {
        switch self {
        case .deny: return #"{"answer":"deny"}"#
        case .once: return #"{"answer":"once"}"#
        case .remember(let who, let thisRepo, let seconds):
            return #"{"answer":"remember","who":"\#(who.rawValue)","this_repo":\#(thisRepo),"seconds":\#(seconds.map(String.init) ?? "null")}"#
        case .unavailable: return #"{"answer":"unavailable"}"#
        }
    }
}

/// A remembered approval, as listed by the core.
struct ApprovalInfo: Codable, Identifiable, Equatable {
    var id: UInt64
    var keyId: String
    var keyName: String
    var who: ApprovalWho
    var whoLabel: String
    /// The session id or app key it matches.
    var whoKey: String?
    /// Repository it's limited to; nil = any.
    var repo: String?
    /// That repository's key.
    var repoKey: String?
    /// Seconds left; nil = until the keys lock.
    var expiresIn: UInt64?
    var createdAt: UInt64
    var lastUsedAt: UInt64
    var uses: UInt32
}

/// The git repository a request is for.
struct RepoRef: Codable, Equatable {
    var key: String
    var name: String
    var host: String?
    var branch: String?
    var fromCommand: Bool

    /// "GitHub", "GitLab", … for well-known hosts.
    var service: String? {
        guard let host = host?.lowercased() else { return nil }
        if host.contains("github") { return "GitHub" }
        if host.contains("gitlab") { return "GitLab" }
        if host.contains("bitbucket") { return "Bitbucket" }
        if host.contains("codeberg") { return "Codeberg" }
        return host
    }
}

// MARK: - JSON helpers

private let decoder: JSONDecoder = {
    let d = JSONDecoder()
    d.keyDecodingStrategy = .convertFromSnakeCase
    return d
}()

private let encoder: JSONEncoder = {
    let e = JSONEncoder()
    e.keyEncodingStrategy = .convertToSnakeCase
    return e
}()

private struct CoreResult<T: Decodable>: Decodable {
    let ok: T?
    let error: String?
}

private func take(_ p: UnsafeMutablePointer<CChar>?) -> String? {
    guard let p else { return nil }
    defer { sshush_string_free(p) }
    return String(cString: p)
}

private func result<T: Decodable>(_ p: UnsafeMutablePointer<CChar>?, _: T.Type = T.self) throws -> T {
    guard let s = take(p) else { throw CoreError(message: "no response from the core") }
    let r = try decoder.decode(CoreResult<T>.self, from: Data(s.utf8))
    if let e = r.error { throw CoreError(message: e) }
    guard let ok = r.ok else { throw CoreError(message: "empty response from the core") }
    return ok
}

func decodeJSON<T: Decodable>(_ s: UnsafePointer<CChar>, as _: T.Type) -> T? {
    try? decoder.decode(T.self, from: Data(String(cString: s).utf8))
}

// MARK: - Platform callbacks

/// What the core calls back into. Implemented by `AppModel`.
protocol CorePlatform: AnyObject {
    /// Called on a connection thread; may block. Returns (ml-kem secret, p256 secret).
    func decapsulate(mlKemCiphertext: Data, p256Point: Data, reason: String) throws -> (Data, Data)
    /// Called on a connection thread; may block until the user answers.
    func approve(_ request: ApprovalRequest) -> ApprovalAnswer
    func notify(_ event: CoreEvent)
    /// Optionally enrich the core's process-table lookup. Return nil to keep it.
    func callerInfo(pid: Int32, base: CallerInfo) -> CallerInfo?
    /// The in-memory session key's public key (created if needed), or nil.
    func sessionPublicKey() -> Data?
    /// Decapsulate with the session key; never prompts.
    func sessionDecapsulate(mlKemCiphertext: Data, p256Point: Data) throws -> (Data, Data)
    /// Sign with a hardware-resident key; may block for Touch ID. Returns the
    /// raw signature (ECDSA: r ‖ s).
    func hardwareSign(_ request: HardwareSignRequest) throws -> Data
    /// Whether a hardware key's device is here. Must be quick.
    func hardwareAvailable(_ key: HardwareKeyRef) -> Bool
    /// Ask for a YubiKey key's PIN (keys set to "ask each session"). Called
    /// on a connection thread; blocks for the prompt. Nil = cancelled.
    func askSecret(_ request: SecretRequest) -> String?
}

private func box(_ p: UnsafeMutableRawPointer?) -> CorePlatform {
    Unmanaged<PlatformBox>.fromOpaque(p!).takeUnretainedValue().platform
}

private final class PlatformBox {
    let platform: CorePlatform
    init(_ p: CorePlatform) { platform = p }
}

private func makePlatform(_ boxed: UnsafeMutableRawPointer) -> SshushPlatform {
    SshushPlatform(
        ctx: boxed,
        decapsulate: { ctx, ct, ctLen, pt, ptLen, reason, outPQ, outT in
            guard let ct, let pt, let outPQ, let outT else { return -1 }
            let reasonText = reason.map { String(cString: $0) } ?? "use your SSH key"
            do {
                var (pq, t) = try box(ctx).decapsulate(
                    mlKemCiphertext: Data(bytes: ct, count: ctLen),
                    p256Point: Data(bytes: pt, count: ptLen),
                    reason: reasonText)
                defer { wipe(&pq); wipe(&t) }
                guard pq.count == 32, t.count == 32 else { return -2 }
                pq.copyBytes(to: outPQ, count: 32)
                t.copyBytes(to: outT, count: 32)
                return 0
            } catch {
                NSLog("SSHush: decapsulate failed: \(error.localizedDescription)")
                return -3
            }
        },
        caller_info: { ctx, pid, base in
            guard let base, let info = decodeJSON(base, as: CallerInfo.self),
                  let enriched = box(ctx).callerInfo(pid: pid, base: info),
                  let data = try? encoder.encode(enriched),
                  let json = String(data: data, encoding: .utf8)
            else { return nil }
            return strdup(json)
        },
        approve: { ctx, json in
            guard let json, let req = decodeJSON(json, as: ApprovalRequest.self) else { return nil }
            return strdup(box(ctx).approve(req).json)
        },
        notify: { ctx, json in
            guard let json, let ev = decodeJSON(json, as: CoreEvent.self) else { return }
            box(ctx).notify(ev)
        },
        free_string: { _, s in free(s) },
        session_public_key: { ctx, out, len in
            guard let out, let pk = box(ctx).sessionPublicKey(), pk.count <= len else { return 0 }
            pk.copyBytes(to: out, count: pk.count)
            return pk.count
        },
        session_decapsulate: { ctx, ct, ctLen, pt, ptLen, outPQ, outT in
            guard let ct, let pt, let outPQ, let outT else { return -1 }
            do {
                var (pq, t) = try box(ctx).sessionDecapsulate(
                    mlKemCiphertext: Data(bytes: ct, count: ctLen), p256Point: Data(bytes: pt, count: ptLen))
                defer { wipe(&pq); wipe(&t) }
                guard pq.count == 32, t.count == 32 else { return -2 }
                pq.copyBytes(to: outPQ, count: 32)
                t.copyBytes(to: outT, count: 32)
                return 0
            } catch {
                return -3
            }
        },
        hardware_sign: { ctx, json in
            guard let json, let req = decodeJSON(json, as: HardwareSignRequest.self) else {
                return strdup(HardwareKeyError.failed("unreadable request").json)
            }
            do {
                let sig = try box(ctx).hardwareSign(req)
                return strdup(#"{"signature":"\#(sig.base64EncodedString())"}"#)
            } catch let e as HardwareKeyError {
                return strdup(e.json)
            } catch {
                return strdup(HardwareKeyError.failed(error.localizedDescription).json)
            }
        },
        hardware_available: { ctx, json in
            guard let json, let key = decodeJSON(json, as: HardwareKeyRef.self) else { return false }
            return box(ctx).hardwareAvailable(key)
        },
        ask_secret: { ctx, json in
            guard let json, let req = decodeJSON(json, as: SecretRequest.self),
                  let pin = box(ctx).askSecret(req), !pin.isEmpty
            else { return nil }
            return strdup(pin)  // the core wipes it after reading
        },
        destroy_ctx: { ctx in
            guard let ctx else { return }
            Unmanaged<PlatformBox>.fromOpaque(ctx).release()
        }
    )
}

// MARK: - Agent handle

final class CoreAgent {
    private let handle: OpaquePointer
    let socketPath: String

    init(dataDir: URL, socketPath: String, devicePublicKey: Data, platform: CorePlatform) throws {
        // Ownership of `boxed` transfers to Rust (`FfiPlatform::drop` invokes
        // `destroy_ctx` once the agent and every connection thread have exited,
        // including on startup failure).
        let boxed = Unmanaged.passRetained(PlatformBox(platform))
        var err: UnsafeMutablePointer<CChar>?
        let h = devicePublicKey.withUnsafeBytes { pk in
            sshush_agent_start(dataDir.path, socketPath,
                           pk.bindMemory(to: UInt8.self).baseAddress, pk.count,
                           makePlatform(boxed.toOpaque()), &err)
        }
        guard let h else {
            throw CoreError(message: take(err) ?? "the agent didn't start")
        }
        self.handle = h
        self.socketPath = socketPath
    }

    deinit {
        sshush_agent_stop(handle)
    }

    func lockAll() { sshush_agent_lock_all(handle) }
    func cancelDeviceWait() { sshush_agent_cancel_device_wait(handle) }

    func keys() throws -> [KeyInfo] { try result(sshush_agent_list_keys(handle)) }

    func status() throws -> AgentStatus { try result(sshush_agent_status(handle)) }

    func approvals() throws -> [ApprovalInfo] { try result(sshush_agent_list_approvals(handle)) }

    /// Forget one approval, or all of them (nil).
    @discardableResult
    func revokeApproval(_ id: UInt64?) -> Bool { sshush_agent_revoke_approval(handle, id ?? 0) }

    @discardableResult
    func importOpenSSH(pem: String, passphrase: String?, name: String, source: String?) throws -> KeyInfo {
        try result(sshush_agent_import_openssh(handle, pem, passphrase, name, source))
    }

    func generateKey(name: String, comment: String) throws -> KeyInfo {
        try result(sshush_agent_generate_key(handle, name, comment))
    }

    /// Plugged-in YubiKeys and the keys in their PIV slots (no PIN needed).
    static func pivList() throws -> [PivCard] {
        try result(sshush_piv_list())
    }

    /// Use a key in a YubiKey PIV slot. The core checks `pin` on the YubiKey
    /// (one try) and seals it to this Mac's device key.
    /// `savePin`: keep it sealed to this Mac; false: ask once per session.
    func addPivKey(name: String, serial: UInt32, slot: String, pin: String?, savePin: Bool) throws -> KeyInfo {
        struct Request: Encodable {
            var name: String
            var serial: UInt32
            var slot: String
            var pin: String?
            var savePin: Bool
        }
        let json = String(decoding: try encoder.encode(
            Request(name: name, serial: serial, slot: slot, pin: pin, savePin: savePin)), as: UTF8.self)
        return try result(sshush_agent_add_piv_key(handle, json))
    }

    /// Enter a YubiKey key's PIN again (checked on the YubiKey first).
    func setHardwareSecret(keyId: String, secret: String) throws -> KeyInfo {
        try result(sshush_agent_set_hardware_secret(handle, keyId, secret))
    }

    /// Stop saving a YubiKey key's PIN; it's asked once per session instead.
    func forgetHardwareSecret(keyId: String) throws -> KeyInfo {
        try result(sshush_agent_forget_hardware_secret(handle, keyId))
    }

    /// Register a hardware key the app just created (see `HardwareKeys`).
    func addHardwareKey(name: String, comment: String, algorithm: String, publicKey: Data,
                        hardware: HardwareKeyRef) throws -> KeyInfo {
        struct Request: Encodable {
            var name: String
            var comment: String
            var algorithm: String
            var publicKey: String
            var hardware: HardwareKeyRef
        }
        let req = Request(name: name, comment: comment, algorithm: algorithm,
                          publicKey: publicKey.base64EncodedString(), hardware: hardware)
        let json = String(decoding: try encoder.encode(req), as: UTF8.self)
        return try result(sshush_agent_add_hardware_key(handle, json))
    }

    /// Shows Touch ID.
    func exportOpenSSH(keyId: String, passphrase: String) throws -> String {
        try result(sshush_agent_export_openssh(handle, keyId, passphrase))
    }

    /// Encrypt keys and their settings to another Mac's code. Software keys
    /// need Touch ID (see `PlatformBridge.oneTouch`). Returns armored text.
    func exportTransfer(keyIds: [String], recipient: String, from: String) throws -> String {
        struct Request: Encodable {
            var keyIds: [String]
            var recipient: String
            var from: String
        }
        let json = String(decoding: try encoder.encode(Request(keyIds: keyIds, recipient: recipient, from: from)), as: UTF8.self)
        return try result(sshush_agent_export_transfer(handle, json))
    }

    /// Open a file from another Mac (Touch ID) and add its keys.
    func importTransfer(_ file: String) throws -> TransferReport {
        try result(sshush_agent_import_transfer(handle, file))
    }

    /// The key signs its current settings (Touch ID / PIN / touch).
    func approveSettings(_ id: String) throws { _ = try result(sshush_agent_approve_settings(handle, id), KeyInfo.self) }

    /// Back to the last approved settings after an outside change.
    func restoreSettings(_ id: String) throws { _ = try result(sshush_agent_restore_settings(handle, id), KeyInfo.self) }

    /// What's waiting in the settings file (brings it up to date first).
    func settingsProposal() throws -> SettingsProposal { try result(sshush_agent_settings_proposal(handle)) }

    /// The keys sign the changes the user was shown (may prompt).
    func approveSettingsFile(digest: String) throws { _ = try result(sshush_agent_approve_settings_file(handle, digest), Int.self) }

    func rejectSettingsFile() throws { _ = try result(sshush_agent_reject_settings_file(handle), Bool.self) }

    func deleteKey(_ id: String) throws { _ = try result(sshush_agent_delete_key(handle, id), Bool.self) }

    func updateKey(_ id: String, name: String? = nil, policy: KeyPolicy? = nil) throws {
        let policyJSON = try policy.map { String(decoding: try encoder.encode($0), as: UTF8.self) }
        _ = try result(sshush_agent_update_key(handle, id, name, policyJSON), KeyMeta.self)
    }

    func sshSetupStatus() throws -> SSHSetupStatus { try result(sshush_agent_ssh_setup_status(handle)) }

    @discardableResult
    func setSSHSetup(enabled: Bool) throws -> SSHSetupStatus { try result(sshush_agent_ssh_setup(handle, enabled)) }

    static func recipient(for devicePublicKey: Data) -> String? {
        devicePublicKey.withUnsafeBytes { pk in
            try? result(sshush_device_recipient(pk.bindMemory(to: UInt8.self).baseAddress, pk.count), String.self)
        }
    }
}
