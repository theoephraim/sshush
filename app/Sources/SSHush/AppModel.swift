// App state, and the platform side of the core: Touch ID, approvals, events.

import AppKit
import LocalAuthentication
import os
import SwiftUI

struct ActivityItem: Identifiable {
    /// How a request turned out.
    enum Outcome: String, CaseIterable, Identifiable {
        case remembered, asked, denied
        var id: String { rawValue }
        var label: String {
            switch self {
            case .remembered: "Allowed without asking"
            case .asked: "Allowed after asking"
            case .denied: "Denied"
            }
        }
    }

    /// What the key was used for.
    enum Kind: String, CaseIterable, Identifiable {
        case signIn, commitSigning, otherSigning
        var id: String { rawValue }
        var label: String {
            switch self {
            case .signIn: "Sign-ins"
            case .commitSigning: "Commit signing"
            case .otherSigning: "Other signing"
            }
        }
    }

    let id = UUID()
    let date = Date()
    let text: String
    let isDenial: Bool
    /// Who asked, with which key, for what: for filtering.
    var caller: CallerInfo? = nil
    var keyName: String? = nil
    var outcome: Outcome? = nil
    var operation: Operation? = nil
    var destination: Destination? = nil

    var kind: Kind? {
        guard let op = operation else { return nil }
        switch op.kind {
        case "auth": return .signIn
        case "sshsig" where op.namespace == "git": return .commitSigning
        default: return .otherSigning
        }
    }

    /// "github.com", or the server's fingerprint when it isn't a named host.
    var host: String? { destination.map { $0.hostName ?? "server \($0.hostKeyFingerprint.prefix(19))…" } }

    /// "Claude Code (in Claude)", "Terminal", …
    var app: String? { caller?.displayName }

    /// Where it came from, to tell sessions apart: "Claude Code session 53193
    /// · in Claude · dmno-dev/varlock", "Terminal tab 9214", "Claude (the app
    /// itself)".
    var source: String? {
        guard let c = caller else { return nil }
        var parts: [String] = []
        if let ai = c.aiAgent {
            let pid = c.sessionId.flatMap { $0.split(separator: ":").last }.map(String.init)
            parts.append("\(ai) session\(pid.map { " \($0)" } ?? "")")
            if let app = c.appName { parts.append("in \(app)") }
        } else if let sid = c.sessionId, sid.hasPrefix("sid:") {
            parts.append("\(c.appName ?? "Terminal") tab \(sid.dropFirst(4))")
        } else if c.detached {
            parts.append("\(c.chain.last ?? c.appName ?? "background process") (background)")
        } else {
            parts.append(c.appName.map { "\($0) (the app itself)" } ?? "pid \(c.pid)")
        }
        if let repo = c.repo { parts.append(repo.name) }
        if c.unverified != nil { parts.append("unverified") }
        return parts.joined(separator: " · ")
    }
}

extension ApprovalInfo {
    /// Whether this approved session is the one `item` came from: same key,
    /// same session or app, and the same repository if it's limited to one.
    /// (Mirrors `Approved::covers` in the core.)
    func matches(_ item: ActivityItem) -> Bool {
        guard let c = item.caller, let whoKey, item.keyName == keyName else { return false }
        guard (who == .app ? c.trustedAppKey : c.trustedSessionId) == whoKey else { return false }
        guard let repoKey else { return true }
        return c.repo?.key == repoKey
    }
}

/// An approved session that has ended (lock, revoke or time limit). Kept
/// while SSHush runs so its activity can still be looked up.
struct PastSession: Identifiable {
    var approval: ApprovalInfo
    var ended: Date
    /// "locked", "revoked", "expired"
    var reason: String
    var id: UInt64 { approval.id }
}

/// Activity filters. They combine; nil = any.
struct ActivityFilter: Equatable {
    var session: UInt64?
    var key: String?
    var app: String?
    var host: String?
    var outcome: ActivityItem.Outcome?
    var kind: ActivityItem.Kind?

    var isActive: Bool { self != ActivityFilter() }
}

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published private(set) var keys: [KeyInfo] = []
    @Published private(set) var status = AgentStatus(approvedSessions: 0)
    @Published private(set) var isUnlocked = false
    @Published private(set) var activity: [ActivityItem] = []
    /// Remembered approvals that are still active.
    @Published private(set) var approvals: [ApprovalInfo] = []
    @Published private(set) var startupError: String?
    @Published private(set) var deviceRecipient: String?
    @Published private(set) var sshSetup: SSHSetupStatus?
    @Published private(set) var gitSigning = GitSigningState()

    private(set) var agent: CoreAgent?
    private let bridge = PlatformBridge()
    private var observers: [NSObjectProtocol] = []

    nonisolated static let dataDir: URL = FileManager.default
        .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("SSHush", isDirectory: true)

    /// Short, space-free path so it's easy to use in ~/.ssh/config.
    nonisolated static let socketPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".sshush/agent.sock").path


    func start() {
        guard agent == nil else { return }
        LegacyMigration.run()
        do {
            let device = try loadOrCreateDeviceKey(in: Self.dataDir.appendingPathComponent("device"))
            bridge.device = device
            // Public half only (ML-KEM ek ‖ P-256 point). Lets tools encrypt
            // to this Mac, e.g. sshush-dev's --device-pub for testing.
            try? device.publicKey.write(
                to: Self.dataDir.appendingPathComponent("device/public.bin"), options: .atomic)
            bridge.model = self
            let coreAgent = try CoreAgent(
                dataDir: Self.dataDir.appendingPathComponent("store"),
                socketPath: Self.socketPath,
                devicePublicKey: device.publicKey,
                platform: bridge)
            agent = coreAgent
            bridge.onSessionExpired = { [weak coreAgent] in coreAgent?.lockAll() }
            deviceRecipient = CoreAgent.recipient(for: device.publicKey)
            startupError = nil
            linkCLI()
            watchSettingsFile()
            SettingsNotice.setUp()
            refresh()
        } catch {
            startupError = error.localizedDescription
        }
        installLockTriggers()
    }

    // MARK: Main window navigation

    /// The main window's selected pane. Lives here so the menu can open the
    /// window at the right place.
    @Published var pane: Pane = .keys
    /// Filters for the activity log. `filter.session` is also the approved
    /// session selected in the Sessions pane.
    @Published var filter = ActivityFilter()
    /// Sessions that ended while SSHush was running, newest first.
    @Published private(set) var pastSessions: [PastSession] = []
    /// Why the approvals that disappear on the next refresh ended.
    private var endReason: String?
    /// When `approvals` was fetched (their `expiresIn` counts from then).
    private(set) var approvalsFetchedAt = Date()
    private var expiryTimer: Timer?

    /// Has a key, and ssh or git signing uses SSHush.
    var isSetUp: Bool { !keys.isEmpty && (sshEnabled || gitSigning.enabled) }

    /// Where the window opens: Sessions once you're set up, else the next
    /// setup step.
    var defaultPane: Pane { keys.isEmpty ? .keys : isSetUp ? .sessions : .setup }

    /// When an approval ends; nil = when the keys lock.
    func expiry(of approval: ApprovalInfo) -> Date? {
        approval.expiresIn.map { approvalsFetchedAt.addingTimeInterval(TimeInterval($0)) }
    }

    /// A current or past approved session.
    func session(_ id: UInt64?) -> ApprovalInfo? {
        guard let id else { return nil }
        return approvals.first { $0.id == id } ?? pastSessions.first { $0.id == id }?.approval
    }

    /// The activity log with `filter` applied.
    var filteredActivity: [ActivityItem] {
        let f = filter
        guard f.isActive else { return activity }
        let session = session(f.session)
        return activity.filter { item in
            (f.session == nil || session?.matches(item) == true)
                && (f.key == nil || item.keyName == f.key)
                && (f.app == nil || item.app == f.app)
                && (f.host == nil || item.host == f.host)
                && (f.outcome == nil || item.outcome == f.outcome)
                && (f.kind == nil || item.kind == f.kind)
        }
    }

    func refresh() {
        guard let agent else { return }
        keys = (try? agent.keys()) ?? []
        status = (try? agent.status()) ?? status
        let now = Date()
        let fresh = (try? agent.approvals()) ?? []
        // Approvals that disappeared have ended: keep them as past sessions.
        let ended = approvals.filter { old in !fresh.contains { $0.id == old.id } }
        if !ended.isEmpty {
            let reason = endReason
            pastSessions.insert(contentsOf: ended.map { a in
                PastSession(approval: a, ended: now, reason: reason ?? (a.expiresIn != nil ? "expired" : "ended"))
            }, at: 0)
            if pastSessions.count > 200 { pastSessions.removeLast(pastSessions.count - 200) }
        }
        endReason = nil
        approvals = fresh
        approvalsFetchedAt = now
        // Timed approvals end on their own: keep the menu's list current.
        if approvals.contains(where: { $0.expiresIn != nil }) {
            if expiryTimer == nil {
                expiryTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { _ in
                    Task { @MainActor in AppModel.shared.refresh() }
                }
            }
        } else {
            expiryTimer?.invalidate()
            expiryTimer = nil
        }
        isUnlocked = bridge.isUnlocked
        // Reading ~/.ssh/config and running `git config` (several processes)
        // is too slow for the main thread: every tab switch refreshes, and the
        // tab has to switch at once. Fill these in when they're ready; drop
        // results a newer refresh has overtaken.
        configGeneration += 1
        let generation = configGeneration
        let keys = self.keys
        DispatchQueue.global(qos: .userInitiated).async {
            let ssh = try? agent.sshSetupStatus()
            let git = GitSigning.state(keys: keys)
            let proposal = (try? agent.settingsProposal()) ?? SettingsProposal()
            DispatchQueue.main.async {
                guard generation == self.configGeneration else { return }
                self.sshSetup = ssh
                self.gitSigning = git
                self.updateProposal(proposal)
            }
        }
    }

    private var configGeneration = 0

    // MARK: Settings lock

    /// Settings changes take Touch ID; one approval covers changes for this
    /// long, or until the keys lock.
    static let settingsUnlockWindow: TimeInterval = 5 * 60
    @Published private(set) var settingsUnlockedUntil: Date?

    var settingsUnlocked: Bool { settingsUnlockedUntil.map { $0 > Date() } ?? false }

    /// Close the window early: the next change asks for Touch ID again.
    func lockSettings() { settingsUnlockedUntil = nil }

    /// Run a settings change off the main thread, behind Touch ID. The core
    /// has the key sign its new settings (settings.rs), so the same approval
    /// covers unlocking the key for that. Refreshes afterwards; errors are
    /// shown with `failTitle`. `done` runs on the main thread after success.
    /// `alwaysAsk`: Touch ID even inside the unlocked window (approving
    /// changes someone else proposed).
    func changeSettings(_ failTitle: String, reason: String = "change SSHush settings", alwaysAsk: Bool = false,
                        _ body: @escaping (CoreAgent) throws -> Void, done: (() -> Void)? = nil) {
        guard let agent else { return }
        let unlocked = settingsUnlocked && !alwaysAsk
        let bridge = self.bridge
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { () -> Bool in
                if unlocked {
                    try body(agent)
                    return true
                }
                return try bridge.oneTouch(reason: reason) { try body(agent) } != nil
            }
            DispatchQueue.main.async {
                switch outcome {
                case .success(true):
                    if !unlocked && !alwaysAsk { self.settingsUnlockedUntil = Date().addingTimeInterval(Self.settingsUnlockWindow) }
                    self.refresh()
                    done?()
                case .success(false):
                    self.refresh()  // cancelled
                case .failure(let error):
                    self.refresh()
                    self.showError(failTitle, error)
                }
            }
        }
    }

    /// Keys whose settings aren't the ones they signed: unapproved ones
    /// aren't used; edited ones run on their approved settings.
    var keysNeedingReview: [KeyInfo] { keys.filter(\.needsReview) }

    // MARK: Settings file (~/.sshush/settings.json)

    /// Changes waiting in the settings file, proposed by you or an AI agent
    /// (core/src/settingsfile.rs). Only what the user approves takes effect.
    @Published private(set) var proposal = SettingsProposal()
    /// Who last asked for a review (`sshush review`), for the panel.
    @Published private(set) var reviewRequestedBy: String?
    private var notifiedDigest: String?

    static let settingsFile = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".sshush/settings.json")

    private func updateProposal(_ new: SettingsProposal) {
        guard new != proposal else { return }
        proposal = new
        if !new.hasChanges {
            reviewRequestedBy = nil
            SettingsReviewPanel.hide()
            return
        }
        if SettingsReviewPanel.isShown {
            return  // it shows the new changes itself
        }
        // Edited without asking for a review: let the user know once.
        if let digest = new.digest, digest != notifiedDigest {
            notifiedDigest = digest
            SettingsNotice.post(proposal: new)
        }
    }

    /// `sshush review`: show the changes without stealing keyboard focus from
    /// whatever the user is typing in.
    fileprivate func reviewRequested(by caller: CallerInfo?) {
        reviewRequestedBy = caller.map(\.displayName)
        refresh()
        // The proposal arrives with the background refresh; show the panel
        // straight away and let it fill in.
        SettingsReviewPanel.show(model: self, activate: false)
    }

    func reviewProposal() {
        SettingsReviewPanel.show(model: self, activate: true)
    }

    /// The keys sign exactly the changes the user saw. Always Touch ID.
    func approveProposal(_ proposal: SettingsProposal) {
        guard let digest = proposal.digest else { return }
        let names = proposal.changes.map { "“\($0.keyName)”" }.joined(separator: ", ")
        changeSettings("Couldn't approve the changes", reason: "approve the settings changes to \(names)", alwaysAsk: true) { agent in
            try agent.approveSettingsFile(digest: digest)
        } done: {
            SettingsReviewPanel.hide()
        }
    }

    /// Throw the proposed changes away (puts the file back). Takes nothing
    /// away from anyone, so no Touch ID.
    func rejectProposal() {
        guard let agent else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { try agent.rejectSettingsFile() }
            DispatchQueue.main.async {
                SettingsReviewPanel.hide()
                self.refresh()
                if case .failure(let error) = outcome { self.showError("Couldn't reject the changes", error) }
            }
        }
    }

    /// Watch ~/.sshush for edits to the settings file: the folder (editors
    /// that save by replacing the file) and the file itself (ones that write
    /// in place).
    private var folderWatch: DispatchSourceFileSystemObject?
    private var fileWatch: DispatchSourceFileSystemObject?
    private var watchDebounce: DispatchWorkItem?

    private func watchSettingsFile() {
        let folder = Self.settingsFile.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        folderWatch = watch(folder.path, [.write]) { [weak self] in
            self?.rewatchFile()
            self?.settingsFileChanged()
        }
        rewatchFile()
    }

    private func rewatchFile() {
        fileWatch?.cancel()
        fileWatch = watch(Self.settingsFile.path, [.write, .extend, .delete, .rename]) { [weak self] in
            self?.rewatchFile()
            self?.settingsFileChanged()
        }
    }

    private func watch(_ path: String, _ events: DispatchSource.FileSystemEvent, _ handler: @escaping () -> Void) -> DispatchSourceFileSystemObject? {
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return nil }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: events, queue: .main)
        source.setEventHandler(handler: handler)
        source.setCancelHandler { close(fd) }
        source.resume()
        return source
    }

    private func settingsFileChanged() {
        watchDebounce?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.refresh() }
        watchDebounce = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3, execute: work)
    }

    /// `~/.sshush/bin/sshush` → the CLI in this app bundle, so agents can run
    /// it by a fixed path wherever the app lives.
    private func linkCLI() {
        let cli = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sshush")
        guard FileManager.default.isExecutableFile(atPath: cli.path) else { return }
        let bin = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".sshush/bin")
        let link = bin.appendingPathComponent("sshush")
        do {
            try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            var st = stat()
            guard lstat(bin.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid() else {
                NSLog("SSHush: refusing to link CLI in \(bin.path): not a private directory owned by you")
                return
            }
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: bin.path)
            if (try? FileManager.default.destinationOfSymbolicLink(atPath: link.path)) == cli.path { return }
            try? FileManager.default.removeItem(at: link)
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: cli)
        } catch {
            NSLog("SSHush: couldn't link \(link.path): \(error)")
        }
    }

    /// The keys sign their current settings.
    func approveSettings(_ ids: [String], reason: String = "approve key settings") {
        changeSettings("Couldn't approve the settings", reason: reason) { agent in
            for id in ids { try agent.approveSettings(id) }
        }
    }

    /// Back to the last approved settings.
    func restoreSettings(_ key: KeyInfo) {
        changeSettings("Couldn't restore the settings") { try $0.restoreSettings(key.id) }
    }

    func signCommits(with key: KeyInfo) {
        changeSettings("Couldn't set up git commit signing") { agent in
            if !key.policy.allowGitSigning {
                var p = key.policy
                p.allowGitSigning = true
                try agent.updateKey(key.id, policy: p)
            }
            try GitSigning.enable(with: key)
        }
    }

    func stopSigningCommits() {
        changeSettings("Couldn't change your git config") { _ in try GitSigning.disable() }
    }

    var sshEnabled: Bool { sshSetup?.include == .installed }

    /// One click: put SSHush's Include at the top of ~/.ssh/config. From then
    /// on, servers added to keys in the app apply to ssh immediately.
    func enableSSH() {
        changeSettings("Couldn't update your ssh config") { _ = try $0.setSSHSetup(enabled: true) }
    }

    func disableSSH() {
        changeSettings("Couldn't update your ssh config") { _ = try $0.setSSHSetup(enabled: false) }
    }

    func lockAll() {
        settingsUnlockedUntil = nil
        endReason = "locked"
        agent?.lockAll()
        refresh()
    }

    // MARK: Key management (Keys pane)

    func importKey(from url: URL) {
        guard let agent else { return }
        let pem: String
        do { pem = try String(contentsOf: url, encoding: .utf8) } catch {
            return showError("Couldn't read \(url.lastPathComponent)", error)
        }
        let name = url.deletingPathExtension().lastPathComponent
        var passphrase: String? = nil
        while true {
            do {
                try agent.importOpenSSH(pem: pem, passphrase: passphrase, name: name, source: url.path)
                refresh()
                return
            } catch let e as CoreError where e.message.contains("passphrase") {
                guard let p = Prompts.secureText(
                    title: "Passphrase for \(url.lastPathComponent)",
                    message: passphrase == nil ? "This key is protected by a passphrase." : "Wrong passphrase. Try again.",
                    confirm: "Import")
                else { return }
                passphrase = p
            } catch {
                return showError("Couldn't import \(url.lastPathComponent)", error)
            }
        }
    }

    /// Lists SSH keys in 1Password, lets the user pick one, and imports it.
    /// Returns the new key's id. 1Password asks the user to approve each `op`
    /// call, so this awaits rather than blocking the main thread.
    func importFrom1Password() async -> String? {
        guard agent != nil else { return nil }
        let items: [OnePassword.Item]
        do { items = try await OnePassword.listSSHKeys() } catch {
            showError("Couldn't list keys in 1Password", error)
            return nil
        }
        guard !items.isEmpty else {
            Prompts.message(title: "No SSH keys in 1Password",
                            message: "None of the vaults you can access have an SSH Key item.")
            return nil
        }
        guard let i = Prompts.choose(
            title: "Import from 1Password",
            message: "Pick a key. SSHush keeps its own encrypted copy; the original stays in 1Password. Only Ed25519 keys are supported.",
            options: items.map(\.label), confirm: "Import")
        else { return nil }
        let item = items[i]
        do {
            let pem = try await OnePassword.privateKey(item)
            guard let agent else { return nil }
            let info = try agent.importOpenSSH(pem: pem, passphrase: nil, name: item.title, source: item.source)
            refresh()
            return info.id
        } catch {
            showError("Couldn't import \(item.title)", error)
            return nil
        }
    }

    /// Asks for a name and a kind (portable Ed25519 or hardware-bound
    /// Secure Enclave P-256), creates the key, returns its id.
    func generateKey() -> String? {
        guard let agent, let choice = Prompts.newKey() else { return nil }
        let host = ProcessInfo.processInfo.hostName.replacingOccurrences(of: ".local", with: "")
        do {
            let info: KeyInfo
            switch choice.kind {
            case .portable:
                info = try agent.generateKey(name: choice.name, comment: "\(NSUserName())@\(host) (SSHush)")
            case .secureEnclave(let everySignature):
                let (publicKey, ref) = try EnclaveSigningKey.create(everySignature: everySignature)
                info = try agent.addHardwareKey(
                    name: choice.name, comment: "\(NSUserName())@\(host) (SSHush, Secure Enclave)",
                    algorithm: EnclaveSigningKey.algorithm, publicKey: publicKey, hardware: ref)
                // The new key signs its settings, so SSHush will use it.
                approveSettings([info.id], reason: "finish setting up “\(info.name)”")
            }
            refresh()
            return info.id
        } catch {
            showError("Couldn't create the key", error)
            return nil
        }
    }

    /// Use a key that's already on a YubiKey (PIV slot, e.g. made by
    /// yubikey-agent or `ykman piv keys generate`). Asks for the PIN, which
    /// the core checks; it's then either sealed to this Mac or asked again
    /// each session. Returns the new key's id.
    func addYubiKeyKey() -> String? {
        guard let agent else { return nil }
        let cards: [PivCard]
        do { cards = try CoreAgent.pivList() } catch {
            showError("Couldn't read your YubiKey", error)
            return nil
        }
        let id = Self.yubiKeySetup(cards: cards) { name, serial, slot, pin, save in
            try agent.addPivKey(name: name, serial: serial, slot: slot, pin: pin, savePin: save).id
        }
        if let id {
            refresh()
            // The YubiKey signs the key's settings (may want a touch).
            approveSettings([id], reason: "finish setting up the YubiKey key")
        }
        return id
    }

    /// The prompts of "Use a key on a YubiKey", given what's plugged in.
    /// `add` registers the chosen slot (the core checks the PIN) and returns
    /// the key id. Separate from the agent so the debug menu can run it on
    /// sample YubiKeys (`DebugScreens`).
    static func yubiKeySetup(cards: [PivCard],
                             add: (_ name: String, _ serial: UInt32, _ slot: String, _ pin: String?, _ savePin: Bool) throws -> String)
        -> String? {
        guard !cards.isEmpty else {
            Prompts.message(title: "No YubiKey found", message: "Plug in your YubiKey and try again.")
            return nil
        }
        let options = cards.flatMap { card in card.slots.map { (card, $0) } }
        let usable = options.filter { $0.1.sshAlgorithm != nil }
        guard !usable.isEmpty else {
            let kinds = Set(options.map(\.1.algorithmLabel)).sorted().joined(separator: ", ")
            let found = options.isEmpty ? "has no PIV keys" : "has only keys SSHush can't use (\(kinds))"
            Prompts.instructions(
                title: "No usable key on your YubiKey",
                message: "\(cards.map(\.label).joined(separator: ", ")) \(found). SSHush needs a P-256 or Ed25519 key in a PIV slot. You can make one with ykman (brew install ykman), then try again.",
                commands: [
                    ("Make a P-256 key in slot 9a (asks for the PIN once per session, and a touch per signature):",
                     "ykman piv keys generate -a ECCP256 --pin-policy ONCE --touch-policy ALWAYS 9a -"),
                ],
                setup: (
                    title: "New YubiKey? Change its default PIN first",
                    intro: "A new YubiKey uses well-known defaults, so anyone holding it could use its keys. Run these first; each asks for the current value, then the new one.",
                    commands: [
                        ("Change the PIN (6–8 characters; the default is 123456):",
                         "ykman piv access change-pin"),
                        ("Change the PUK, which unblocks a locked PIN (the default is 12345678):",
                         "ykman piv access change-puk"),
                        ("Replace the default management key with a random one, kept on the YubiKey behind your PIN:",
                         "ykman piv access change-management-key --generate --protect"),
                    ]),
                footnote: "This replaces anything already in slot 9a. Keep your PIN and PUK in your password manager: after 3 wrong PINs the YubiKey locks its PIV keys until you use the PUK.",
                icon: "key.radiowaves.forward")
            return nil
        }
        let pick: Int
        if usable.count == 1 {
            pick = 0
        } else {
            guard let i = Prompts.choose(
                title: "Use a key on your YubiKey",
                message: "Pick the PIV slot whose key you want SSHush to use. The key stays on the YubiKey.",
                options: usable.map { card, slot in
                    "\(card.label) · \(slot.slot) \(slot.label) · \(slot.algorithmLabel)\(slot.touchPolicy == "never" ? "" : " · touch")"
                }, confirm: "Continue")
            else { return nil }
            pick = i
        }
        let (card, slot) = usable[pick]
        guard let name = Prompts.text(
            title: "Name this key", message: "A name to recognise it by in SSHush.",
            placeholder: card.label, confirm: "Continue")
        else { return nil }

        let needsTouch = slot.touchPolicy != "never"
        var message = "SSHush checks it on the YubiKey."
        if let left = card.pinRetries { message += " \(left) \(left == 1 ? "try" : "tries") left before the YubiKey locks." }
        message += "\n\nKeep your PIN and PUK in your password manager: SSHush can't show them again, and the YubiKey locks after 3 wrong PINs."
        let note: (Bool) -> String = { save in
            if save {
                return "Sealed to this Mac's Secure Enclave and unlocked with Touch ID, like your other keys."
                    + (needsTouch ? " The YubiKey still needs a touch for each signature."
                                  : " This key doesn't need a touch, so Touch ID would be its only check.")
            }
            return "SSHush asks for it the first time the key is used, and forgets it when the keys lock."
        }
        var savePin = needsTouch
        while true {
            var pin: String? = nil
            if slot.pinPolicy != "never" {
                guard let answer = Prompts.pin(
                    title: "PIN for \(card.label)", message: message, confirm: "Add Key",
                    save: ("Save the PIN on this Mac", savePin), note: note)
                else { return nil }
                pin = answer.pin
                savePin = answer.save
            }
            do {
                return try add(name, card.serial, slot.slot, pin, savePin)
            } catch let e as CoreError where e.message.hasPrefix("wrong PIN") {
                message = e.message.prefix(1).uppercased() + e.message.dropFirst() + "."
            } catch {
                Prompts.message(title: "Couldn't add the YubiKey key", message: error.localizedDescription)
                return nil
            }
        }
    }

    /// Enter a YubiKey key's PIN again (it was changed, or the YubiKey
    /// refused the saved one).
    func updatePin(_ key: KeyInfo) {
        guard let agent else { return }
        if Self.pinUpdate(keyName: key.name, save: { _ = try agent.setHardwareSecret(keyId: key.id, secret: $0) }) {
            refresh()
        }
    }

    /// Turn "Save the PIN on this Mac" on or off for a YubiKey key.
    func setSavePin(_ key: KeyInfo, _ save: Bool) {
        guard let agent else { return }
        if save {
            if Self.pinUpdate(keyName: key.name, firstTime: true,
                              save: { _ = try agent.setHardwareSecret(keyId: key.id, secret: $0) }) {
                refresh()
            }
        } else if Prompts.confirm(
            title: "Stop saving the PIN for “\(key.name)”?",
            message: "SSHush deletes the saved copy and asks for the PIN the first time the key is used after the keys lock. Make sure you have it in your password manager.",
            confirm: "Stop Saving") {
            changeSettings("Couldn't change the PIN setting") { _ = try $0.forgetHardwareSecret(keyId: key.id) }
        }
    }

    /// The prompts of "Update PIN…" (or, with `firstTime`, of turning on
    /// "Save the PIN"). `save` checks and stores it. True if saved.
    static func pinUpdate(keyName: String, firstTime: Bool = false, save: (String) throws -> Void) -> Bool {
        var message = firstTime
            ? "SSHush checks it on the YubiKey (one try), then keeps it sealed to this Mac's Secure Enclave and unlocks it with Touch ID."
            : "SSHush checks it on the YubiKey (one try), then keeps it sealed to this Mac like before."
        while true {
            guard let pin = Prompts.secureText(
                title: firstTime ? "Save the PIN for “\(keyName)”" : "New PIN for “\(keyName)”",
                message: message, confirm: "Save", placeholder: "YubiKey PIN")
            else { return false }
            do {
                try save(pin)
                return true
            } catch let e as CoreError where e.message.hasPrefix("wrong PIN") {
                message = e.message.prefix(1).uppercased() + e.message.dropFirst() + "."
            } catch {
                Prompts.message(title: "Couldn't save the PIN", message: error.localizedDescription)
                return false
            }
        }
    }

    func rename(_ key: KeyInfo, to name: String) {
        changeSettings("Couldn't rename the key") { try $0.updateKey(key.id, name: name) }
    }

    func setPolicy(_ key: KeyInfo, _ policy: KeyPolicy) {
        let addedFirstServer = policy.hosts.count > key.policy.hosts.count
        changeSettings("Couldn't save the key's settings", { try $0.updateKey(key.id, policy: policy) }) {
            self.offerSSHSetup(addedFirstServer: addedFirstServer, policy: policy)
        }
    }

    private func offerSSHSetup(addedFirstServer: Bool, policy: KeyPolicy) {
        if addedFirstServer, !sshEnabled, !askedToEnableSSH {
            askedToEnableSSH = true
            let names = hostSummary(policy.hosts)
            if Prompts.confirm(
                title: "Use SSHush when you ssh to \(names)?",
                message: "SSHush will add one Include line at the top of ~/.ssh/config (the original is backed up). Only servers you assign to keys here are affected; you can undo it in Setup.",
                confirm: "Use SSHush")
            {
                enableSSH()
            }
        }
    }

    private var askedToEnableSSH = false

    func delete(_ key: KeyInfo) {
        guard Prompts.confirm(
            title: "Delete “\(key.name)”?",
            message: key.hardware?.kind == HardwareKeyKind.piv
                ? "SSHush will stop using it and forget the saved PIN. The key itself stays on your YubiKey."
                : key.isHardware
                ? "The key lives only in this Mac's Secure Enclave, so it will be destroyed for good. Servers that use it will need a new key."
                : "SSHush's encrypted copy will be removed. This can't be undone unless you have another copy of the key.",
            confirm: "Delete", destructive: true)
        else { return }
        let wasSigningKey = gitSigning.keyId == key.id
        changeSettings("Couldn't delete the key") { agent in
            if wasSigningKey { try GitSigning.disable() }
            try agent.deleteKey(key.id)
        }
    }

    func export(_ key: KeyInfo) {
        guard key.exportable else { return }  // hardware keys can't leave their device
        guard let agent,
              let pass = Prompts.secureText(
                title: "Export “\(key.name)”",
                message: "The exported file will be protected with this passphrase. Exports are recorded on the key.",
                confirm: "Continue", confirmTwice: true)
        else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = key.name.replacingOccurrences(of: " ", with: "_")
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { try agent.exportOpenSSH(keyId: key.id, passphrase: pass) }
            DispatchQueue.main.async {
                do {
                    let pem = try outcome.get()
                    try writePrivateFile(Data(pem.utf8), to: url)
                } catch {
                    self.showError("Couldn't export the key", error)
                }
                self.refresh()
            }
        }
    }

    // MARK: Moving keys between Macs (transfer.rs)

    /// This Mac's name, shown on the other Mac ("imported from …").
    static var macName: String { Host.current().localizedName ?? "a Mac" }

    /// Encrypt `keys` (and their settings) to another Mac's code. One
    /// Touch ID covers every key that leaves; YubiKey and Secure Enclave keys
    /// only send settings, so with none of the others there's no prompt.
    /// Calls `done` on the main thread with the file's text, or nil
    /// (cancelled, or an error was shown).
    func moveKeys(_ keys: [KeyInfo], to recipient: String, done: @escaping (String?) -> Void) {
        guard let agent else { return done(nil) }
        let ids = keys.map(\.id)
        let leaving = keys.filter(\.exportable).map { "“\($0.name)”" }
        let reason = "send " + ListFormatter.localizedString(byJoining: leaving) + " to another Mac"
        let bridge = self.bridge
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { () -> String? in
                let export = { try agent.exportTransfer(keyIds: ids, recipient: recipient, from: Self.macName) }
                return leaving.isEmpty ? try export() : try bridge.oneTouch(reason: reason, export)
            }
            DispatchQueue.main.async {
                self.refresh()
                switch outcome {
                case .success(let text): done(text)
                case .failure(let error):
                    self.showError("Couldn't move the keys", error)
                    done(nil)
                }
            }
        }
    }

    /// "Import from Another Mac…": shows this Mac's code, then takes a file
    /// or copied text made for it.
    func importFromAnotherMac() {
        guard let code = deviceRecipient else { return }
        let armorHeader = "-----BEGIN AGE ENCRYPTED FILE-----"
        let copied = NSPasteboard.general.string(forType: .string)
            .flatMap { $0.contains(armorHeader) ? $0 : nil }
        let text: String
        switch Prompts.importFromMac(code: code, hasCopiedFile: copied != nil) {
        case .cancel: return
        case .copied: text = copied!
        case .file:
            let panel = NSOpenPanel()
            panel.title = "Choose the file from your other Mac"
            panel.allowsMultipleSelection = false
            NSApp.activate(ignoringOtherApps: true)
            guard panel.runModal() == .OK, let url = panel.url else { return }
            do { text = try String(contentsOf: url, encoding: .utf8) } catch {
                return showError("Couldn't read \(url.lastPathComponent)", error)
            }
        }
        guard let agent else { return }
        // Just the armored block, in case it came with other text around it.
        let footer = "-----END AGE ENCRYPTED FILE-----"
        var file = text
        if let start = text.range(of: armorHeader), let end = text.range(of: footer, range: start.upperBound..<text.endIndex) {
            file = String(text[start.lowerBound..<end.upperBound]) + "\n"
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { try agent.importTransfer(file) }
            DispatchQueue.main.async {
                self.refresh()
                switch outcome {
                case .success(let report): self.finishImport(report)
                case .failure(let error): self.showError("Couldn't import the keys", error)
                }
            }
        }
    }

    private func finishImport(_ report: TransferReport) {
        let lines = report.keys.map { item -> String in
            switch (item.outcome, item.kind) {
            case ("already_here", _):
                return "“\(item.name)”: already on this Mac\(item.existingName.map { $0 == item.name ? "" : " as “\($0)”" } ?? "")."
            case ("needs_new_key", _):
                return "“\(item.name)”: made in the other Mac's Secure Enclave, so it can't move."
            case (_, "piv"):
                return "“\(item.name)”: added. Plug in the YubiKey; SSHush asks for its PIN once a session until you save it in the key's settings."
            default:
                return "“\(item.name)”: added, with its servers and rules."
            }
        }
        Prompts.message(title: "Keys from \(report.from)", message: lines.joined(separator: "\n\n"))

        let templates = report.keys.filter { $0.outcome == "needs_new_key" }
        guard !templates.isEmpty else { return }
        let names = ListFormatter.localizedString(byJoining: templates.map { "“\($0.name)”" })
        guard Prompts.confirm(
            title: templates.count == 1 ? "Create a replacement for \(names)?" : "Create replacements for \(names)?",
            message: "SSHush can make \(templates.count == 1 ? "a new key" : "new keys") in this Mac's Secure Enclave with the same name, servers and rules. Add \(templates.count == 1 ? "its public key" : "their public keys") to those servers before using \(templates.count == 1 ? "it" : "them").",
            confirm: templates.count == 1 ? "Create Key" : "Create Keys")
        else { return }
        let host = ProcessInfo.processInfo.hostName.replacingOccurrences(of: ".local", with: "")
        // Each new key signs its settings (Touch ID once for all of them).
        changeSettings("Couldn't create the replacement keys", reason: "set up \(names)") { agent in
            for t in templates {
                let (publicKey, ref) = try EnclaveSigningKey.create(everySignature: t.everySignature ?? false)
                let info = try agent.addHardwareKey(
                    name: t.name, comment: "\(NSUserName())@\(host) (SSHush, Secure Enclave)",
                    algorithm: EnclaveSigningKey.algorithm, publicKey: publicKey, hardware: ref)
                try agent.updateKey(info.id, policy: t.policy ?? KeyPolicy())
            }
        }
    }

    private func showError(_ title: String, _ error: Error) {
        Prompts.message(title: title, message: error.localizedDescription)
    }

    // MARK: Events from the core

    /// Forget one remembered approval, or all of them (nil). The next request
    /// asks again; unlocked keys stay unlocked.
    func revoke(_ approval: ApprovalInfo?) {
        endReason = "revoked"
        agent?.revokeApproval(approval?.id)
        refresh()
    }

    fileprivate func record(_ event: CoreEvent) {
        let who = event.caller?.displayName ?? "unknown app"
        let item: ActivityItem
        if event.event == "locked" { endReason = "locked" }
        if ["approvals_changed", "signed", "locked"].contains(event.event) { refresh() }
        switch event.event {
        case "signed":
            item = ActivityItem(text: "\(who) used “\(event.keyName ?? "key")” \(describe(event.operation, event.destination))", isDenial: false,
                                caller: event.caller, keyName: event.keyName,
                                outcome: event.prompted == true ? .asked : .remembered,
                                operation: event.operation, destination: event.destination)
        case "denied":
            item = ActivityItem(text: "Denied \(who): \(event.reason ?? "")", isDenial: true,
                                caller: event.caller, keyName: event.keyName, outcome: .denied)
        case "refused":
            item = ActivityItem(text: "Refused \(event.request ?? "request") from \(who)", isDenial: true,
                                caller: event.caller, outcome: .denied)
        case "locked":
            item = ActivityItem(text: "Locked all keys", isDenial: false)
        default:
            return
        }
        activity.insert(item, at: 0)
        if activity.count > 2000 { activity.removeLast(activity.count - 2000) }
        refresh()
    }

    // MARK: Lock on screen lock / sleep / fast user switch

    private func installLockTriggers() {
        guard observers.isEmpty else { return }
        let lock: (Notification) -> Void = { _ in Task { @MainActor in AppModel.shared.lockAll() } }
        let dnc = DistributedNotificationCenter.default()
        observers.append(dnc.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main, using: lock))
        let ws = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append(ws.addObserver(forName: name, object: nil, queue: .main, using: lock))
        }
    }
}

func describe(_ op: Operation?, _ dest: Destination?) -> String {
    let host = dest.map { $0.hostName ?? "a server (\($0.hostKeyFingerprint.prefix(19))…)" }
    switch op?.kind {
    case "auth":
        return "to sign in\(host.map { " to \($0)" } ?? "")\(dest?.forwarded == true ? " (forwarded)" : "")"
    case "sshsig":
        return op?.namespace == "git" ? "to sign a git commit" : "to sign data (\(op?.namespace ?? "?"))"
    default:
        return "to sign something unrecognised\(host.map { " for \($0)" } ?? "")"
    }
}

/// The core calls these on its connection threads. They block that thread
/// (never the main thread) while the user answers.
final class PlatformBridge: CorePlatform {
    var device: DeviceKey?
    weak var model: AppModel?
    /// Invoked synchronously (outside `sessionLock`) when the 12-hour session
    /// cap trips, so the core clears remembered approvals before any new
    /// session key is issued.
    var onSessionExpired: (() -> Void)?

    /// In-memory Secure Enclave session key (see `SessionKey`). Exists from
    /// the first Touch ID unlock until the keys lock, at most `maxSession`.
    private var sessionKey: AnyObject?
    private let sessionLock = NSLock()
    static let maxSession: TimeInterval = 12 * 60 * 60
    /// Set once a key has been unlocked with Touch ID in this session.
    private var unlocked = false
    /// When an unsealed hardware key was unlocked with Touch ID in this
    /// session (sealed ones unlock through `decapsulate`, like software keys).
    private var hardwareUnlockedAt: Date?

    func lock() {
        sessionLock.withLock {
            sessionKey = nil  // the Secure Enclave key is gone; wrapped copies are now unreadable
            unlocked = false
            hardwareUnlockedAt = nil
        }
    }

    /// Call with sessionLock held. Returns true if an unlock existed and just
    /// expired (caller should lock the core's approvals too).
    private func liveHardwareUnlock() -> (alive: Bool, expired: Bool) {
        guard let t = hardwareUnlockedAt else { return (false, false) }
        if Date().timeIntervalSince(t) < Self.maxSession { return (true, false) }
        hardwareUnlockedAt = nil
        return (false, true)
    }

    /// Call with sessionLock held.
    private func liveSession() -> (key: AnyObject?, expired: Bool) {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *), let k = sessionKey as? SessionKey {
            if Date().timeIntervalSince(k.created) < Self.maxSession { return (k, false) }
            sessionKey = nil
            unlocked = false
            return (nil, true)
        }
        #endif
        return (nil, false)
    }

    private func handleSessionExpired() {
        onSessionExpired?()
        DispatchQueue.main.async { [weak self] in self?.model?.lockSettings() }
    }

    var isUnlocked: Bool {
        let (alive, expired): (Bool, Bool) = sessionLock.withLock {
            let s = liveSession()
            let h = liveHardwareUnlock()
            return ((unlocked && s.key != nil) || h.alive, s.expired || h.expired)
        }
        if expired { handleSessionExpired() }
        return alive
    }

    func sessionPublicKey() -> Data? {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            let (existing, expired): (Data?, Bool) = sessionLock.withLock {
                let s = liveSession()
                return ((s.key as? SessionKey)?.publicKey, s.expired)
            }
            if let existing { return existing }
            if expired { handleSessionExpired() }
            return sessionLock.withLock {
                if let k = liveSession().key as? SessionKey { return k.publicKey }
                guard let k = try? SessionKey() else { return nil }
                sessionKey = k
                return k.publicKey
            }
        }
        #endif
        return nil
    }

    func sessionDecapsulate(mlKemCiphertext: Data, p256Point: Data) throws -> (Data, Data) {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            let (key, expired): (SessionKey?, Bool) = sessionLock.withLock {
                let s = liveSession()
                return (s.key as? SessionKey, s.expired)
            }
            if expired { handleSessionExpired() }
            if let k = key {
                return try k.decapsulate(mlKemCiphertext: mlKemCiphertext, p256Point: p256Point)
            }
        }
        #endif
        throw DeviceKeyError.failed("no session key")
    }

    /// Thread-safe one-shot holder so the 3-second cleanup timer can never
    /// invalidate an `LAContext` that `decapsulate` / `hardwareSign` has
    /// already claimed.
    private final class PendingContext {
        private let lock = NSLock()
        private var context: LAContext?
        init(_ context: LAContext) { self.context = context }
        func take() -> LAContext? {
            lock.withLock {
                let c = context
                context = nil
                return c
            }
        }
        func invalidateIfUnused() {
            take()?.invalidate()
        }
    }

    private static let contextKey = "sshush.authenticatedContext"
    private static let batchContextKey = "sshush.batchContext"

    /// Runs `body` (core calls on this thread) with one Touch ID approval
    /// covering every device-key unlock inside it, e.g. exporting several
    /// keys at once. Nil = cancelled. Call off the main thread.
    func oneTouch<T>(reason: String, _ body: () throws -> T) throws -> T? {
        guard Self.userCanAnswer() else { return nil }
        let outcome = ApprovalPrompt.ask(.unlock(reason: reason), needsTouchID: true)
        guard outcome.answer != .deny, let context = outcome.context else { return nil }
        let dict = Thread.current.threadDictionary
        dict[Self.batchContextKey] = context
        defer {
            dict.removeObject(forKey: Self.batchContextKey)
            context.invalidate()
        }
        return try body()
    }

    /// False while the screen is locked or this user's session isn't the one
    /// on the console (fast user switching, login window).
    static func userCanAnswer() -> Bool {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return true }
        if info["CGSSessionScreenIsLocked"] as? Bool == true { return false }
        if info[kCGSessionOnConsoleKey as String] as? Bool == false { return false }
        return true
    }

    func approve(_ request: ApprovalRequest) -> ApprovalAnswer {
        (Thread.current.threadDictionary.object(forKey: Self.contextKey) as? PendingContext)?.invalidateIfUnused()
        Thread.current.threadDictionary.removeObject(forKey: Self.contextKey)
        // Nobody could see or answer a prompt; don't leave one waiting behind
        // the lock screen.
        if !Self.userCanAnswer() { return .unavailable }
        // SSHush's own prompt; approving always takes Touch ID (or the password).
        let outcome = ApprovalPrompt.ask(.approve(request), needsTouchID: true)
        if let context = outcome.context {
            if outcome.answer != .deny {
                // If the key has to be unlocked next (on this same thread), reuse
                // this touch rather than prompting again.
                let pending = PendingContext(context)
                Thread.current.threadDictionary[Self.contextKey] = pending
                // Often it isn't needed (the key is already unlocked). Don't leave
                // an unused authenticated context open; only invalidate if not claimed.
                DispatchQueue.global().asyncAfter(deadline: .now() + 3) { pending.invalidateIfUnused() }
            } else {
                context.invalidate()
            }
        }
        return outcome.answer
    }

    /// The context the approval prompt just authenticated on this thread, or
    /// a fresh Touch ID prompt. Nil = cancelled / nobody can answer.
    private func takeOrAskContext(reason: String) -> LAContext? {
        let dict = Thread.current.threadDictionary
        if let c = dict[Self.batchContextKey] as? LAContext { return c }
        if let pending = dict[Self.contextKey] as? PendingContext {
            dict.removeObject(forKey: Self.contextKey)
            if let c = pending.take() { return c }
        }
        guard Self.userCanAnswer() else { return nil }
        let outcome = ApprovalPrompt.ask(.unlock(reason: reason), needsTouchID: true)
        guard outcome.answer != .deny else { return nil }
        return outcome.context
    }

    /// Hardware key signature. Sealed keys (the default) already had their
    /// Touch ID unlock when the core opened the handle, so this doesn't
    /// prompt. Otherwise Touch ID when the core says it's the first use since
    /// the keys locked (`unlock`), or every time for keys whose Secure Enclave
    /// ACL wants user presence on each signature.
    func hardwareSign(_ request: HardwareSignRequest) throws -> Data {
        let everySignature = request.key.interaction.perSignature.contains("user_presence")
        let needsTouch = request.unlock || everySignature
        var context: LAContext?
        if needsTouch {
            guard let c = takeOrAskContext(reason: request.reason) else { throw HardwareKeyError.cancelled }
            context = c
        } else {
            (Thread.current.threadDictionary.object(forKey: Self.contextKey) as? PendingContext)?.invalidateIfUnused()
            Thread.current.threadDictionary.removeObject(forKey: Self.contextKey)
        }
        // One use, nothing long-lived; a `oneTouch` batch invalidates its own.
        let batch = Thread.current.threadDictionary[Self.batchContextKey] as? LAContext
        defer { if let context, context !== batch { context.invalidate() } }
        let signature = try HardwareKeys.sign(request, context: context)
        if needsTouch {
            sessionLock.withLock { hardwareUnlockedAt = Date() }
            DispatchQueue.main.async { [weak self] in self?.model?.refresh() }
        }
        return signature
    }

    func hardwareAvailable(_ key: HardwareKeyRef) -> Bool { HardwareKeys.isAvailable(key) }

    /// "PIN for YubiKey …" for keys set to "ask each session". Blocks this
    /// connection thread while the prompt is up on the main thread.
    func askSecret(_ request: SecretRequest) -> String? {
        // The approval's Touch ID isn't needed for this (nothing is sealed);
        // don't leave it for a later unlock on this thread.
        (Thread.current.threadDictionary.object(forKey: Self.contextKey) as? PendingContext)?.invalidateIfUnused()
        Thread.current.threadDictionary.removeObject(forKey: Self.contextKey)
        guard Self.userCanAnswer() else { return nil }
        Self.pinPromptQueue.wait()
        defer { Self.pinPromptQueue.signal() }
        let done = DispatchSemaphore(value: 0)
        var pin: String?
        DispatchQueue.main.async {
            pin = Self.askPin(request)
            done.signal()
        }
        done.wait()
        return pin
    }

    /// One PIN prompt at a time.
    private static let pinPromptQueue = DispatchSemaphore(value: 1)

    /// The prompt itself (also shown by the debug menu).
    @MainActor
    static func askPin(_ request: SecretRequest) -> String? {
        let who = request.caller?.displayName ?? "Something"
        var message = "\(who) wants \(describe(request.operation, request.destination)) with “\(request.keyName)”."
        if let cmd = request.caller?.command?.shortCommandLine { message += "\n\(cmd.count > 80 ? String(cmd.prefix(79)) + "…" : cmd)" }
        if let why = request.previousError {
            message += "\n\nThat PIN didn't work: \(why)."
        }
        message += "\n\nSSHush keeps it in memory until the keys lock. You can save it instead in the key's settings."
        return Prompts.pin(title: "PIN for \(request.device)", message: message, confirm: "Continue")?.pin
    }

    /// Device-key decapsulation: the Touch ID unlock. Only happens when there's
    /// no session copy of the key yet (first use after locking, or exports).
    func decapsulate(mlKemCiphertext: Data, p256Point: Data, reason: String) throws -> (Data, Data) {
        guard let device else { throw DeviceKeyError.failed("no device key") }
        guard let context = takeOrAskContext(reason: reason) else { throw DeviceKeyError.cancelled }
        // One use, nothing long-lived; a `oneTouch` batch invalidates its own.
        let batch = Thread.current.threadDictionary[Self.batchContextKey] as? LAContext
        defer { if context !== batch { context.invalidate() } }
        let secrets = try device.decapsulate(mlKemCiphertext: mlKemCiphertext, p256Point: p256Point, context: context)
        sessionLock.withLock { unlocked = true }
        DispatchQueue.main.async { [weak self] in self?.model?.refresh() }
        return secrets
    }

    private let eventLog = Logger(subsystem: "dev.sshush.SSHush", category: "event")

    func notify(_ event: CoreEvent) {
        if event.event == "denied" {
            eventLog.notice("denied key=\(event.keyName ?? "-", privacy: .public) reason=\(event.reason ?? "-", privacy: .public)")
        } else if event.event != "signed" {
            eventLog.info("event \(event.event, privacy: .public) key=\(event.keyName ?? "-", privacy: .public)")
        }
        if event.event == "locked" { lock() }
        switch event.event {
        case "touch_device", "plug_in_device":
            let plugIn = event.event == "plug_in_device"
            DispatchQueue.main.async { [weak self] in
                if plugIn {
                    TouchHint.show(.plugIn, for: event) { self?.model?.agent?.cancelDeviceWait() }
                } else {
                    TouchHint.show(.touch, for: event)
                }
            }
            return
        case "touch_done", "plug_in_done":
            DispatchQueue.main.async { TouchHint.hide() }
            return
        case "review_settings":
            DispatchQueue.main.async { [weak self] in self?.model?.reviewRequested(by: event.caller) }
            return
        default:
            break
        }
        DispatchQueue.main.async { [weak self] in self?.model?.record(event) }
    }

    private let callerLog = Logger(subsystem: "dev.sshush.SSHush", category: "caller")

    func callerInfo(pid: Int32, base: CallerInfo) -> CallerInfo? {
        let info = CodeSigning.enrich(base)
        callerLog.info("""
            caller pid=\(info.pid, privacy: .public) session=\(info.sessionId ?? "none", privacy: .public) \
            ai=\(info.aiAgent ?? "none", privacy: .public) detached=\(info.detached, privacy: .public) \
            unverified=\(info.unverified ?? "no", privacy: .public) \
            chain=\(info.processes.map { "\($0.name)[\($0.pid)]" }.joined(separator: " < "), privacy: .public)
            """)
        return info
    }

}
