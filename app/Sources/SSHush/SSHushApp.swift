// Menu bar item and the main window (Sessions & Activity, Keys, Setup).

import AppKit
import SwiftUI

@main
struct SSHushApp: App {
    @StateObject private var model = AppModel.shared
    @Environment(\.openWindow) private var openWindow

    init() {
        PromptPreviews.renderIfRequested()
        DispatchQueue.main.async { AppModel.shared.start() }
        // In the Dock and Cmd+Tab only while a normal window is open.
        NotificationCenter.default.addObserver(forName: NSWindow.didBecomeMainNotification, object: nil, queue: .main) { _ in
            if NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
        }
        // SwiftUI doesn't reliably call onDisappear when a Window scene is
        // closed, so watch AppKit directly: once no normal window is left,
        // go back to menu-bar-only (out of the Dock and Cmd+Tab).
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { note in
            let closing = note.object as? NSWindow
            DispatchQueue.main.async {
                let open = NSApp.windows.contains { $0 !== closing && $0.isVisible && $0.canBecomeMain }
                if !open { NSApp.setActivationPolicy(.accessory) }
            }
        }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuContent(model: model)
        } label: {
            Image(systemName: model.startupError != nil || !model.keysNeedingReview.isEmpty || model.proposal.hasChanges ? "exclamationmark.triangle"
                  : model.isUnlocked ? "key.horizontal.fill" : "key.horizontal")
        }

        Window("SSHush", id: "main") {
            MainWindow(model: model)
                .frame(minWidth: 720, minHeight: 460)
        }
        .defaultSize(width: 820, height: 540)
    }
}

/// SwiftUI reuses the closed window, so its onAppear doesn't run again on
/// reopen: switch to a regular app here, every time. Opens at `pane`
/// (default: Sessions once you're set up), pointing out `approval` if given.
@MainActor
func showMainWindow(_ openWindow: OpenWindowAction, pane: Pane? = nil, approval: UInt64? = nil) {
    let model = AppModel.shared
    model.refresh()
    model.filter = ActivityFilter(session: approval)  // all activity unless a session was picked
    model.pane = pane ?? model.defaultPane
    NSApp.setActivationPolicy(.regular)
    openWindow(id: "main")
    NSApp.activate(ignoringOtherApps: true)
    DispatchQueue.main.async {
        NSApp.windows.first { $0.canBecomeMain && $0.isVisible }?.makeKeyAndOrderFront(nil)
    }
}

struct MenuContent: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if let error = model.startupError {
            Text("Not running: \(error)").lineLimit(3)
        } else if model.keys.isEmpty {
            Text("No keys yet")
        } else {
            if model.proposal.hasChanges {
                Button("⚠︎ Settings changes waiting for your approval…") { model.reviewProposal() }
                Divider()
            }
            if !model.keysNeedingReview.isEmpty {
                let n = model.keysNeedingReview.count
                Button("⚠︎ \(n == 1 ? "1 key needs" : "\(n) keys need") its settings reviewed…") {
                    showMainWindow(openWindow, pane: .keys)
                }
                Divider()
            }
            Text(model.isUnlocked ? "Keys unlocked until you lock the screen" : "Keys locked")
            sessions
            Button("Lock All Keys") { model.lockAll() }
                .keyboardShortcut("l")
                .disabled(!model.isUnlocked && model.approvals.isEmpty)
        }
        if !model.activity.isEmpty {
            Divider()
            Section("Recent") {
                ForEach(model.activity.prefix(5)) { item in
                    Button("\(item.date.formatted(date: .omitted, time: .shortened))  \(item.text)") {
                        showMainWindow(openWindow, pane: .sessions)
                    }
                    .lineLimit(1)
                }
            }
        }
        Divider()
        if DebugScreens.enabled {
            DebugMenu()
        }
        Button("Open SSHush…") { showMainWindow(openWindow) }
        .keyboardShortcut(",")
        Button("Quit SSHush") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }

    /// Each approved session is a submenu: what it covers, then Show / Revoke.
    @ViewBuilder
    private var sessions: some View {
        Divider()
        Section(model.approvals.isEmpty ? "No approved sessions" : "Approved sessions (no prompt until they end)") {
            ForEach(model.approvals) { a in
                Menu("\(a.whoText) · “\(a.keyName)”") {
                    Text("Key: \(a.keyName)")
                    Text("Who: \(a.whoText)")
                    Text("Repo: \(a.repo ?? "any repo")")
                    Text("Until: \(untilText(model.expiry(of: a)))")
                    Text(a.uses == 1 ? "Used once" : "Used \(a.uses) times")
                    Divider()
                    Button("Show in SSHush…") { showMainWindow(openWindow, pane: .sessions, approval: a.id) }
                    Button("Revoke") { model.revoke(a) }
                }
            }
            Button("Manage Sessions…") { showMainWindow(openWindow, pane: .sessions) }
        }
    }
}

/// "the keys lock" / "3:45 PM, or the keys lock"
func untilText(_ expiry: Date?) -> String {
    guard let expiry else { return "the keys lock" }
    return "\(expiry.formatted(date: .omitted, time: .shortened)), or the keys lock"
}

extension ApprovalInfo {
    /// "All of Claude" / "Claude Code session" / "Terminal tab"
    var whoText: String { who == .app ? "All of \(whoLabel)" : whoLabel }
}

enum Pane: String, CaseIterable, Identifiable {
    case sessions = "Sessions & Activity", keys = "Keys", setup = "Setup"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .sessions: "lock.open"
        case .keys: "key.horizontal"
        case .setup: "wrench.and.screwdriver"
        }
    }
}

struct MainWindow: View {
    @ObservedObject var model: AppModel
    @ViewState private var selectedKey: KeyInfo.ID?

    var body: some View {
        NavigationSplitView {
            List(selection: $model.pane) {
                ForEach(Pane.allCases) { p in
                    Label(p.rawValue, systemImage: p.icon)
                        .badge(p == .sessions ? model.approvals.count : 0)
                        .tag(p)
                }
            }
            .navigationSplitViewColumnWidth(200)
        } detail: {
            if let error = model.startupError {
                ContentUnavailableView("SSHush isn't running", systemImage: "exclamationmark.triangle",
                                       description: Text(error))
            } else {
                VStack(spacing: 0) {
                    ProposalBanner(model: model)
                    switch model.pane {
                    case .sessions: SessionsPane(model: model)
                    case .keys: KeysPane(model: model, selection: $selectedKey)
                    case .setup: SetupPane(model: model)
                    }
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) { SettingsLockBadge(model: model) }
        }
        .onAppear { model.refresh() }

    }
}

// MARK: - Keys

struct KeysPane: View {
    @ObservedObject var model: AppModel
    @Binding var selection: KeyInfo.ID?
    @ViewState private var moving = false

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                List(model.keys, selection: $selection) { key in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 4) {
                            Text(key.name).font(.headline)
                            if key.needsReview {
                                Image(systemName: key.settings == "changed" ? "exclamationmark.shield.fill" : "checkmark.shield")
                                    .foregroundStyle(key.settings == "changed" ? .red : .orange)
                                    .help(key.settings == "changed" ? "Settings changed outside SSHush" : "Settings need your approval")
                            }
                        }
                        Text(key.policy.hosts.isEmpty ? "Any server" : hostSummary(key.policy.hosts))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .tag(key.id)
                }
                Divider()
                HStack {
                    Menu {
                        Button { newKey() } label: { Label("Create a New Key…", systemImage: "plus") }
                        Divider()
                        Button { importKey() } label: { Label("Import a Key File…", systemImage: "square.and.arrow.down") }
                        Button { importFrom1Password() } label: { Label("Import from 1Password…", systemImage: "lock.rectangle.stack") }
                        Button { addYubiKey() } label: { Label("Use a Key on a YubiKey…", systemImage: "key.radiowaves.forward") }
                        Divider()
                        Button { model.importFromAnotherMac() } label: { Label("Import from Another Mac…", systemImage: "laptopcomputer.and.arrow.down") }
                    } label: {
                        Label("Add Key", systemImage: "plus")
                    }
                    .menuStyle(.button)
                    .fixedSize()
                    .help("Create a key, import one, or use one on a YubiKey")
                    Spacer()
                    let unapproved = model.keys.filter { $0.settings == "unapproved" }
                    if unapproved.count > 1 {
                        Button("Approve All") {
                            model.approveSettings(unapproved.map(\.id), reason: "approve the settings of \(unapproved.count) keys")
                        }
                        .help("Have each key sign its current settings")
                    }
                    Button { moving = true } label: { Image(systemName: "square.and.arrow.up") }
                        .help("Move to Another Mac…")
                        .disabled(model.keys.isEmpty)
                }
                .padding(8)
            }
            .frame(minWidth: 220, idealWidth: 240, maxWidth: 320)

            Group {
                if let key = model.keys.first(where: { $0.id == selection }) {
                    KeyDetail(model: model, key: key).id(key.id)
                } else if model.keys.isEmpty {
                    ContentUnavailableView {
                        Label("No keys yet", systemImage: "key.horizontal")
                    } description: {
                        Text("Create a new SSH key, or import one you already use (for example ~/.ssh/id_ed25519). Keys are kept encrypted to this Mac's Secure Enclave and only unlock with Touch ID, or can be made inside the Secure Enclave so they can never leave this Mac.")
                            .frame(maxWidth: 340)
                    } actions: {
                        VStack(spacing: 8) {
                            Button("Create a New Key…") { newKey() }
                                .buttonStyle(.borderedProminent)
                            Button("Import Existing Key…") { importKey() }
                            Button("Import from 1Password…") { importFrom1Password() }
                            Button("Use a Key on a YubiKey…") { addYubiKey() }
                            Button("Import from Another Mac…") { model.importFromAnotherMac() }
                        }
                    }
                } else {
                    ContentUnavailableView("Select a key", systemImage: "key.horizontal")
                }
            }
            .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
        }
        .sheet(isPresented: $moving) {
            MoveKeysSheet(model: model, preselected: selection.map { [$0] } ?? [])
        }
    }

    private func newKey() {
        if let id = model.generateKey() { selection = id }
    }

    private func addYubiKey() {
        if let id = model.addYubiKeyKey() { selection = id }
    }

    private func importFrom1Password() {
        Task { if let id = await model.importFrom1Password() { selection = id } }
    }

    private func importKey() {
        let panel = NSOpenPanel()
        panel.title = "Import an SSH private key"
        panel.showsHiddenFiles = true
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        panel.allowsMultipleSelection = false
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url {
            model.importKey(from: url)
            selection = model.keys.first(where: { $0.importedFrom == url.path })?.id ?? selection
        }
    }
}

/// Services people commonly add, with where to register an SSH key and where
/// to verify published SSH host key fingerprints out of band.
struct KnownService: Identifiable {
    let label: String
    let host: String
    let keysURL: URL
    let fingerprintsURL: URL?
    let verifyCommand: String?
    var id: String { host }

    static let all: [KnownService] = [
        .init(label: "GitHub", host: "github.com",
              keysURL: URL(string: "https://github.com/settings/ssh/new")!,
              fingerprintsURL: URL(string: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints")!,
              verifyCommand: "curl -s https://api.github.com/meta | jq .ssh_key_fingerprints"),
        .init(label: "Cloudflare GitLab", host: "gitlab.cfdata.org",
              keysURL: URL(string: "https://gitlab.cfdata.org/-/user_settings/ssh_keys")!,
              fingerprintsURL: nil,
              verifyCommand: nil),
        .init(label: "GitLab.com", host: "gitlab.com",
              keysURL: URL(string: "https://gitlab.com/-/user_settings/ssh_keys")!,
              fingerprintsURL: URL(string: "https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints")!,
              verifyCommand: nil),
        .init(label: "Bitbucket", host: "bitbucket.org",
              keysURL: URL(string: "https://bitbucket.org/account/settings/ssh-keys/")!,
              fingerprintsURL: URL(string: "https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/")!,
              verifyCommand: nil),
    ]

    static func find(_ host: String) -> KnownService? { all.first { $0.host == host.lowercased() } }
}

/// "5 minutes ago", or nil for never.
func ago(_ unix: UInt64?) -> String? {
    guard let unix else { return nil }
    let date = Date(timeIntervalSince1970: TimeInterval(unix))
    if Date().timeIntervalSince(date) < 60 { return "just now" }
    return date.formatted(.relative(presentation: .named))
}

func hostSummary(_ hosts: [AssignedHost]) -> String {
    let names = Array(NSOrderedSet(array: hosts.map(\.name))) as! [String]
    return names.count <= 2 ? names.joined(separator: ", ") : "\(names[0]) and \(names.count - 1) more"
}

struct KeyDetail: View {
    @ObservedObject var model: AppModel
    let key: KeyInfo
    @ViewState private var name: String = ""
    /// Sheet target when adding a server: `""` for "Other Server…", or a
    /// prefilled known-service hostname so fingerprints are always reviewed.
    @ViewState private var addHostTarget: AddHostTarget?
    @ViewState private var moving = false
    /// Test results by server name ("git" for the signing test).
    @ViewState private var tests: [String: TestResult] = [:]
    @ViewState private var running: Set<String> = []

    var body: some View {
        Form {
            if key.needsReview {
                SettingsReviewSection(model: model, key: key)
            }
            Section {
                TextField("Name", text: $name)
                    .onSubmit { if name != key.name { model.rename(key, to: name) } }
                LabeledContent("Type", value: key.algorithm)
                LabeledContent("Stored", value: storage)
                if key.hardware?.secretRejected == true {
                    Label("The YubiKey refused the saved PIN, so SSHush has stopped using this key. Enter the PIN again to continue.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
                if let hw = key.hardware, hw.kind == HardwareKeyKind.piv,
                   hw.sealed || hw.interaction.perUnlock.contains("pin") {
                    Toggle(isOn: Binding(get: { hw.sealed }, set: { model.setSavePin(key, $0) })) {
                        Text("Save the PIN on this Mac")
                        Text(hw.sealed
                             ? "Sealed to the Secure Enclave; Touch ID unlocks it."
                             : "Asked the first time the key is used, forgotten when the keys lock.")
                    }
                    if hw.sealed {
                        Button("Update PIN…") { model.updatePin(key) }
                    }
                }
                LabeledContent("Fingerprint") {
                    Text(key.fingerprint).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                }
                LabeledContent("Origin", value: origin)
                LabeledContent("Last used", value: ago(key.usage.lastUsed) ?? "Never")
            }

            Section {
                Text(key.publicKey)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(3)
                HStack {
                    Button("Copy") { copy(key.publicKey) }
                    Spacer()
                    Button("Reveal .pub File") {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: key.publicKeyPath)])
                    }
                    .buttonStyle(.link)
                }
            } header: {
                Text("Public key")
            } footer: {
                Text("To use it with GitHub, GitLab and others, add the service under Servers below.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section {
                if key.policy.hosts.isEmpty {
                    Text("This key can be used with any server.").foregroundStyle(.secondary)
                }
                ForEach(serverGroups, id: \.name) { server in
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(KnownService.find(server.name)?.label ?? server.name)
                            HStack(spacing: 6) {
                                Text(ago(key.usage.hosts[server.name]).map { "Last used \($0)" } ?? "Not used yet")
                                if let service = KnownService.find(server.name) {
                                    Text("·")
                                    Button("Add key to \(service.label)…") { addToAccount(service) }
                                        .buttonStyle(.link)
                                        .help("Copies the public key and opens \(service.label)'s SSH keys page")
                                }
                            }
                            .font(.caption).foregroundStyle(.secondary)
                            DisclosureGroup(server.fingerprints.count == 1 ? "Host key" : "\(server.fingerprints.count) host keys") {
                                VStack(alignment: .leading, spacing: 1) {
                                    if KnownService.find(server.name) != nil {
                                        Text(server.name)
                                    }
                                    ForEach(server.fingerprints, id: \.self) { fp in
                                        Text(fp).font(.caption.monospaced()).textSelection(.enabled)
                                    }
                                }
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .font(.caption)
                            TestResultView(result: tests[server.name])
                        }
                        Spacer()
                        testButton(server.name) { KeyTests.testServer(server.name, key: key) }
                        Button(role: .destructive) {
                            var p = key.policy
                            p.hosts.removeAll { $0.name == server.name }
                            model.setPolicy(key, p)
                        } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless)
                        .help("Remove \(server.name)")
                    }
                }
                Menu("Add Server") {
                    ForEach(KnownService.all.filter { s in !serverGroups.contains { $0.name == s.host } }) { service in
                        Button(service.label) { addHostTarget = AddHostTarget(initialHost: service.host, service: service) }
                    }
                    Divider()
                    Button("Other Server…") { addHostTarget = AddHostTarget(initialHost: "", service: nil) }
                }
                .fixedSize()
            } header: {
                Text("Servers")
            } footer: {
                Text(model.sshEnabled
                     ? "ssh to these servers uses this key automatically, and the key only signs in to them (checked by the server's host key). Git commit signing isn't affected."
                     : "If you add servers, this key only signs in to them (checked by the server's host key). Turn on SSH in Setup so ssh uses SSHush for them automatically.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section {
                if model.gitSigning.keyId == key.id {
                    Label("Signs your git commits and tags", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    HStack {
                        Button("Stop Signing Commits with SSHush") { model.stopSigningCommits() }
                        Spacer()
                        testButton("git") { KeyTests.testSigning(key: key) }
                    }
                    Text(ago(key.usage.gitSigning).map { "Last signed \($0)" } ?? "No commits signed yet")
                        .font(.caption).foregroundStyle(.secondary)
                    TestResultView(result: tests["git"])
                } else {
                    Button("Sign My Git Commits with This Key") { model.signCommits(with: key) }
                    if model.gitSigning.enabled {
                        Text("Another SSHush key signs your commits now; this switches to this one.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Git commit signing")
            } footer: {
                Text("Adds one [include] line to your global git config pointing to ~/.sshush/gitconfig (removing it reverts to your previous git config). Add the public key to GitHub/GitLab as a Signing key so they show “Verified”.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section("Rules") {
                Toggle("Allow git commit signing", isOn: binding(\.allowGitSigning))
                Toggle("Ask every time for AI agents (Claude Code, Codex, …)", isOn: binding(\.aiAgentsAskEveryTime))
                Toggle("Allow use from forwarded agents (ssh -A)", isOn: binding(\.allowForwarded))
            }

            Section {
                HStack {
                    Button("Move to Another Mac…") { moving = true }
                    if key.exportable {
                        Button("Export as File…") { model.export(key) }
                    }
                    Spacer()
                    Button("Delete Key…", role: .destructive) { model.delete(key) }
                }
                if !key.exportable {
                    Text(key.hardware?.kind == HardwareKeyKind.piv
                         ? "This key lives on \(key.hardware?.device ?? "your YubiKey") and can never leave it, so it can't be exported or backed up, only replaced. Add a second key to important servers in case the YubiKey is lost."
                         : "This key was made inside \(key.hardware?.device ?? "a hardware device") and can never leave it, so it can't be exported or backed up, only replaced. Add a second key to important servers in case this Mac is lost or erased.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !key.exports.isEmpty {
                    Text("Exported \(key.exports.count) time\(key.exports.count == 1 ? "" : "s"), most recently \(Date(timeIntervalSince1970: TimeInterval(key.exports.last!.at)).formatted()).")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { name = key.name }
        .sheet(isPresented: $moving) {
            MoveKeysSheet(model: model, preselected: [key.id])
        }
        .sheet(item: $addHostTarget) { target in
            AddHostSheet(initialHost: target.initialHost, service: target.service) { hosts in
                var p = key.policy
                let names = Set(hosts.map(\.name))
                p.hosts.removeAll { names.contains($0.name) }   // re-adding refreshes its host keys
                p.hosts.append(contentsOf: hosts)
                model.setPolicy(key, p)
            }
        }
    }

    /// Runs a test off the main thread (it may wait for Touch ID).
    private func testButton(_ id: String, _ body: @escaping () -> TestResult) -> some View {
        Group {
            if running.contains(id) {
                ProgressView().controlSize(.small)
            } else {
                Button("Test") {
                    running.insert(id)
                    tests[id] = nil
                    DispatchQueue.global(qos: .userInitiated).async {
                        let r = body()
                        DispatchQueue.main.async {
                            tests[id] = r
                            running.remove(id)
                            model.refresh()
                        }
                    }
                }
                .help(id == "git" ? "Make and verify a test signature" : "Sign in to \(id) with this key now")
            }
        }
    }

    /// One row per server; a server usually has several host keys
    /// (Ed25519, ECDSA, RSA), any of which it may prove at sign-in.
    private var serverGroups: [(name: String, fingerprints: [String])] {
        var groups: [(name: String, fingerprints: [String])] = []
        for h in key.policy.hosts {
            if let i = groups.firstIndex(where: { $0.name == h.name }) {
                groups[i].fingerprints.append(h.hostKeyFingerprint)
            } else {
                groups.append((h.name, [h.hostKeyFingerprint]))
            }
        }
        return groups
    }

    private var storage: String {
        guard let hw = key.hardware else { return "Encrypted to this Mac's Secure Enclave (exportable)" }
        if hw.kind == HardwareKeyKind.piv {
            let slot = hw.handle.split(separator: "/").last.map { " slot \($0)" } ?? ""
            var parts = ["On \(hw.device ?? "a YubiKey")\(slot), can't be exported."]
            if hw.sealed { parts.append("PIN saved; Touch ID once until the keys lock.") }
            else if hw.interaction.perUnlock.contains("pin") { parts.append("PIN asked once until the keys lock.") }
            if hw.interaction.perSignature.contains("touch") { parts.append("Touch the YubiKey for every signature.") }
            return parts.joined(separator: " ")
        }
        let device = hw.kind == HardwareKeyKind.secureEnclave ? "In this Mac's Secure Enclave" : "On \(hw.device ?? "a hardware device")"
        let touch = hw.interaction.perSignature.contains("user_presence")
            ? "Touch ID for every signature" : "Touch ID once until the keys lock"
        return "\(device), can't be exported. \(touch)."
    }

    private var origin: String {
        let created = Date(timeIntervalSince1970: TimeInterval(key.createdAt)).formatted(date: .abbreviated, time: .omitted)
        if key.isHardware { return "Created in SSHush, \(created)" }
        if let from = key.importedFrom {
            let place = from.hasPrefix("/") ? (from as NSString).abbreviatingWithTildeInPath : from
            return "Imported from \(place), \(created)"
        }
        return key.exports.isEmpty
            ? "Created in SSHush, \(created). Never exported."
            : "Created in SSHush, \(created)"
    }

    private func addToAccount(_ service: KnownService) {
        copy(key.publicKey)
        NSWorkspace.shared.open(service.keysURL)
    }

    private func binding(_ path: WritableKeyPath<KeyPolicy, Bool>) -> Binding<Bool> {
        Binding(
            get: { key.policy[keyPath: path] },
            set: { var p = key.policy; p[keyPath: path] = $0; model.setPolicy(key, p) })
    }
}

struct TestResultView: View {
    let result: TestResult?

    var body: some View {
        if let result {
            VStack(alignment: .leading, spacing: 2) {
                Label(result.summary, systemImage: icon(result.outcome))
                    .foregroundStyle(color(result.outcome))
                ForEach(result.details, id: \.self) { line in
                    Text(line).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            .font(.caption)
            .padding(.top, 2)
        }
    }

    private func icon(_ o: TestResult.Outcome) -> String {
        switch o {
        case .success: "checkmark.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .failure: "xmark.octagon.fill"
        }
    }

    private func color(_ o: TestResult.Outcome) -> Color {
        switch o {
        case .success: .green
        case .warning: .orange
        case .failure: .red
        }
    }
}

struct AddHostTarget: Identifiable {
    let id = UUID()
    let initialHost: String
    let service: KnownService?
}

/// Looks up a server's host keys (ssh-keyscan), cross-checks them against
/// `~/.ssh/known_hosts`, and shows the fingerprints for confirmation before
/// pinning.
struct AddHostSheet: View {
    var initialHost: String = ""
    var service: KnownService? = nil
    var onAdd: ([AssignedHost]) -> Void
    @Environment(\.dismiss) private var dismiss
    @ViewState private var hostname = ""
    @ViewState private var lookedUpHost = ""
    @ViewState private var found: [AssignedHost] = []
    @ViewState private var knownHostsStatus: KnownHostsMatch? = nil
    @ViewState private var looking = false
    @ViewState private var error: String?

    enum KnownHostsMatch {
        case matches
        case mismatch([String])
        case notPresent
    }

    private var activeService: KnownService? {
        service ?? KnownService.find(hostname.trimmingCharacters(in: .whitespaces))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(activeService.map { "Add \($0.label)" } ?? "Add a server").font(.headline)
            Text("SSHush fetches the server's host keys now and pins them. Verify these fingerprints before adding—later sign-ins are only allowed if the server proves it holds one of them.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                TextField("github.com, or host:port", text: $hostname)
                    .onSubmit(lookUp)
                    .onChange(of: hostname) { _, newValue in
                        if newValue.trimmingCharacters(in: .whitespaces) != lookedUpHost {
                            lookedUpHost = ""
                            looking = false
                            found = []
                            knownHostsStatus = nil
                            error = nil
                        }
                    }
                Button("Look Up", action: lookUp).disabled(hostname.isEmpty || looking)
            }
            if looking { ProgressView().controlSize(.small) }
            if let error { Text(error).foregroundStyle(.red).font(.caption) }
            if !found.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(found) { h in
                        Text(h.hostKeyFingerprint).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))

                if let status = knownHostsStatus {
                    switch status {
                    case .matches:
                        Label("Matches your ~/.ssh/known_hosts.", systemImage: "checkmark.circle.fill")
                            .font(.caption).foregroundStyle(.green)
                    case .mismatch(let existing):
                        VStack(alignment: .leading, spacing: 3) {
                            Label("Does not match your ~/.ssh/known_hosts — verify carefully before pinning!",
                                  systemImage: "exclamationmark.triangle.fill")
                                .font(.caption.weight(.semibold)).foregroundStyle(.red)
                            Text("~/.ssh/known_hosts has: \(existing.joined(separator: ", "))")
                                .font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                    case .notPresent:
                        Label("Not in ~/.ssh/known_hosts yet — verify these fingerprints out of band.",
                              systemImage: "info.circle")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            if let svc = activeService, svc.fingerprintsURL != nil || svc.verifyCommand != nil {
                VStack(alignment: .leading, spacing: 4) {
                    if let url = svc.fingerprintsURL {
                        Link("Compare with \(svc.label)'s published fingerprints ↗", destination: url)
                            .font(.caption)
                    }
                    if let cmd = svc.verifyCommand {
                        HStack(spacing: 6) {
                            Text(cmd).font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                            Button("Copy") { copy(cmd) }.controlSize(.mini)
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Add") { onAdd(found); dismiss() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(found.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 500)
        .onAppear {
            if !initialHost.isEmpty && hostname.isEmpty {
                hostname = initialHost
                lookUp()
            }
        }
    }

    private func lookUp() {
        let input = hostname.trimmingCharacters(in: .whitespaces)
        guard !input.isEmpty else { return }
        lookedUpHost = input
        looking = true; error = nil; found = []; knownHostsStatus = nil
        DispatchQueue.global().async {
            let result = HostKeys.fingerprints(for: input)
            let existing = HostKeys.knownHostsFingerprints(for: input)
            DispatchQueue.main.async {
                guard input == lookedUpHost else { return }
                looking = false
                switch result {
                case .success(let fps):
                    found = fps.map { AssignedHost(name: input, hostKeyFingerprint: $0) }
                    if existing.isEmpty {
                        knownHostsStatus = .notPresent
                    } else if Set(existing).isSubset(of: Set(fps)) {
                        knownHostsStatus = .matches
                    } else {
                        knownHostsStatus = .mismatch(existing)
                    }
                case .failure(let e):
                    error = e.localizedDescription
                }
            }
        }
    }
}

enum HostKeys {
    /// Strict taint check matching `core/src/sshconfig.rs::host_pattern`:
    /// plain hostname (optional `:port` in 1...65535), never leading `-` or `.`,
    /// never whitespace or metacharacters.
    static func parseHostPort(_ input: String) -> (host: String, port: String?)? {
        let trimmed = input.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        let hostPart: String
        let portPart: String?
        if let idx = trimmed.lastIndex(of: ":") {
            let h = String(trimmed[..<idx])
            let p = String(trimmed[trimmed.index(after: idx)...])
            guard !h.contains(":"), !p.isEmpty, p.allSatisfy(\.isASCII), p.allSatisfy(\.isNumber),
                  let n = UInt16(p), n > 0 else { return nil }
            hostPart = h
            portPart = p
        } else {
            hostPart = trimmed
            portPart = nil
        }
        let host = hostPart.lowercased()
        guard !host.isEmpty, host.count <= 253,
              !host.hasPrefix("-"), !host.hasPrefix("."),
              host.unicodeScalars.allSatisfy({ s in
                  (s.value >= 0x30 && s.value <= 0x39)
                      || (s.value >= 0x61 && s.value <= 0x7A)
                      || s == "." || s == "-" || s == "_"
              })
        else { return nil }
        return (host, portPart)
    }

    /// `SHA256:…` fingerprints of a server's host keys.
    static func fingerprints(for input: String) -> Result<[String], Error> {
        guard let (host, port) = parseHostPort(input) else {
            return .failure(CoreError(message: "“\(input)” isn't a valid hostname (use e.g. github.com or host:2222)."))
        }
        var args = ["-T", "5"]
        if let port { args += ["-p", port] }
        args += ["--", host]
        guard let scan = run("/usr/bin/ssh-keyscan", args), !scan.isEmpty else {
            return .failure(CoreError(message: "Couldn't reach \(input) or it sent no host keys."))
        }
        guard let out = run("/usr/bin/ssh-keygen", ["-l", "-E", "sha256", "-f", "-"], input: scan) else {
            return .failure(CoreError(message: "Couldn't read the host keys."))
        }
        let fps = out.split(separator: "\n").compactMap { line in
            line.split(separator: " ").first { $0.hasPrefix("SHA256:") }.map(String.init)
        }
        return fps.isEmpty ? .failure(CoreError(message: "No host keys found.")) : .success(Array(NSOrderedSet(array: fps)) as! [String])
    }

    /// Read-only lookup of existing `SHA256:…` fingerprints for `input` in
    /// `~/.ssh/known_hosts` (returns empty if none).
    static func knownHostsFingerprints(for input: String) -> [String] {
        guard let (host, port) = parseHostPort(input) else { return [] }
        let knownHosts = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/known_hosts")
        guard FileManager.default.isReadableFile(atPath: knownHosts.path) else { return [] }
        let query = (port != nil && port != "22") ? "[\(host)]:\(port!)" : host
        guard let out = run("/usr/bin/ssh-keygen", ["-F", query, "-l", "-E", "sha256", "-f", knownHosts.path]) else {
            return []
        }
        let fps = out.split(separator: "\n").compactMap { line in
            line.split(separator: " ").first { $0.hasPrefix("SHA256:") }.map(String.init)
        }
        return Array(NSOrderedSet(array: fps)) as! [String]
    }

    private static func run(_ path: String, _ args: [String], input: String? = nil) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        let inPipe = Pipe()
        p.standardInput = input == nil ? FileHandle.nullDevice : inPipe
        do { try p.run() } catch { return nil }
        if let input {
            inPipe.fileHandleForWriting.write(Data(input.utf8))
            try? inPipe.fileHandleForWriting.close()
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 ? String(decoding: data, as: UTF8.self) : nil
    }
}

// MARK: - Setup

struct SetupPane: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Form {
            LoginItemSection()

            Section {
                switch model.sshSetup?.include {
                case .installed:
                    Label("ssh uses SSHush for the servers you assign to keys", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Button("Stop Using SSHush with SSH") { model.disableSSH() }
                case .misplaced:
                    Label("SSHush's Include is in ~/.ssh/config but below a Host or Match line, so it doesn't apply everywhere.",
                          systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    Button("Fix It") { model.enableSSH() }
                default:
                    Text("ssh doesn't use SSHush yet.")
                    Button("Use SSHush with SSH") { model.enableSSH() }
                        .buttonStyle(.borderedProminent)
                }
            } header: {
                Text("SSH")
            } footer: {
                Text("Adds one Include line at the top of ~/.ssh/config, pointing to a file SSHush keeps up to date. When you add a server to a key, ssh to that server uses SSHush and offers only that key. Other servers, agents and your existing config aren't changed.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Section {
                if let id = model.gitSigning.keyId, let key = model.keys.first(where: { $0.id == id }) {
                    if model.gitSigning.overridden.isEmpty {
                        Label("Commits and tags are signed with “\(key.name)”", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    } else {
                        Label("Your git config overrides SSHush's \(model.gitSigning.overridden.joined(separator: ", ")). Remove \(model.gitSigning.overridden.count == 1 ? "it" : "them") from your global git config, or move SSHush's [include] below \(model.gitSigning.overridden.count == 1 ? "it" : "them").",
                              systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                    }
                    Button("Stop Signing Commits with SSHush") { model.stopSigningCommits() }
                } else {
                    Text("Not set up. Choose a key in Keys and click “Sign My Git Commits with This Key”.")
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Git commit signing")
            } footer: {
                Text("Adds one [include] line to your global git config, pointing to a file SSHush keeps for this Mac (\((GitSigning.managedConfig.path as NSString).abbreviatingWithTildeInPath)). The line is safe to keep in dotfiles shared with other Macs.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            if let setup = model.sshSetup {
                Section("Generated config (\((setup.managedPath as NSString).abbreviatingWithTildeInPath))") {
                    Text(setup.managedContents.isEmpty ? "(not written yet)" : setup.managedContents)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let backup = setup.backupPath {
                        LabeledContent("Original config saved as", value: (backup as NSString).abbreviatingWithTildeInPath)
                    }
                }
            }

            Section {
                LabeledContent("Agent socket") {
                    Text((AppModel.socketPath as NSString).abbreviatingWithTildeInPath)
                        .font(.system(.body, design: .monospaced)).textSelection(.enabled)
                }
                LabeledContent("This Mac's age recipient") {
                    Text(model.deviceRecipient.map { "\($0.prefix(24))…" } ?? "—")
                        .font(.system(.body, design: .monospaced))
                }
                Button("Copy Recipient") { model.deviceRecipient.map(copy) }
            } header: {
                Text("Details")
            } footer: {
                Text("Post-quantum hybrid (ML-KEM-768 + P-256) key held in the Secure Enclave. Anything encrypted to it with age can only be opened on this Mac, with your approval.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onAppear { model.refresh() }
    }
}

// MARK: - Sessions & Activity

/// What can use keys right now without asking (the unlocked state and each
/// approved session), sessions that have ended, then the activity log with
/// filters. Clicking a session filters the log to it; clicking it again, or
/// "Show All", clears that.
struct SessionsPane: View {
    @ObservedObject var model: AppModel
    @ViewState private var showPast = false

    var body: some View {
        ScrollViewReader { proxy in
            List {
                Section { statusRow }

                Section {
                    if model.approvals.isEmpty {
                        Text("None right now. When you approve a request and choose how long to remember it, the app or session you approved appears here.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    ForEach(model.approvals) { a in
                        sessionRow(a.id) { ApprovalRow(approval: a, model: model, isSelected: model.filter.session == a.id) }
                    }
                } header: {
                    HStack {
                        Text("Approved sessions")
                        Spacer()
                        if !model.approvals.isEmpty {
                            Button("Revoke All") { model.revoke(nil) }
                                .buttonStyle(.link).font(.caption)
                        }
                    }
                } footer: {
                    Text("These can use the key without asking. Click one to see only its activity. Revoking one makes it ask again; the keys stay unlocked. Locking ends all of them.")
                        .font(.caption).foregroundStyle(.secondary)
                }

                if !model.pastSessions.isEmpty {
                    Section {
                        DisclosureGroup(isExpanded: $showPast) {
                            ForEach(model.pastSessions) { p in
                                sessionRow(p.id) { PastSessionRow(past: p, isSelected: model.filter.session == p.id) }
                            }
                        } label: {
                            Text("Previous sessions (\(model.pastSessions.count))")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }

                Section {
                    ActivityFilterBar(model: model)
                    let shown = model.filteredActivity
                    if shown.isEmpty {
                        Text(model.activity.isEmpty ? "Signatures and denials since SSHush started appear here."
                                                    : "Nothing matches these filters.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    ForEach(shown) { ActivityRow(item: $0) }
                } header: {
                    HStack {
                        Text("Activity")
                        Spacer()
                        if model.filter.isActive {
                            Text("\(model.filteredActivity.count) of \(model.activity.count)")
                                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        }
                    }
                } footer: {
                    Text("Since SSHush started. Sessions and activity aren't kept after it quits.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .onAppear {
                model.refresh()
                reveal(model.filter.session, proxy)
            }
            .onChange(of: model.filter.session) { _, id in withAnimation { reveal(id, proxy) } }
        }
    }

    private var statusRow: some View {
        HStack(spacing: 10) {
            Image(systemName: model.isUnlocked ? "lock.open.fill" : "lock.fill")
                .font(.title2).foregroundStyle(model.isUnlocked ? .green : .secondary).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(model.isUnlocked ? "Keys are unlocked" : "Keys are locked").fontWeight(.medium)
                Text(model.isUnlocked
                     ? "Until you lock the screen, sleep or log out (12 hours at most). Each new app or session still asks once."
                     : "The next request asks for Touch ID.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Lock All Keys") { model.lockAll() }
                .disabled(!model.isUnlocked && model.approvals.isEmpty)
        }
        .padding(.vertical, 2)
    }

    /// A clickable session row: selects it as the activity filter, or clears it.
    private func sessionRow<Content: View>(_ id: UInt64, @ViewBuilder _ content: () -> Content) -> some View {
        let isSelected = model.filter.session == id
        return content()
            .id(id)
            .contentShape(Rectangle())
            .onTapGesture { model.filter.session = isSelected ? nil : id }
            .listRowBackground(isSelected ? Color.accentColor.opacity(0.18) : nil)
            .help(isSelected ? "Click to stop filtering by this session" : "Click to show only this session's activity")
    }

    private func reveal(_ id: UInt64?, _ proxy: ScrollViewProxy) {
        guard let id else { return }
        if model.pastSessions.contains(where: { $0.id == id }) { showPast = true }
        proxy.scrollTo(id, anchor: .center)
    }
}

/// "All activity" by default; a Filter menu adds filters, shown as chips you
/// can remove one by one, or all at once with Show All.
struct ActivityFilterBar: View {
    @ObservedObject var model: AppModel

    var body: some View {
        HStack(spacing: 6) {
            Picker("Key", selection: $model.filter.key) {
                Text("All keys").tag(String?.none)
                ForEach(keyNames, id: \.self) { Text($0).tag(Optional($0)) }
            }
            .pickerStyle(.menu)
            .fixedSize()

            Menu {
                Picker("Session", selection: $model.filter.session) {
                    Text("Any session").tag(UInt64?.none)
                    if !model.approvals.isEmpty {
                        Section("Approved now") {
                            ForEach(model.approvals) { Text(sessionTitle($0)).tag(Optional($0.id)) }
                        }
                    }
                    if !model.pastSessions.isEmpty {
                        Section("Ended") {
                            ForEach(model.pastSessions) { Text("\(sessionTitle($0.approval)) (\($0.reason))").tag(Optional($0.id)) }
                        }
                    }
                }
                choice("App", "Any app", $model.filter.app, Self.unique(model.activity.compactMap(\.app)))
                choice("Server", "Any server", $model.filter.host, Self.unique(model.activity.compactMap(\.host)))
                Picker("Outcome", selection: $model.filter.outcome) {
                    Text("Any outcome").tag(ActivityItem.Outcome?.none)
                    ForEach(ActivityItem.Outcome.allCases) { Text($0.label).tag(Optional($0)) }
                }
                Picker("Type", selection: $model.filter.kind) {
                    Text("Any type").tag(ActivityItem.Kind?.none)
                    ForEach(ActivityItem.Kind.allCases) { Text($0.label).tag(Optional($0)) }
                }
            } label: {
                Label("More Filters", systemImage: "line.3.horizontal.decrease.circle")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    if !model.filter.isActive {
                        Text("Showing all activity").font(.callout).foregroundStyle(.secondary)
                    }
                    if let id = model.filter.session {
                        chip(model.session(id).map(sessionTitle) ?? "Session") { model.filter.session = nil }
                    }
                    if let v = model.filter.app { chip(v) { model.filter.app = nil } }
                    if let v = model.filter.host { chip(v) { model.filter.host = nil } }
                    if let v = model.filter.outcome { chip(v.label) { model.filter.outcome = nil } }
                    if let v = model.filter.kind { chip(v.label) { model.filter.kind = nil } }
                }
            }

            if model.filter.isActive {
                Button("Show All") { model.filter = ActivityFilter() }
                    .buttonStyle(.link)
            }
        }
        .padding(.vertical, 2)
    }

    /// Keys you have, plus any seen in the log (e.g. since deleted).
    private var keyNames: [String] {
        Self.unique(model.keys.map(\.name) + model.activity.compactMap(\.keyName))
    }

    private func sessionTitle(_ a: ApprovalInfo) -> String {
        "\(a.whoText)\(a.repo.map { " · \($0)" } ?? "") · “\(a.keyName)”"
    }

    private func choice(_ title: String, _ any: String, _ selection: Binding<String?>, _ options: [String]) -> some View {
        Picker(title, selection: selection) {
            Text(any).tag(String?.none)
            ForEach(options, id: \.self) { Text($0).tag(Optional($0)) }
        }
        .disabled(options.isEmpty)
    }

    private func chip(_ text: String, remove: @escaping () -> Void) -> some View {
        HStack(spacing: 3) {
            Text(text).lineLimit(1)
            Button(action: remove) { Image(systemName: "xmark.circle.fill") }
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help("Remove this filter")
        }
        .font(.caption)
        .padding(.horizontal, 7).padding(.vertical, 3)
        .background(Capsule().fill(Color.accentColor.opacity(0.15)))
    }

    static func unique(_ values: [String]) -> [String] {
        var seen = Set<String>()
        return values.filter { seen.insert($0).inserted }.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }
}

struct ActivityRow: View {
    let item: ActivityItem

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(item.date.formatted(date: .omitted, time: .standard))
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            Image(systemName: icon.0).foregroundStyle(icon.1)
                .help(item.outcome?.label ?? "")
            VStack(alignment: .leading, spacing: 1) {
                Text(item.text)
                if let source = item.source {
                    Text(source).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
        }
    }

    private var icon: (String, Color) {
        switch item.outcome {
        case .remembered: ("checkmark.seal", .green)
        case .asked: ("hand.thumbsup", .blue)
        case .denied: ("xmark.octagon", .red)
        case nil: ("lock", .secondary)
        }
    }
}

/// "Claude Code session · org/repo — “CF work laptop” · locked at 3:12 PM · used 4 times"
struct PastSessionRow: View {
    let past: PastSession
    var isSelected = false

    var body: some View {
        let a = past.approval
        HStack(spacing: 10) {
            Image(systemName: a.who == .app ? "app" : "rectangle")
                .font(.title3).foregroundStyle(.secondary).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(a.whoText)
                    Text("·").foregroundStyle(.tertiary)
                    Text(a.repo ?? "any repo").foregroundStyle(.secondary)
                }
                Text("“\(a.keyName)” · \(past.reason) at \(past.ended.formatted(date: .omitted, time: .shortened)) · \(a.uses == 1 ? "used once" : "used \(a.uses) times")")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if isSelected {
                Image(systemName: "line.3.horizontal.decrease.circle.fill").foregroundStyle(Color.accentColor)
                    .help("Activity below shows only this session")
            }
        }
        .padding(.vertical, 2)
    }
}

/// "All of Claude · any repo — “CF work laptop” · until the keys lock · used 3 times"
struct ApprovalRow: View {
    let approval: ApprovalInfo
    @ObservedObject var model: AppModel
    var isSelected = false

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: approval.who == .app ? "app.badge.checkmark" : "rectangle.badge.checkmark")
                .font(.title3).foregroundStyle(.green).frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(approval.whoText).fontWeight(.medium)
                    Text("·").foregroundStyle(.tertiary)
                    Text(approval.repo ?? "any repo").foregroundStyle(approval.repo == nil ? .secondary : .primary)
                }
                Text(details).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if isSelected {
                Label("Filtering activity", systemImage: "line.3.horizontal.decrease.circle.fill")
                    .labelStyle(.iconOnly).foregroundStyle(Color.accentColor)
                    .help("Activity below shows only this session")
            }
            Button("Revoke") { model.revoke(approval) }
        }
        .padding(.vertical, 2)
    }

    private var details: String {
        var parts = ["“\(approval.keyName)”"]
        parts.append("until \(untilText(model.expiry(of: approval)))")
        parts.append(approval.uses == 1 ? "used once" : "used \(approval.uses) times")
        if approval.uses > 1, let last = ago(approval.lastUsedAt) { parts.append("last \(last)") }
        return parts.joined(separator: " · ")
    }
}

func copy(_ s: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(s, forType: .string)
}
