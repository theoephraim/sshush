// Reviewing settings changes (core/src/settings.rs, settingsfile.rs):
// - changes proposed in ~/.sshush/settings.json (by you or an AI agent), shown
//   in a panel to approve (Touch ID; the keys sign them) or reject;
// - a key that has no approved settings yet;
// - a key whose own file was edited directly (ignored; can be put back);
// - whether settings changes currently need Touch ID.

import AppKit
import SwiftUI
import UserNotifications

/// Human list of what differs between two sets of settings.
func settingsChanges(from old: (name: String, policy: KeyPolicy), to new: (name: String, policy: KeyPolicy)) -> [String] {
    var out: [String] = []
    if old.name != new.name { out.append("Name: “\(old.name)” → “\(new.name)”") }
    let before = Set(old.policy.hosts.map(\.name)), after = Set(new.policy.hosts.map(\.name))
    for host in after.subtracting(before).sorted() { out.append("Server added: \(host)") }
    for host in before.subtracting(after).sorted() { out.append("Server removed: \(host)") }
    if before == after, old.policy.hosts != new.policy.hosts { out.append("Pinned host keys changed") }
    if old.policy.hosts.isEmpty != new.policy.hosts.isEmpty {
        out.append(new.policy.hosts.isEmpty ? "Now usable with any server" : "Now limited to its servers")
    }
    func flag(_ label: String, _ path: KeyPath<KeyPolicy, Bool>) {
        if old.policy[keyPath: path] != new.policy[keyPath: path] {
            out.append("\(label): \(old.policy[keyPath: path] ? "on" : "off") → \(new.policy[keyPath: path] ? "on" : "off")")
        }
    }
    flag("Allow git commit signing", \.allowGitSigning)
    flag("Ask every time for AI agents", \.aiAgentsAskEveryTime)
    flag("Allow use from forwarded agents", \.allowForwarded)
    return out
}

// MARK: - Key detail section

struct SettingsReviewSection: View {
    @ObservedObject var model: AppModel
    let key: KeyInfo

    private var how: String {
        if key.hardware?.kind == HardwareKeyKind.piv { return "with the YubiKey (PIN and touch)" }
        return "with Touch ID"
    }

    var body: some View {
        Section {
            if key.settings == "changed", let edit = key.outsideEdit {
                Label("This key's settings file was edited directly", systemImage: "exclamationmark.shield.fill")
                    .foregroundStyle(.red).font(.headline)
                Text("Something changed the key's own settings file instead of proposing the change in ~/.sshush/settings.json. SSHush ignores it and keeps using the settings you approved. If you didn't do this, check what else is running on this Mac.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                let changes = settingsChanges(from: (key.name, key.policy), to: (edit.name, edit.policy))
                VStack(alignment: .leading, spacing: 2) {
                    Text("Ignored:").foregroundStyle(.secondary)
                    ForEach(changes.isEmpty ? ["(details aren't shown here)"] : changes, id: \.self) { Text("• \($0)") }
                }
                .font(.system(.callout, design: .monospaced))
                Button("Put the File Back") { model.restoreSettings(key) }
                    .buttonStyle(.borderedProminent)
            } else {
                Label("Approve this key's settings", systemImage: "checkmark.shield")
                    .foregroundStyle(.orange).font(.headline)
                Text("SSHush only uses a key whose settings (name, servers and rules, below) it signed itself, so nothing else can change them behind your back. This key's haven't been signed yet\(key.signed == nil ? "" : ", or their signature doesn't check out"). Check them, then approve; the key signs them \(how).")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                Button("Approve Settings") {
                    model.approveSettings([key.id], reason: "approve the settings of “\(key.name)”")
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}

// MARK: - Proposed changes

/// A banner for the main window while changes wait in the settings file.
struct ProposalBanner: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if model.proposal.hasChanges {
            let n = model.proposal.changes.count
            HStack {
                Image(systemName: "doc.badge.clock").foregroundStyle(.orange)
                Text("Settings changes for \(n == 1 ? "1 key are" : "\(n) keys are") waiting for your approval")
                Spacer()
                Button("Review…") { model.reviewProposal() }
            }
            .padding(10)
            .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            .padding([.horizontal, .top], 12)
        }
    }
}

/// The review: every change, who asked, Approve (Touch ID) or Reject.
struct SettingsReviewView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        let proposal = model.proposal
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "doc.badge.gearshape").font(.largeTitle).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Review settings changes").font(.headline)
                    Text(model.reviewRequestedBy.map { "\($0) asks you to approve these changes" }
                         ?? "Changed in ~/.sshush/settings.json")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            if proposal.hasChanges {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(proposal.changes) { change in
                            VStack(alignment: .leading, spacing: 3) {
                                Text("“\(change.keyName)”").fontWeight(.semibold)
                                ForEach(change.lines, id: \.self) { line in
                                    Text("• \(line)").font(.callout)
                                        .foregroundStyle(risky(line) ? .red : .primary)
                                }
                                if !change.diff.isEmpty { DiffView(lines: change.diff).padding(.top, 4) }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 420)
                .fixedSize(horizontal: false, vertical: true)
                Text("Only approve changes you asked for. Nothing changes until you approve; the keys then sign the new settings.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Show File") { NSWorkspace.shared.activateFileViewerSelecting([AppModel.settingsFile]) }
                    Spacer()
                    Button("Reject") { model.rejectProposal() }
                        .keyboardShortcut(.cancelAction)
                    // No Return shortcut, so a stray Enter can't start Touch ID approval.
                    Button("Approve…") { model.approveProposal(proposal) }
                        .buttonStyle(.borderedProminent)
                }
            } else if !proposal.errors.isEmpty {
                Text("The settings file has mistakes, so there's nothing to review yet:")
                ForEach(proposal.errors, id: \.self) { Text("• \($0)").font(.caption.monospaced()) }
                HStack { Spacer(); Button("Close") { SettingsReviewPanel.hide() }.keyboardShortcut(.cancelAction) }
            } else {
                Text("Nothing waiting for approval.").foregroundStyle(.secondary)
                HStack { Spacer(); Button("Close") { SettingsReviewPanel.hide() }.keyboardShortcut(.cancelAction) }
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    /// Changes that widen what a key can do.
    private func risky(_ line: String) -> Bool {
        line.hasPrefix("Now usable with any server") || line.hasPrefix("Allow use from forwarded agents: off → on")
            || line.hasPrefix("Ask every time for AI agents: on → off") || line.hasPrefix("Pinned host keys changed")
    }
}

/// Diff lines from the core, colored like a code review.
struct DiffView: View {
    let lines: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                let kind = line.first
                Text(line)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(kind == "+" ? Color.green : kind == "-" ? Color.red : kind == "…" ? Color.secondary : Color.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 6)
                    .background(kind == "+" ? Color.green.opacity(0.12) : kind == "-" ? Color.red.opacity(0.12) : Color.clear)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, 4)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.primary.opacity(0.1)))
    }
}

@MainActor
enum SettingsReviewPanel {
    private static var panel: NSPanel?

    static var isShown: Bool { panel?.isVisible == true }

    static func show(model: AppModel, activate: Bool = true) {
        if let panel {
            if activate {
                panel.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
            } else {
                panel.orderFrontRegardless()
            }
            return
        }
        let host = NSHostingController(rootView: SettingsReviewView(model: model))
        host.sizingOptions = .preferredContentSize
        let panel = PromptPanel(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 240),
            styleMask: [.titled, .closable, .fullSizeContentView, .nonactivatingPanel],
            backing: .buffered, defer: false)
        panel.title = "SSHush"
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        panel.isMovableByWindowBackground = true
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.contentViewController = host
        panel.center()
        self.panel = panel
        if activate {
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        } else {
            panel.orderFrontRegardless()
        }
    }

    static func hide() {
        panel?.close()
        panel = nil
    }
}

/// A notification when the settings file changes without a review being
/// asked for; clicking it opens the review.
@MainActor
enum SettingsNotice {
    private static let handler = Handler()

    static func setUp() {
        UNUserNotificationCenter.current().delegate = handler
    }

    static func post(proposal: SettingsProposal) {
        let names = proposal.changes.map { "“\($0.keyName)”" }.joined(separator: ", ")
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = "Settings changes waiting for approval"
            content.body = "~/.sshush/settings.json changes \(names). Click to review."
            center.add(UNNotificationRequest(identifier: "settings-proposal", content: content, trigger: nil))
        }
    }

    private final class Handler: NSObject, UNUserNotificationCenterDelegate {
        func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                    withCompletionHandler done: @escaping () -> Void) {
            DispatchQueue.main.async { AppModel.shared.reviewProposal() }
            done()
        }

        func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                    withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
            done([.banner, .sound])
        }
    }
}

// MARK: - Settings lock

/// In the window's toolbar: whether settings changes need Touch ID right now.
struct SettingsLockBadge: View {
    @ObservedObject var model: AppModel

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            if let until = model.settingsUnlockedUntil, until > context.date {
                let minutes = max(1, Int((until.timeIntervalSince(context.date) / 60).rounded(.up)))
                HStack(spacing: 6) {
                    Image(systemName: "lock.open.fill").foregroundStyle(.orange)
                    Text("Settings unlocked · \(minutes) min").font(.callout)
                    Button("Lock") { model.lockSettings() }.controlSize(.small)
                }
                .help("Changes don't ask for Touch ID until this runs out, the keys lock, or you click Lock.")
            } else {
                Label("Changes need Touch ID", systemImage: "lock.fill")
                    .labelStyle(.titleAndIcon).font(.callout).foregroundStyle(.secondary)
                    .help("Changing settings asks for Touch ID; one approval covers changes for 5 minutes.")
            }
        }
    }
}
