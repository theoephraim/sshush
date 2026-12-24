// SSHush's own approval prompt (instead of the system Touch ID pop-up).
//
// Approving always takes Touch ID, embedded in the window
// (LAAuthenticationView); if the key is locked, the same touch unlocks it.
// No Touch ID available → the system password dialog.
// Either way the window shows exactly who is asking: the command, folder,
// app, AI agent, and the whole process chain with code signers.
//
// The website shows an HTML copy of this panel
// (website/src/components/ApprovalPanel.astro). When you change its wording,
// controls or layout, update that too.

import AppKit
import LocalAuthentication
import os

private let promptLog = Logger(subsystem: "dev.sshush.SSHush", category: "prompt")
import LocalAuthenticationEmbeddedUI
import SwiftUI

struct PromptOutcome {
    var answer: ApprovalAnswer
    /// Authenticated context, when Touch ID was used (reused to unlock).
    var context: LAContext?
}

/// What the window is for.
enum PromptKind {
    case approve(ApprovalRequest)
    /// The session is already approved but the key is locked (or an export):
    /// just Touch ID, with the core's description of why.
    case unlock(reason: String)
}

@MainActor
final class ApprovalPrompt: NSObject, NSWindowDelegate {
    private var panel: NSPanel?
    private var finish: ((PromptOutcome) -> Void)?
    private var timeout: DispatchWorkItem?
    private var context: LAContext?
    /// Touch ID starts only once its view is on screen in the key window of
    /// the active app; started too early, it sits idle until focus changes.
    private var startTouchID: (() -> Void)?
    private var touchIDViewReady = false
    private var activeObserver: NSObjectProtocol?

    /// Blocks the calling (non-main) thread until the user answers.
    /// One prompt at a time; others wait their turn.
    nonisolated static func ask(_ kind: PromptKind, needsTouchID: Bool) -> PromptOutcome {
        precondition(!Thread.isMainThread, "approval prompts block; never call on the main thread")
        queue.wait()
        defer { queue.signal() }
        let done = DispatchSemaphore(value: 0)
        var outcome = PromptOutcome(answer: .deny)
        DispatchQueue.main.async {
            let prompt = ApprovalPrompt()
            prompt.present(kind, needsTouchID: needsTouchID) { result in
                outcome = result
                done.signal()
            }
        }
        done.wait()
        return outcome
    }

    nonisolated private static let queue = DispatchSemaphore(value: 1)
    private static var current: ApprovalPrompt?
    /// When the last prompt closed. Back-to-back prompts wait a moment so the
    /// previous Touch ID session has wound down; started on top of it, the
    /// new one stalls until focus changes.
    private static var lastClosed = Date.distantPast

    private func present(_ kind: PromptKind, needsTouchID: Bool, finish: @escaping (PromptOutcome) -> Void) {
        Self.current = self
        self.finish = finish

        let context = LAContext()
        context.localizedCancelTitle = "Deny"
        self.context = context
        var biometryError: NSError?
        let canBiometry = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &biometryError)

        let model = PromptModel(kind: kind, needsTouchID: needsTouchID, embeddedTouchID: needsTouchID && canBiometry)
        model.onAnswer = { [weak self] answer in self?.complete(PromptOutcome(answer: answer)) }
        model.onPasswordFallback = { [weak self] in self?.authenticateWithPassword(model) }

        let root = PromptView(model: model, touchIDView: needsTouchID && canBiometry
                              ? AnyView(TouchIDView(context: context) { [weak self] in
                                  self?.touchIDViewReady = true
                                  self?.startTouchIDIfReady()
                              }) : nil)
        let panel = PromptPanel(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 300),
            // Non-activating: the panel takes keyboard focus (and Touch ID)
            // without SSHush having to become the active app, which macOS
            // refuses while you're working in another app.
            styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel],
            backing: .buffered, defer: false)
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        panel.isMovableByWindowBackground = true
        panel.level = .modalPanel
        panel.becomesKeyOnlyIfNeeded = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.hidesOnDeactivate = false
        panel.delegate = self
        // The controller resizes the panel as content changes (e.g. the
        // process chain is expanded).
        let host = NSHostingController(rootView: root)
        host.sizingOptions = .preferredContentSize
        // Lay out under the hidden title bar: no inset at the top, and the
        // window is sized to the content alone (no gap at the bottom either).
        host.safeAreaRegions = []
        panel.contentViewController = host
        panel.center()
        self.panel = panel
        activeObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.model?.needsClick = false
                self.panel?.makeKeyAndOrderFront(nil)
                self.startTouchIDIfReady()
            }
        }
        self.model = model
        bringToFront()

        // Unanswered prompts deny after a while, so a forgotten window
        // doesn't hold a git push forever.
        let t = DispatchWorkItem { [weak self] in self?.complete(PromptOutcome(answer: .deny)) }
        timeout = t
        DispatchQueue.main.asyncAfter(deadline: .now() + 90, execute: t)

        if needsTouchID && canBiometry {
            startTouchID = { [weak self] in self?.evaluateTouchID(context: context, model: model) }
            // macOS may refuse to bring us forward while you're in another
            // app. Embedded Touch ID started without focus stalls, so never
            // start it then: ask for one click on the prompt instead (a click
            // always gives an app focus).
            // Last resort, if even the panel couldn't get focus: one click.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                guard let self, self.startTouchID != nil else { return }
                self.bringToFront()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                    guard let self, self.startTouchID != nil else { return }
                    promptLog.info("prompt has no focus (key=\(self.panel?.isKeyWindow == true) active=\(NSApp.isActive)); asking for a click")
                    self.model?.needsClick = true
                }
            }
        }
    }

    private weak var model: PromptModel?

    private func bringToFront() {
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        panel?.makeKeyAndOrderFront(nil)
        panel?.orderFrontRegardless()
    }

    nonisolated func windowDidBecomeKey(_ notification: Notification) {
        MainActor.assumeIsolated { startTouchIDIfReady() }
    }

    /// Starts Touch ID once the glyph is on screen and SSHush has focus.
    /// Starts Touch ID once the glyph is on screen and the prompt has focus
    /// (key panel, or the app active).
    private func startTouchIDIfReady() {
        let key = panel?.isKeyWindow == true
        guard let start = startTouchID, touchIDViewReady, key || NSApp.isActive else { return }
        promptLog.info("starting Touch ID (key=\(key) active=\(NSApp.isActive))")
        startTouchID = nil
        model?.needsClick = false
        let wait = max(0.05, 0.6 - Date().timeIntervalSince(Self.lastClosed))
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { start() }
    }

    private func evaluateTouchID(context: LAContext, model: PromptModel) {
        // LAAuthenticationView checks it's visible (window key) when it first
        // attaches, which is a moment before our panel becomes key. When the
        // evaluation starts it then pauses the sensor on that stale "not
        // visible" result, and only resumes on the next
        // NSWindowDidBecomeKeyNotification (which is why clicking away and
        // back used to wake it). The panel really is key, so re-announce it
        // once the evaluation has started.
        for delay in [0.15, 0.5] {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self, self.finish != nil, let panel = self.panel, panel.isKeyWindow else { return }
                NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: panel)
            }
        }
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: model.touchIDReason) { ok, error in
            DispatchQueue.main.async {
                if ok {
                    self.complete(PromptOutcome(answer: model.answer, context: context))
                } else if (error as? LAError)?.code == .userFallback || (error as? LAError)?.code == .biometryLockout {
                    self.authenticateWithPassword(model)
                } else if (error as? LAError)?.code != .appCancel {
                    // Wrong finger too often, or cancelled from the view.
                    self.complete(PromptOutcome(answer: .deny))
                }
            }
        }
    }

    /// No Touch ID (lid closed, no sensor) or the user asked for the password:
    /// the system dialog, which also accepts an Apple Watch.
    private func authenticateWithPassword(_ model: PromptModel) {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: model.touchIDReason) { ok, _ in
            DispatchQueue.main.async {
                self.complete(ok
                    ? PromptOutcome(answer: model.answer, context: context)
                    : PromptOutcome(answer: .deny))
            }
        }
    }

    private func complete(_ outcome: PromptOutcome) {
        guard let finish else { return }
        self.finish = nil
        timeout?.cancel()
        startTouchID = nil
        if let activeObserver { NotificationCenter.default.removeObserver(activeObserver) }
        activeObserver = nil
        // Stop a pending embedded Touch ID if the answer came another way.
        if outcome.context !== context { context?.invalidate() }
        panel?.orderOut(nil)
        panel = nil
        Self.current = nil
        Self.lastClosed = Date()
        finish(outcome)
    }
}

// MARK: - View model

@MainActor
final class PromptModel: ObservableObject {
    let kind: PromptKind
    let needsTouchID: Bool
    let embeddedTouchID: Bool
    /// How long (Once = nothing remembered).
    @Published var duration: ApprovalDuration {
        didSet { if !isAgent { ApprovalDuration.lastChoice = duration } }
    }
    /// Who a remembered approval covers.
    @Published var who: ApprovalWho {
        didSet { UserDefaults.standard.set(who.rawValue, forKey: Self.whoKey(agent: isAgent)) }
    }
    /// Only this repository?
    @Published var thisRepo: Bool {
        didSet { UserDefaults.standard.set(thisRepo, forKey: Self.thisRepoKey(agent: isAgent)) }
    }

    // AI agent prompts remember their own choices, apart from everyone
    // else's: picking "This repo" for Claude Code mustn't narrow every later
    // Terminal approval, and a Terminal choice mustn't loosen agent prompts.
    private static func whoKey(agent: Bool) -> String { agent ? "approvalWhoAgent" : "approvalWho" }
    private static func thisRepoKey(agent: Bool) -> String { agent ? "approvalThisRepoAgent" : "approvalThisRepo" }
    @Published var showChain = false
    /// macOS didn't give the prompt focus; one click on it starts Touch ID.
    @Published var needsClick = false
    var onAnswer: (ApprovalAnswer) -> Void = { _ in }
    var onPasswordFallback: () -> Void = {}

    init(kind: PromptKind, needsTouchID: Bool, embeddedTouchID: Bool) {
        self.kind = kind
        self.needsTouchID = needsTouchID
        self.embeddedTouchID = embeddedTouchID
        guard case .approve(let r) = kind else {
            thisRepo = false
            duration = .untilLocked
            who = .app
            return
        }
        let agent = r.caller.aiAgent != nil
        thisRepo = UserDefaults.standard.bool(forKey: Self.thisRepoKey(agent: agent))
        let canSession = r.caller.trustedSessionId != nil
        let canApp = r.caller.trustedAppKey != nil
        // Defaults are loose (whole app, any repo, until the keys lock) and
        // remember your last choice. AI agents start at their own session
        // until you pick something else for an agent (e.g. all of Claude).
        let saved = UserDefaults.standard.string(forKey: Self.whoKey(agent: agent)).flatMap(ApprovalWho.init(rawValue:))
        var who: ApprovalWho = saved ?? (agent ? .session : .app)
        if who == .session && !canSession { who = .app }
        if who == .app && !canApp { who = .session }
        self.who = who
        duration = canSession || canApp ? ApprovalDuration.lastChoice : .once
    }

    private var isAgent: Bool { request?.caller.aiAgent != nil }
    var canSession: Bool { request?.caller.trustedSessionId != nil }
    var canApp: Bool { request?.caller.trustedAppKey != nil }
    var canRemember: Bool { canSession || canApp }
    var repo: RepoRef? { request?.caller.repo }

    /// The answer the current choices add up to.
    var answer: ApprovalAnswer {
        guard canRemember, duration != .once else { return .once }
        let who = (self.who == .session && canSession) || !canApp ? ApprovalWho.session : .app
        return .remember(who: who, thisRepo: thisRepo && repo != nil, seconds: duration.seconds)
    }

    /// "This session" / "This tab" for the who control.
    var sessionLabel: String {
        guard let sid = request?.caller.sessionId else { return "This session" }
        return sid.hasPrefix("sid:") ? "This tab" : "This session"
    }

    var appLabel: String { "All of \(request?.caller.appName ?? "this app")" }

    /// The current choices in words, under the controls.
    var summary: String {
        guard case .remember(let who, let thisRepo, _) = answer, let r = request else { return "Only this request." }
        let whoText: String
        switch who {
        case .session:
            if let ai = r.caller.aiAgent { whoText = "This \(ai) session" }
            else if r.caller.sessionId?.hasPrefix("sid:") == true { whoText = "This \(r.caller.appName ?? "terminal") tab" }
            else { whoText = "This session" }
        case .app: whoText = "Anything in \(r.caller.appName ?? "this app")"
        }
        // Repositories only come up when the request is a git operation.
        let whereText = repo == nil ? "" : thisRepo ? ", only in \(repo?.name ?? "this repo")" : ", in any repo"
        let whenText = duration == .untilLocked ? "until the keys lock" : "for \(duration.shortLabel), or until the keys lock"
        return "\(whoText)\(whereText), \(whenText)."
    }

    var request: ApprovalRequest? {
        if case .approve(let r) = kind { return r }
        return nil
    }

    var touchIDReason: String {
        switch kind {
        case .approve(let r): "let \(r.caller.displayName) use “\(r.keyName)” \(describe(r.operation, r.destination))"
        case .unlock(let reason): reason
        }
    }

    /// The command the user (or agent) actually ran: the outermost process
    /// below the shell or app, e.g. `git push origin main` rather than the
    /// `ssh` it spawned.
    var command: ProcessEntry? { request?.caller.command }

    /// The outermost GUI app in the chain (Terminal, VS Code, …).
    var appProcess: ProcessEntry? {
        request?.caller.processes.last { NSRunningApplication(processIdentifier: $0.pid)?.bundleURL != nil }
    }

    var appIcon: NSImage {
        if let r = request, let app = r.caller.processes.last(where: { NSRunningApplication(processIdentifier: $0.pid)?.bundleURL != nil }),
           let icon = NSRunningApplication(processIdentifier: app.pid)?.icon {
            return icon
        }
        return NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: nil)!
    }
}

// MARK: - Views

struct PromptView: View {
    @ObservedObject var model: PromptModel
    let touchIDView: AnyView?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                header
                if let r = model.request {
                    // What's asking (context), then what to allow (choices).
                    details(r)
                }
            }
            .padding(20)
            if let r = model.request {
                // The choices: a full-width band, like the action bar below.
                durationChoice(r)
                    .padding(.horizontal, 20).padding(.vertical, 14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.035))
                    .overlay(alignment: .top) { Divider() }
            }
            actionBar
        }
        .frame(width: 560)
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack(alignment: .bottomTrailing) {
                Image(nsImage: model.appIcon).resizable().frame(width: 44, height: 44)
                Image(systemName: "key.horizontal.fill")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(.white)
                    .padding(4)
                    .background(Circle().fill(Color.accentColor))
                    .overlay(Circle().stroke(Color(nsColor: .windowBackgroundColor), lineWidth: 2))
                    .offset(x: 4, y: 4)
            }
            VStack(alignment: .leading, spacing: 2) {
                switch model.kind {
                case .approve(let r):
                    // Who (large), with its badges; then what it wants,
                    // with the destination picked out.
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(r.caller.aiAgent ?? r.caller.displayName)
                            .font(.title3.weight(.semibold))
                        if r.caller.aiAgent != nil, let app = r.caller.appName {
                            Text("in \(app)").foregroundStyle(.secondary)
                        }
                        if let app = model.appProcess { SignerBadge(process: app) }
                        if let ai = r.caller.aiAgent {
                            Label("AI agent", systemImage: "sparkles")
                                .font(.caption.weight(.medium)).foregroundStyle(.orange)
                                .help("Requested by \(ai), an AI agent")
                        }
                    }
                    requestText(r)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(r.destination.map { "Server host key \($0.hostKeyFingerprint)" } ?? "")
                case .unlock(let reason):
                    Text("Unlock your SSH key").font(.headline)
                    Text("Touch ID to \(reason)")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    @ViewBuilder
    private func details(_ r: ApprovalRequest) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            if r.forwarded == true || r.destination?.forwarded == true {
                Label("Through a forwarded agent on another machine", systemImage: "arrow.triangle.branch")
                    .font(.callout).foregroundStyle(.orange)
            }
            if r.operation.kind == "auth" && r.destination == nil {
                Label("Server identity couldn't be verified (no session-bind)", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let why = r.caller.unverified {
                Label("Couldn't verify the caller: \(why)", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            } else if r.caller.detached {
                Label("Started by a process that has since exited, so the app behind it is unknown",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .help("The chain was re-parented to launchd, e.g. a background job from a closed shell or a daemonized helper.")
            }
            // A small label column, then pills: the key, what was run,
            // where, and the process chain.
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 7) {
                GridRow {
                    FieldLabel("Key")
                    KeyPill(name: r.keyName, fingerprint: r.keyFingerprint, hardware: r.keyHardware, device: r.keyDevice)
                }
                if let cmd = model.command {
                    GridRow {
                        FieldLabel("Command")
                        CommandPill(process: cmd)
                    }
                }
                let cwd = model.command?.cwd
                if let repo = model.repo, let host = repo.host {
                    GridRow {
                        FieldLabel("Repo")
                        HStack(spacing: 6) {
                            Pill(icon: nil, tint: .purple,
                                 help: "\(sanitizeDisplay(host))/\(sanitizeDisplay(repo.name))"
                                     + (cwd.map { "\nIn \(sanitizeDisplay($0, maxLength: 400))" } ?? "")) {
                                HStack(spacing: 4) {
                                    Text(sanitizeDisplay(repo.name)).lineLimit(1).truncationMode(.middle)
                                    if let service = repo.service {
                                        Text(sanitizeDisplay(service)).foregroundStyle(.secondary)
                                    }
                                }
                            }
                            if let branch = repo.branch { BranchChip(branch: sanitizeDisplay(branch)) }
                        }
                    }
                } else if let cwd {
                    GridRow {
                        FieldLabel("Folder")
                        HStack(spacing: 6) {
                            Pill(icon: nil, tint: .gray, help: sanitizeDisplay(cwd, maxLength: 400)) {
                                Text(sanitizeDisplay((cwd as NSString).abbreviatingWithTildeInPath, maxLength: 300))
                                    .lineLimit(1).truncationMode(.head)
                            }
                            // A local-only repository: the folder already
                            // names it, so just add the branch.
                            if let branch = model.repo?.branch { BranchChip(branch: sanitizeDisplay(branch)) }
                        }
                    }
                }
                GridRow {
                    FieldLabel("Chain")
                    // Opens in a popover so the prompt never changes size.
                    Button {
                        model.showChain.toggle()
                    } label: {
                        HStack(spacing: 4) {
                            Text("\(r.caller.processes.count) \(r.caller.processes.count == 1 ? "process" : "processes")")
                            Image(systemName: "chevron.right").font(.caption2.weight(.semibold))
                        }
                        .font(.callout)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .help("Show the process chain")
                    .popover(isPresented: $model.showChain, arrowEdge: .trailing) {
                        ProcessChainPopover(caller: r.caller)
                    }
                }
            }
        }
    }

    /// How long · who · which repos (git operations only), then the summary.
    @ViewBuilder
    private func durationChoice(_ r: ApprovalRequest) -> some View {
        if model.canRemember {
            let remembering = model.duration != .once
            VStack(alignment: .leading, spacing: 8) {
                SectionHeader("Remember this approval").padding(.bottom, 2)
                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 7) {
                    GridRow {
                        FieldLabel("For").help("How long to remember this approval")
                        DurationControl(duration: $model.duration)
                    }
                    GridRow {
                        FieldLabel("Who").help("Who can use the key without asking")
                        Segmented(selection: $model.who, options: [
                            (.session, model.sessionLabel, model.canSession),
                            (.app, model.appLabel, model.canApp),
                        ])
                        .help(model.canSession ? "" : "SSHush can't tell this caller's sessions apart")
                    }
                    .disabled(!remembering)
                    .opacity(remembering ? 1 : 0.45)
                    if model.repo != nil {
                        GridRow {
                            FieldLabel("Repos").help("Which repositories")
                            Segmented(selection: $model.thisRepo, options: [
                                (true, "This repo", true),
                                (false, "Any repo", true),
                            ])
                        }
                        .disabled(!remembering)
                        .opacity(remembering ? 1 : 0.45)
                    }
                }
                Text(model.summary)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, FieldLabel.width + 10)
            }
        } else {
            Text("SSHush can't verify this caller, so it will ask each time.")
                .font(.caption).foregroundStyle(.secondary)
                .padding(.leading, FieldLabel.width + 10)
        }
    }

    /// Deny on the left, the way to allow on the right, across the bottom.
    private var actionBar: some View {
        HStack(spacing: 12) {
            Button("Deny") { model.onAnswer(.deny) }
                .keyboardShortcut(.cancelAction)
            Spacer()
            if model.embeddedTouchID, let touchIDView {
                HStack(spacing: 10) {
                    VStack(alignment: .trailing, spacing: 1) {
                        Text(model.needsClick ? "Click here to use Touch ID"
                             : model.request == nil ? "Unlock with Touch ID" : "Authorize with Touch ID")
                            .font(.body.weight(.medium))
                            .foregroundStyle(model.needsClick ? Color.accentColor : Color.primary)
                            .help(model.needsClick ? "macOS kept focus on another app. Click to give SSHush focus." : "Touch the sensor to allow")
                        Button("Use Password…") { model.onPasswordFallback() }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    touchIDView
                }
            } else {
                // No Touch ID right now (lid closed, no sensor): password.
                // No Return shortcut, so a stray Enter can't start it.
                Button(model.request == nil ? "Unlock with Password…" : "Allow with Password…") { model.onPasswordFallback() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(Color.primary.opacity(0.04))
        .overlay(alignment: .top) { Divider() }
    }
}

/// How long an approval lasts. Always scoped to the requesting session, and
/// always ended early by locking.
enum ApprovalDuration: String, CaseIterable, Identifiable {
    case once, minutes15, hour1, hours8, untilLocked
    var id: String { rawValue }

    var label: String {
        switch self {
        case .once: "Just this once"
        case .minutes15: "For 15 minutes"
        case .hour1: "For 1 hour"
        case .hours8: "For 8 hours"
        case .untilLocked: "Until keys lock"
        }
    }

    /// For the middle segment / its menu.
    var shortLabel: String {
        switch self {
        case .minutes15: "15 min"
        case .hour1: "1 hour"
        case .hours8: "8 hours"
        case .once: "Once"
        case .untilLocked: "Until locked"
        }
    }

    /// For the core; nil = until the keys lock.
    var seconds: Int? {
        switch self {
        case .once, .untilLocked: nil
        case .minutes15: 15 * 60
        case .hour1: 60 * 60
        case .hours8: 8 * 60 * 60
        }
    }

    static let timed: [ApprovalDuration] = [.minutes15, .hour1, .hours8]
    var isTimed: Bool { Self.timed.contains(self) }

    /// Last timed choice, so the middle segment remembers it.
    static var lastTimed: ApprovalDuration {
        get { UserDefaults.standard.string(forKey: "approvalTimed").flatMap(Self.init(rawValue:)).flatMap { $0.isTimed ? $0 : nil } ?? .hour1 }
        set { if newValue.isTimed { UserDefaults.standard.set(newValue.rawValue, forKey: "approvalTimed") } }
    }

    static var lastChoice: ApprovalDuration {
        get { UserDefaults.standard.string(forKey: "approvalDuration").flatMap(Self.init(rawValue:)) ?? .untilLocked }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "approvalDuration") }
    }
}

/// Once | 1 hour ▾ | Session: a segmented control whose middle segment has
/// a menu of durations.
struct DurationControl: View {
    @Binding var duration: ApprovalDuration

    var body: some View {
        HStack(spacing: 1) {
            segment("Once", selected: duration == .once) { duration = .once }
            let timed = duration.isTimed ? duration : ApprovalDuration.lastTimed
            HStack(spacing: 2) {
                Button(timed.shortLabel) { duration = timed }
                    .buttonStyle(.plain)
                Menu {
                    ForEach(ApprovalDuration.timed, id: \.self) { d in
                        Button(d.shortLabel) { duration = d; ApprovalDuration.lastTimed = d }
                    }
                } label: {
                    Image(systemName: "chevron.down").font(.system(size: 8, weight: .bold))
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help("Choose how long")
            }
            .modifier(SegmentLook(selected: duration.isTimed))
            segment("Until locked", selected: duration == .untilLocked) { duration = .untilLocked }
        }
        .padding(2)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.07)))
    }

    private func segment(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(title, action: action).buttonStyle(SegmentStyle(selected: selected))
    }
}

/// A row of mutually exclusive choices, all visible at once.
struct Segmented<T: Hashable>: View {
    @Binding var selection: T
    /// (value, title, enabled)
    let options: [(T, String, Bool)]

    var body: some View {
        HStack(spacing: 1) {
            ForEach(Array(options.enumerated()), id: \.offset) { _, option in
                Button(option.1) { selection = option.0 }
                    .buttonStyle(SegmentStyle(selected: selection == option.0))
                    .disabled(!option.2)
                    .opacity(option.2 ? 1 : 0.4)
            }
        }
        .padding(2)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.07)))
    }
}

/// The icon at the start of a choice row; what it stands for is in the tooltip.
private struct SegmentStyle: ButtonStyle {
    let selected: Bool
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .modifier(SegmentLook(selected: selected))
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

private struct SegmentLook: ViewModifier {
    let selected: Bool
    func body(content: Content) -> some View {
        content
            .font(.callout)
            .padding(.horizontal, 10)
            .padding(.vertical, 3)
            .background(
                RoundedRectangle(cornerRadius: 5)
                    .fill(selected ? Color(nsColor: .controlBackgroundColor) : .clear)
                    .shadow(color: .black.opacity(selected ? 0.15 : 0), radius: 0.5, y: 0.5))
            .foregroundStyle(selected ? Color.primary : Color.secondary)
            .contentShape(Rectangle())
    }
}

/// The caller's process chain, peer first, in a popover. Click a row for
/// everything SSHush knows about that process.
struct ProcessChainPopover: View {
    let caller: CallerInfo
    /// Off only for rendering previews (ImageRenderer can't draw ScrollView).
    var scrolls = true
    @ViewState private var selected: Int? = nil

    var body: some View {
        Group {
            if let i = selected, caller.processes.indices.contains(i) {
                ProcessDetailView(process: caller.processes[i], isPeer: i == 0, scrolls: scrolls) { selected = nil }
            } else {
                list
            }
        }
        .frame(width: 400)
    }

    private var list: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Text("Process chain").font(.headline)
                CountBadge(count: caller.processes.count)
            }
            .padding(.horizontal, 14).padding(.top, 12).padding(.bottom, 8)
            if let why = caller.unverified {
                ChainNotice(text: "Couldn't verify the caller: \(why)")
            }
            Divider()
            Scrollable(enabled: scrolls) {
                VStack(spacing: 0) {
                    ForEach(Array(caller.processes.enumerated()), id: \.offset) { i, p in
                        Button { selected = i } label: { ProcessRow(process: p) }
                            .buttonStyle(RowButtonStyle())
                        if i < caller.processes.count - 1 { Divider().padding(.leading, 52) }
                    }
                    if caller.detached {
                        Divider()
                        ChainNotice(text: "Then launchd: the process above was started by one that has since exited.")
                    }
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// A ScrollView capped at 380pt, or the bare content.
private struct Scrollable<Content: View>: View {
    let enabled: Bool
    @ViewBuilder var content: Content
    var body: some View {
        if enabled {
            ScrollView { content }.frame(maxHeight: 380)
        } else {
            content
        }
    }
}

private struct ChainNotice: View {
    let text: String
    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .font(.caption).foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 14).padding(.vertical, 8)
    }
}

private struct RowButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(configuration.isPressed ? Color.primary.opacity(0.08) : .clear)
            .contentShape(Rectangle())
    }
}

/// Icon, name and path, pid and signer; chevron to drill in.
struct ProcessRow: View {
    let process: ProcessEntry

    var body: some View {
        HStack(spacing: 10) {
            Image(nsImage: processIcon(process)).resizable().frame(width: 30, height: 30)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(process.name).font(.callout.weight(.semibold)).lineLimit(1)
                    if let path = process.path {
                        Text((path as NSString).abbreviatingWithTildeInPath)
                            .font(.caption.monospaced()).foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle)
                    }
                }
                HStack(spacing: 8) {
                    Text("PID \(String(process.pid))").font(.caption).foregroundStyle(.secondary)
                    SignerBadge(process: process)
                }
            }
            Spacer(minLength: 4)
            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
    }
}

/// Everything about one process: command line, folder, signing identity.
struct ProcessDetailView: View {
    let process: ProcessEntry
    let isPeer: Bool
    var scrolls = true
    let back: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button(action: back) {
                    Label("Process chain", systemImage: "chevron.left").font(.callout)
                }
                .buttonStyle(.plain).foregroundStyle(Color.accentColor)
                Spacer()
            }
            .padding(.horizontal, 14).padding(.top, 12).padding(.bottom, 8)
            Divider()
            Scrollable(enabled: scrolls) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        Image(nsImage: processIcon(process)).resizable().frame(width: 36, height: 36)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(process.name).font(.headline)
                            Text(isPeer ? "Connected to SSHush · PID \(String(process.pid))" : "PID \(String(process.pid))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    field("Command", process.args.isEmpty ? nil : process.commandLine, mono: true)
                    field("Folder", process.cwd.map { ($0 as NSString).abbreviatingWithTildeInPath }, mono: false)
                    field("Executable", process.path, mono: true)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Signed by").font(.caption).foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            SignerBadge(process: process).font(.callout)
                            if let id = process.bundleId {
                                Text(id).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                    }
                    field("Code identity (designated requirement)", process.requirement, mono: true)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func field(_ title: String, _ value: String?, mono: Bool) -> some View {
        if let value {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(value)
                    .font(mono ? .callout.monospaced() : .callout)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// The app's icon for apps; the file's icon (the "exec" icon for command-line
/// tools) otherwise.
func processIcon(_ p: ProcessEntry) -> NSImage {
    if let app = NSRunningApplication(processIdentifier: p.pid), app.bundleURL != nil, let icon = app.icon {
        return icon
    }
    if let path = p.path, FileManager.default.fileExists(atPath: path) {
        return NSWorkspace.shared.icon(forFile: path)
    }
    return NSWorkspace.shared.icon(for: .unixExecutable)
}

struct BranchChip: View {
    let branch: String
    var body: some View {
        Pill(icon: "arrow.triangle.branch", tint: .gray, help: "Branch \(branch)") {
            Text(branch).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
        }
    }
}

/// A small section title in the prompt.
struct SectionHeader: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.semibold))
            .kerning(0.6)
            .foregroundStyle(.secondary)
            .fixedSize()
    }
}

/// The label column of the prompt's details ("Key", "Command", …).
struct FieldLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    static let width: CGFloat = 58
    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            // Fixed so the context and choice sections line up.
            .frame(width: Self.width, alignment: .trailing)
    }
}

/// A rounded, tinted label with an icon, for one fact in the prompt.
struct Pill<Content: View>: View {
    let icon: String?
    let tint: Color
    var help: String = ""
    @ViewBuilder var content: Content

    var body: some View {
        HStack(spacing: 5) {
            if let icon {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint)
            }
            content
        }
        .font(.callout)
        .padding(.horizontal, 8).padding(.vertical, 3)
        .background(Capsule().fill(tint.opacity(0.13)))
        .overlay(Capsule().strokeBorder(tint.opacity(0.25), lineWidth: 0.5))
        .help(help)
    }
}

/// The key, coloured by where it lives.
struct KeyPill: View {
    let name: String
    let fingerprint: String
    let hardware: String?
    let device: String?

    var body: some View {
        let (icon, tint, kind): (String, Color, String) = switch hardware {
        case nil: ("key.horizontal.fill", .blue, "Encrypted to this Mac")
        case HardwareKeyKind.secureEnclave: ("lock.laptopcomputer", .green, "In this Mac's Secure Enclave")
        case HardwareKeyKind.piv: ("key.radiowaves.forward", .orange, "On \(device ?? "a YubiKey")")
        default: ("cpu", .teal, "On \(device ?? "a hardware key")")
        }
        Pill(icon: icon, tint: tint, help: "\(kind)\n\(fingerprint)") {
            Text(name).fontWeight(.medium).lineLimit(1)
        }
    }
}

/// What was run: the program by name (full path and command on hover).
struct CommandPill: View {
    let process: ProcessEntry

    var body: some View {
        let name = sanitizeDisplay(process.commandName, maxLength: 80)
        let args = sanitizeDisplay(process.shortArguments, maxLength: 240)
        let tip = sanitizeDisplay(process.commandLine, maxLength: 400)
            + (process.path.map { "\n\(sanitizeDisplay($0, maxLength: 300))" } ?? "")
        Pill(icon: nil, tint: .gray, help: tip) {
            (Text(name).fontWeight(.semibold)
             + Text(args.isEmpty ? "" : " " + args))
                .font(.callout.monospaced())
                .lineLimit(1).truncationMode(.tail)
        }
    }
}

struct CountBadge: View {
    let count: Int
    var body: some View {
        Text("\(count)")
            .font(.caption2.weight(.semibold).monospacedDigit())
            .padding(.horizontal, 6).padding(.vertical, 1)
            .background(Capsule().fill(Color.primary.opacity(0.12)))
    }
}

/// One line in the details list: a fixed-width icon, then content.
struct DetailRow<Content: View>: View {
    let icon: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(.secondary)
                .frame(width: 18)
            content
        }
        .font(.callout)
    }
}

struct SignerBadge: View {
    let process: ProcessEntry

    var body: some View {
        let d = CodeSigning.describe(process.signer, team: process.teamId)
        let warn = process.signer == "unsigned" || process.signer == "invalid"
        Label(d.text, systemImage: d.trusted ? "checkmark.seal" : warn ? "exclamationmark.triangle" : "seal")
            .font(.caption2)
            .foregroundStyle(d.trusted ? Color.green : warn ? Color.orange : Color.secondary)
            .help(process.requirement.map { "Designated requirement: \($0)" } ?? "")
    }
}

/// Strip control characters, newlines, and Unicode bidi overrides from
/// untrusted wire/process/repo strings before rendering them in prompts.
func sanitizeDisplay(_ s: String, maxLength: Int = 200) -> String {
    let cleaned = String(s.unicodeScalars.filter { scalar in
        let v = scalar.value
        if v < 0x20 || v == 0x7F { return false }
        // Unicode Bidi control / isolate / override characters.
        if (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v)
            || v == 0x200E || v == 0x200F || v == 0x061C {
            return false
        }
        return true
    })
    return cleaned.count > maxLength ? String(cleaned.prefix(maxLength - 1)) + "…" : cleaned
}

/// "wants to sign in to **github.com** as **git**": the request after the
/// caller's name, with what it's for in the primary colour.
func requestText(_ r: ApprovalRequest) -> Text {
    func plain(_ s: String) -> Text { Text(s).foregroundColor(.secondary) }
    func strong(_ s: String) -> Text { Text(s).fontWeight(.semibold).foregroundColor(.primary) }
    let op = r.operation, dest = r.destination
    let forwarded = r.forwarded == true || dest?.forwarded == true
    var text: Text
    switch op.kind {
    case "auth":
        text = plain("wants to sign in to ")
            + strong(dest.map { $0.hostName.map { sanitizeDisplay($0) } ?? "an unknown server" } ?? "an unverified server")
        if let user = op.user.map({ sanitizeDisplay($0, maxLength: 80) }), !user.isEmpty {
            text = text + plain(" as ") + strong(user)
        }
        if forwarded { text = text + plain(" (forwarded)") }
    case "sshsig":
        text = op.namespace == "git"
            ? plain("wants to sign a ") + strong("git commit")
            : plain("wants to sign ") + strong("data") + plain(" (\(sanitizeDisplay(op.namespace ?? "?", maxLength: 80)))")
        if forwarded { text = text + plain(" (forwarded)") }
    default:
        text = plain("wants to sign ") + strong("something unrecognised")
        if forwarded { text = text + plain(" (forwarded)") }
    }
    return text.font(.body)
}

/// The system's embedded Touch ID glyph, driven by `context.evaluatePolicy`.
/// Calls `onReady` once the glyph is in a window, which is when it's safe to
/// start the evaluation.
struct TouchIDView: NSViewRepresentable {
    let context: LAContext
    var onReady: () -> Void = {}

    func makeNSView(context ctx: Context) -> AttachedAuthView {
        let view = AttachedAuthView(context: context, controlSize: .regular)
        view.onReady = onReady
        return view
    }
    func updateNSView(_ view: AttachedAuthView, context: Context) {}
    func sizeThatFits(_ proposal: ProposedViewSize, nsView: AttachedAuthView, context: Context) -> CGSize? {
        CGSize(width: 26, height: 26)
    }
}

final class AttachedAuthView: LAAuthenticationView {
    var onReady: (() -> Void)?
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard window != nil, let ready = onReady else { return }
        onReady = nil
        DispatchQueue.main.async { ready() }
    }
}

/// A panel that takes keyboard focus (Esc to deny) even before the app is
/// fully active.
final class PromptPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
    /// A click on a non-activating panel doesn't focus the app, so make sure
    /// it at least focuses the panel (which starts Touch ID if it's waiting).
    override func sendEvent(_ event: NSEvent) {
        if event.type == .leftMouseDown, !isKeyWindow { makeKey() }
        super.sendEvent(event)
    }
}
