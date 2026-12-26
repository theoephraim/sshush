// Who signed each process in the caller's chain, and which app is responsible.

import AppKit
import Security

enum CodeSigning {
    struct Info {
        var identifier: String?
        var teamId: String?
        /// apple | app_store | developer_id | ad_hoc | unsigned | invalid | other
        var signer: String
        var requirement: String? = nil
    }

    private static let requirements: [(String, String)] = [
        ("apple", "anchor apple"),
        ("app_store", "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]"),
        ("developer_id", "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]"),
    ]

    /// Checks the running process (not just the file on disk). With a pid
    /// version the lookup goes by audit token, so it fails instead of
    /// describing a different process that reused the pid.
    static func info(pid: Int32, pidVersion: Int32?, token: [UInt32]? = nil) -> Info? {
        guard let code = guest(pid: pid, pidVersion: pidVersion, token: token) else { return nil }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var dict: CFDictionary?
        SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &dict)
        let signing = dict as? [String: Any] ?? [:]
        let identifier = signing[kSecCodeInfoIdentifier as String] as? String
        let team = signing[kSecCodeInfoTeamIdentifier as String] as? String

        guard SecCodeCheckValidity(code, [], nil) == errSecSuccess else {
            return Info(identifier: identifier, teamId: team, signer: signing.isEmpty ? "unsigned" : "invalid")
        }
        let requirement = designatedRequirement(staticCode)
        for (name, text) in requirements {
            var req: SecRequirement?
            if SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req,
               SecCodeCheckValidity(code, [], req) == errSecSuccess {
                return Info(identifier: identifier, teamId: team, signer: name, requirement: requirement)
            }
        }
        let flags = (signing[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        let adHoc = flags & 0x2 != 0  // kSecCodeSignatureAdhoc
        return Info(identifier: identifier, teamId: team, signer: adHoc ? "ad_hoc" : "other", requirement: requirement)
    }

    private static func guest(pid: Int32, pidVersion: Int32?, token: [UInt32]?) -> SecCode? {
        var attrs: [CFString: Any] = [kSecGuestAttributePid: pid]
        if let token, token.count == 8 {
            attrs = [kSecGuestAttributeAudit: tokenData(token)]
        } else if let pidVersion {
            // The kernel matches a token on pid + pid version.
            attrs = [kSecGuestAttributeAudit: tokenData([0, 0, 0, 0, 0, UInt32(bitPattern: pid), 0, UInt32(bitPattern: pidVersion)])]
        }
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess else { return nil }
        return code
    }

    private static func tokenData(_ v: [UInt32]) -> Data {
        var token = audit_token_t(val: (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]))
        return Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)
    }

    /// The designated requirement as text, e.g.
    /// `identifier "com.apple.Terminal" and anchor apple`.
    private static func designatedRequirement(_ code: SecStaticCode) -> String? {
        var req: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(code, [], &req) == errSecSuccess, let req else { return nil }
        var text: CFString?
        guard SecRequirementCopyString(req, [], &text) == errSecSuccess else { return nil }
        return text as String?
    }

    /// Fill in signing details, and attribute the request to the outermost
    /// GUI app in the chain (Terminal, VS Code, …). Never falls back to a
    /// path-based `appKey`: whole-app approvals require a valid code-signing
    /// designated requirement (`dr:…`, which includes `cdhash` for ad-hoc
    /// signed binaries).
    static func enrich(_ base: CallerInfo) -> CallerInfo {
        var info = base
        for i in info.processes.indices {
            let p = info.processes[i]
            let isPeer = i == 0 && p.pid == info.pid
            if let s = Self.info(pid: p.pid, pidVersion: p.pidVersion, token: isPeer ? info.auditToken : nil) {
                info.processes[i].signer = s.signer
                info.processes[i].teamId = s.teamId
                info.processes[i].bundleId = s.identifier
                info.processes[i].requirement = s.requirement
                if isPeer && s.signer == "invalid" && info.unverified == nil {
                    info.unverified = "the calling process has an invalid code signature"
                }
            } else if isPeer && info.auditToken != nil && info.unverified == nil {
                // The connecting process is gone or has exec'd since.
                info.unverified = "the process that connected has exited or changed"
            }
        }
        // Only trust repo attribution from a validly signed peer (prevents an
        // unsigned `/tmp/ssh` binary from spoofing argv to inherit `this_repo`).
        if let peer = info.processes.first,
           peer.signer == nil || peer.signer == "unsigned" || peer.signer == "invalid" {
            info.repo = nil
        }

        // Resolve the responsible app once so `appName`, `bundleId`, `teamId`,
        // `appPid`, and `appKey` always describe the exact same process.
        let guiApp = info.processes.last { NSRunningApplication(processIdentifier: $0.pid)?.bundleURL != nil }
        let app = guiApp
            ?? info.appPid.flatMap { pid in info.processes.first { $0.pid == pid } }
            ?? (info.detached ? info.processes.last : nil)

        info.appPid = app?.pid
        if let app, let running = NSRunningApplication(processIdentifier: app.pid), running.bundleURL != nil {
            info.appName = running.localizedName ?? info.appName
            info.bundleId = running.bundleIdentifier
            info.teamId = app.signer == "apple" ? "Apple" : app.teamId
        }

        if let app, app.signer == "invalid" {
            if info.unverified == nil {
                info.unverified = "the responsible app has an invalid code signature"
            }
            info.appKey = nil
        } else if let app,
                  let signer = app.signer, signer != "unsigned", signer != "invalid",
                  let requirement = app.requirement, !requirement.isEmpty {
            // Cryptographic code identity (designated requirement / cdhash).
            info.appKey = "dr:" + requirement
        } else {
            // Unsigned or uncheckable process: never allow path-based appKey.
            info.appKey = nil
        }
        return info
    }

    static func describe(_ signer: String?, team: String?) -> (text: String, trusted: Bool) {
        switch signer {
        case "apple": return ("Apple", true)
        case "app_store": return ("App Store\(team.map { " · \($0)" } ?? "")", true)
        case "developer_id": return ("Developer ID\(team.map { " · \($0)" } ?? "")", true)
        case "ad_hoc": return ("Ad-hoc signed", false)
        case "unsigned": return ("Unsigned", false)
        case "invalid": return ("Invalid signature", false)
        case "other": return ("Signed\(team.map { " · \($0)" } ?? "")", false)
        default: return ("Unknown", false)
        }
    }
}
