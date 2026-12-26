// "Test" buttons: real sign-ins and signatures through SSHush, run from the app.

import Foundation

struct TestResult: Equatable {
    enum Outcome: Equatable { case success, failure, warning }
    var outcome: Outcome
    var summary: String
    /// Extra lines (e.g. whether plain `ssh` uses SSHush for this server).
    var details: [String] = []
}

enum KeyTests {
    /// Signs in to `server` with `key` through SSHush's agent and reports
    /// what the server said. Shows the normal Touch ID approval.
    static func testServer(_ server: String, key: KeyInfo) -> TestResult {
        guard let (host, port) = HostKeys.parseHostPort(server) else {
            return TestResult(outcome: .failure, summary: "“\(server)” isn't a valid hostname.")
        }
        // Git hosts want the "git" user; others use whatever ssh config says.
        let gitHost = ["github", "gitlab", "bitbucket", "codeberg", "sr.ht"].contains { host.contains($0) }
        let target = gitHost ? "git@\(host)" : host

        // Honor ~/.ssh/known_hosts (so mismatches still fail), while directing
        // any accept-new write to a throwaway temp file so Test never mutates
        // the user's real known_hosts file.
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sshush-kh-\(UUID().uuidString)")
        let tmpKnownHosts = tmpDir.appendingPathComponent("known_hosts")
        try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        var args = [
            "-T",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            // Force SSHush and this key, whatever ~/.ssh/config says.
            // ssh splits -o values on spaces, so quote paths
            // ("~/Library/Application Support/…").
            "-o", "IdentityAgent=\"\(AppModel.socketPath)\"",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityFile=\"\(key.publicKeyPath)\"",
            "-o", "AddKeysToAgent=no",
            // Check both the throwaway file and ~/.ssh/known_hosts; OpenSSH
            // writes new host keys only to the first listed file.
            "-o", "UserKnownHostsFile=\"\(tmpKnownHosts.path)\" ~/.ssh/known_hosts",
            "-o", "StrictHostKeyChecking=accept-new",
        ]
        if let port { args += ["-p", port] }
        args += ["--", target]

        let (status, output) = run("/usr/bin/ssh", args)
        let text = output.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = text.lowercased()

        var result: TestResult
        if lower.contains("permission denied") {
            result = TestResult(
                outcome: .failure,
                summary: "\(host) didn't accept this key. Add the public key to your account there (as an Authentication key), or check SSHush's Activity for a denial.")
        } else if lower.contains("host key verification failed") || lower.contains("remote host identification has changed") {
            result = TestResult(outcome: .failure, summary: "\(host)'s host key doesn't match your known_hosts file.")
        } else if lower.contains("could not resolve") || lower.contains("timed out") || lower.contains("connection refused")
                    || lower.contains("network is unreachable") {
            result = TestResult(outcome: .failure, summary: "Couldn't connect to \(host).")
        } else if lower.contains("agent refused") || lower.contains("sign_and_send_pubkey") {
            result = TestResult(outcome: .failure, summary: "SSHush didn't sign (denied, or Touch ID was cancelled).")
        } else if status == 255 {
            result = TestResult(outcome: .failure, summary: "Sign-in failed.")
        } else {
            // GitHub exits 1 ("…does not provide shell access"), GitLab 0.
            result = TestResult(outcome: .success, summary: "Signed in to \(host) with this key.")
        }
        if let line = text.split(separator: "\n").last(where: { !$0.hasPrefix("Warning: Permanently added") }) {
            result.details.append(String(line))
        }
        result.details.append(usesSSHush(host: host, port: port))
        if result.outcome == .success && result.details.last?.hasPrefix("⚠") == true {
            result.outcome = .warning
        }
        return result
    }

    /// Whether plain `ssh host` (with the user's config) would use SSHush.
    static func usesSSHush(host: String, port: String?) -> String {
        var args = ["-G"]
        if let port { args += ["-p", port] }
        args += ["--", host]
        let (_, out) = run("/usr/bin/ssh", args)
        let agent = out.split(separator: "\n")
            .first { $0.hasPrefix("identityagent ") }
            .map { String($0.dropFirst("identityagent ".count)) } ?? ""
        let expanded = (agent as NSString).expandingTildeInPath
        if expanded == AppModel.socketPath {
            return "✓ ssh \(host) uses SSHush."
        }
        return "⚠ ssh \(host) doesn't use SSHush yet" + (agent.isEmpty ? "." : " (it uses \(agent)).")
            + " Turn on SSH in Setup."
    }

    /// Makes and verifies a git-namespace signature with `key`, exactly as git
    /// does when signing a commit.
    static func testSigning(key: KeyInfo) -> TestResult {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sshush-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let pub = GitSigning.publicKeyWithoutComment(key)
            try Data((pub + "\n").utf8).write(to: dir.appendingPathComponent("key.pub"))
            try Data("sshush signing test\n".utf8).write(to: dir.appendingPathComponent("msg"))
            try Data("test namespaces=\"git\" \(pub)\n".utf8).write(to: dir.appendingPathComponent("allowed"))
        } catch {
            return TestResult(outcome: .failure, summary: error.localizedDescription)
        }
        let env = ["SSH_AUTH_SOCK": AppModel.socketPath]
        let (signStatus, signOut) = run("/usr/bin/ssh-keygen",
                                        ["-q", "-Y", "sign", "-n", "git", "-f", dir.appendingPathComponent("key.pub").path,
                                         dir.appendingPathComponent("msg").path], env: env)
        guard signStatus == 0 else {
            return TestResult(outcome: .failure,
                              summary: "SSHush didn't sign (denied, Touch ID cancelled, or git signing is off for this key).",
                              details: [signOut.trimmingCharacters(in: .whitespacesAndNewlines)].filter { !$0.isEmpty })
        }
        let (verifyStatus, verifyOut) = run("/usr/bin/ssh-keygen",
                                            ["-Y", "verify", "-f", dir.appendingPathComponent("allowed").path, "-I", "test",
                                             "-n", "git", "-s", dir.appendingPathComponent("msg.sig").path],
                                            stdin: dir.appendingPathComponent("msg"))
        return verifyStatus == 0
            ? TestResult(outcome: .success, summary: "Made and verified a git signature with this key.")
            : TestResult(outcome: .failure, summary: "The signature didn't verify.",
                         details: [verifyOut.trimmingCharacters(in: .whitespacesAndNewlines)])
    }

    private static func run(_ path: String, _ args: [String], env: [String: String] = [:], stdin: URL? = nil) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.environment = ProcessInfo.processInfo.environment.merging(env) { $1 }
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        if let stdin, let h = try? FileHandle(forReadingFrom: stdin) { p.standardInput = h } else {
            p.standardInput = FileHandle.nullDevice
        }
        do { try p.run() } catch { return (-1, error.localizedDescription) }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}
