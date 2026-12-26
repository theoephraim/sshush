// Reads SSH keys out of 1Password through its CLI (`op`). The CLI hands off
// authorization to the 1Password app (Touch ID), so SSHush never sees the
// user's 1Password credentials — only the one private key they pick.

import Foundation

enum OnePassword {
    struct Item: Decodable, Identifiable {
        struct Vault: Decodable { let id: String; let name: String }
        let id: String
        let title: String
        let vault: Vault
        /// For SSH Key items, the key's SHA256 fingerprint.
        let additional_information: String?

        var label: String { "\(title) — \(vault.name)" }
        var source: String { "1Password (\(vault.name) / \(title))" }
    }

    struct Failure: LocalizedError {
        let errorDescription: String?
    }

    static let setupHelp = """
        SSHush uses the 1Password CLI to read keys. Install it (brew install 1password-cli), \
        then in 1Password open Settings → Developer and turn on “Integrate with 1Password CLI”.
        """

    /// Homebrew (Apple silicon / Intel) and the official pkg installer locations.
    /// GUI apps don't inherit the shell's PATH, so look explicitly.
    static var cliPath: String? {
        ["/opt/homebrew/bin/op", "/usr/local/bin/op", "/usr/bin/op"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static func listSSHKeys() async throws -> [Item] {
        let out = try await run(["item", "list", "--categories", "SSH Key", "--format", "json"])
        return try JSONDecoder().decode([Item].self, from: out)
            .sorted { $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending }
    }

    /// The unencrypted private key in OpenSSH format. 1Password stores keys as
    /// PKCS#8; `ssh-format=openssh` asks the CLI to convert.
    static func privateKey(_ item: Item) async throws -> String {
        let ref = "op://\(item.vault.id)/\(item.id)/private key?ssh-format=openssh"
        let out = try await run(["read", "--no-newline", ref])
        guard let pem = String(data: out, encoding: .utf8) else {
            throw Failure(errorDescription: "1Password returned a key SSHush couldn't read.")
        }
        return pem
    }

    private static func run(_ args: [String]) async throws -> Data {
        guard let path = cliPath else {
            throw Failure(errorDescription: "The 1Password CLI isn't installed.\n\n" + setupHelp)
        }
        // op blocks while the 1Password app asks the user to approve, so keep
        // it off the main thread and off Swift's cooperative thread pool.
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do { continuation.resume(returning: try runSync(path: path, args: args)) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }

    private static func runSync(path: String, args: [String]) throws -> Data {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        try p.run()
        // Drain stdout and stderr concurrently to avoid pipe-buffer deadlocks.
        var stderr = Data()
        let errDone = DispatchGroup()
        errDone.enter()
        DispatchQueue.global(qos: .utility).async {
            stderr = err.fileHandleForReading.readDataToEndOfFile()
            errDone.leave()
        }
        let stdout = out.fileHandleForReading.readDataToEndOfFile()
        errDone.wait()
        p.waitUntilExit()
        if p.terminationStatus == 0 { return stdout }
        let msg = (String(data: stderr, encoding: .utf8) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: #"^\[ERROR\] \S+ \S+ "#, with: "", options: .regularExpression)
        let hint = msg.contains("signed in") || msg.contains("desktop app") ? "\n\n" + setupHelp : ""
        throw Failure(errorDescription: (msg.isEmpty ? "op exited with status \(p.terminationStatus)" : msg) + hint)
    }
}
