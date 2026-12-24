// This Mac's device key: an ML-KEM-768 key and a P-256 key, both created in
// and never leaving the Secure Enclave. Together they form the age
// `mlkem768p256tagv2` recipient that every stored SSH key is encrypted to.
//
// Security trade-off:
// The key files hold Secure Enclave–wrapped blobs (CryptoKit
// `dataRepresentation`). They are useless on any other Mac and require live
// `.userPresence` (Touch ID / Apple Watch / login password) in hardware, so
// offline theft and silent background malware cannot unwrap stored keys.
// However, because `dataRepresentation` files are not gated by a Keychain
// code-signing ACL (so that ad-hoc local builds work without an Apple
// Developer Team ID), a same-user process that successfully phishes an
// interactive Touch ID prompt could read these blobs and unwrap stored keys.
// Users with an Apple Developer signing identity (or a self-signed Code
// Signing cert) should sign builds with `SSHUSH_SIGN_IDENTITY`.

import Darwin
import Foundation
import LocalAuthentication
import Security

/// Atomically write sensitive data with mode 0600 from creation (never
/// creating a world-readable window or following symlinks at the temp path).
func writePrivateFile(_ data: Data, to url: URL) throws {
    let dir = url.deletingLastPathComponent()
    let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else {
        throw DeviceKeyError.failed("couldn't create \(tmp.lastPathComponent): \(String(cString: strerror(errno)))")
    }
    var ok = false
    defer {
        close(fd)
        if !ok { unlink(tmp.path) }
    }
    try data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var written = 0
        while written < raw.count {
            let n = write(fd, base.advanced(by: written), raw.count - written)
            if n < 0 {
                if errno == EINTR { continue }
                throw DeviceKeyError.failed("couldn't write \(url.lastPathComponent): \(String(cString: strerror(errno)))")
            }
            written += n
        }
    }
    if fsync(fd) != 0 {
        throw DeviceKeyError.failed("couldn't sync \(url.lastPathComponent): \(String(cString: strerror(errno)))")
    }
    if rename(tmp.path, url.path) != 0 {
        throw DeviceKeyError.failed("couldn't save \(url.lastPathComponent): \(String(cString: strerror(errno)))")
    }
    ok = true
}

enum DeviceKeyError: LocalizedError {
    case unsupported(String)
    case cancelled
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .unsupported(let why): return why
        case .cancelled: return "Cancelled"
        case .failed(let why): return why
        }
    }
}

protocol DeviceKey {
    /// ML-KEM-768 encapsulation key (1184 bytes) ‖ uncompressed P-256 point (65 bytes).
    var publicKey: Data { get }
    /// Both halves with one authenticated context, so one Touch ID covers both.
    func decapsulate(mlKemCiphertext: Data, p256Point: Data, context: LAContext) throws -> (Data, Data)
}

/// User presence (Touch ID, Apple Watch, or the login password), this device only.
func userPresenceAccessControl() throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .userPresence], &error)
    else {
        throw DeviceKeyError.failed("access control: \(error!.takeRetainedValue())")
    }
    return ac
}

/// Authenticate once with a custom reason; the returned context is then
/// passed to the Secure Enclave operations so they don't prompt again.
/// macOS shows the reason as "SSHush is trying to <reason>."
func authenticate(reason: String) throws -> LAContext {
    let context = LAContext()
    context.localizedCancelTitle = "Deny"
    var authError: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
        throw DeviceKeyError.failed(authError?.localizedDescription ?? "authentication unavailable")
    }
    let done = DispatchSemaphore(value: 0)
    var outcome: Result<Void, Error> = .success(())
    context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
        if !ok {
            let code = (error as? LAError)?.code
            outcome = .failure(code == .userCancel || code == .appCancel || code == .systemCancel
                ? DeviceKeyError.cancelled
                : DeviceKeyError.failed(error?.localizedDescription ?? "authentication failed"))
        }
        done.signal()
    }
    done.wait()
    try outcome.get()
    return context
}

func loadOrCreateDeviceKey(in dir: URL) throws -> DeviceKey {
    #if compiler(>=6.2)
    if #available(macOS 26.0, *) {
        return try EnclaveDeviceKey.loadOrCreate(in: dir)
    }
    throw DeviceKeyError.unsupported("SSHush needs macOS 26 or later (Secure Enclave ML-KEM).")
    #else
    throw DeviceKeyError.unsupported(
        "This build was compiled with an SDK older than macOS 26, which has no Secure Enclave ML-KEM. "
        + "Install Command Line Tools 26+ (or Xcode 26+) and rebuild.")
    #endif
}

#if compiler(>=6.2)
import CryptoKit

@available(macOS 26.0, *)
struct EnclaveDeviceKey: DeviceKey {
    let mlKem: SecureEnclave.MLKEM768.PrivateKey
    let p256: SecureEnclave.P256.KeyAgreement.PrivateKey
    let dir: URL

    var publicKey: Data { mlKem.publicKey.rawRepresentation + p256.publicKey.x963Representation }

    static func loadOrCreate(in dir: URL) throws -> EnclaveDeviceKey {
        guard SecureEnclave.isAvailable else {
            throw DeviceKeyError.unsupported("This Mac has no Secure Enclave.")
        }
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Refuse a symlink at the device directory and tighten permissions even
        // if the directory already existed.
        var st = stat()
        guard lstat(dir.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid() else {
            throw DeviceKeyError.failed("\(dir.path) isn't a private directory owned by you.")
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let mlKemFile = dir.appendingPathComponent("mlkem768.se")
        let p256File = dir.appendingPathComponent("p256.se")
        let hasMlKem = fm.fileExists(atPath: mlKemFile.path)
        let hasP256 = fm.fileExists(atPath: p256File.path)

        if hasMlKem && hasP256 {
            return EnclaveDeviceKey(
                mlKem: try .init(dataRepresentation: Data(contentsOf: mlKemFile)),
                p256: try .init(dataRepresentation: Data(contentsOf: p256File)),
                dir: dir)
        }
        // Never silently overwrite a partial device key pair or regenerate a
        // fresh key when encrypted SSH keys already exist in the store: doing
        // so would permanently destroy access to existing `.age` key files.
        let keysDir = dir.deletingLastPathComponent().appendingPathComponent("store/keys")
        let existingAge = (try? fm.contentsOfDirectory(atPath: keysDir.path))?.contains { $0.hasSuffix(".age") } ?? false
        if hasMlKem != hasP256 || existingAge {
            throw DeviceKeyError.failed(
                "This Mac's device key in \(dir.path) is incomplete or missing while encrypted keys exist. "
                + "Refusing to overwrite it so your stored keys aren't lost; restore \(mlKemFile.lastPathComponent) "
                + "and \(p256File.lastPathComponent) from backup, or remove the empty store to start fresh.")
        }
        let mlKem = try SecureEnclave.MLKEM768.PrivateKey(accessControl: userPresenceAccessControl())
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: userPresenceAccessControl())
        try writePrivateFile(mlKem.dataRepresentation, to: mlKemFile)
        try writePrivateFile(p256.dataRepresentation, to: p256File)
        return EnclaveDeviceKey(mlKem: mlKem, p256: p256, dir: dir)
    }

    func decapsulate(mlKemCiphertext: Data, p256Point: Data, context: LAContext) throws -> (Data, Data) {
        // Re-open with the authenticated context so neither operation prompts.
        let mlKem = try SecureEnclave.MLKEM768.PrivateKey(
            dataRepresentation: self.mlKem.dataRepresentation, authenticationContext: context)
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: self.p256.dataRepresentation, authenticationContext: context)

        let pq = try mlKem.decapsulate(mlKemCiphertext).withUnsafeBytes { Data($0) }
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: p256Point)
        let t = try p256.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
        return (pq, t)
    }
}
/// The in-memory session key: the same ML-KEM-768 + P-256 pair, created in
/// the Secure Enclave with no Touch ID requirement (usable only while the Mac
/// is unlocked) and never written anywhere. After one Touch ID unlock, SSH
/// keys are re-wrapped to it, so each signature decrypts in hardware without
/// prompting. Dropping it (on lock) makes those copies unreadable for good.
@available(macOS 26.0, *)
final class SessionKey {
    private let mlKem: SecureEnclave.MLKEM768.PrivateKey
    private let p256: SecureEnclave.P256.KeyAgreement.PrivateKey
    let publicKey: Data
    let created = Date()

    init() throws {
        var error: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &error)
        else { throw DeviceKeyError.failed("access control: \(error!.takeRetainedValue())") }
        mlKem = try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac)
        p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        publicKey = mlKem.publicKey.rawRepresentation + p256.publicKey.x963Representation
    }

    func decapsulate(mlKemCiphertext: Data, p256Point: Data) throws -> (Data, Data) {
        let pq = try mlKem.decapsulate(mlKemCiphertext).withUnsafeBytes { Data($0) }
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: p256Point)
        let t = try p256.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
        return (pq, t)
    }
}
#endif
