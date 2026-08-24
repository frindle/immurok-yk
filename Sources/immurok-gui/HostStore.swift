import Foundation
import ImmurokKit

/// Where the GUI keeps host state.
///
/// Deliberately byte-identical to the CLI's layout — `<store>/host.json`,
/// default `~/.immurok-yk` — so the two front ends share one enrollment set
/// and one set of pending challenges. Enroll in the GUI, then
/// `immurok challenge --key-id …` in a terminal, and it just works.
///
/// `ConfirmationHost` is explicitly not thread-safe (see its doc comment), so
/// every call here happens on the main thread: panels do their card I/O on a
/// background task and hop back to main before touching the store.
enum HostStore {
    private static let directoryKey = "storeDirectory"

    static var defaultDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".immurok-yk")
    }

    static var directory: URL {
        get {
            guard let path = UserDefaults.standard.string(forKey: directoryKey),
                  !path.isEmpty else { return defaultDirectory }
            return URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        }
        set { UserDefaults.standard.set(newValue.path, forKey: directoryKey) }
    }

    static var isUsingDefaultDirectory: Bool {
        (UserDefaults.standard.string(forKey: directoryKey) ?? "").isEmpty
    }

    static func resetDirectory() {
        UserDefaults.standard.removeObject(forKey: directoryKey)
    }

    /// `~`-shortened for display, matching how the CLI documents `--store`.
    static var displayPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let path = directory.path
        return path.hasPrefix(home) ? "~" + path.dropFirst(home.count) : path
    }

    static var hostStateURL: URL {
        directory.appendingPathComponent("host.json")
    }

    static func load(ttl: TimeInterval = 30) throws -> ConfirmationHost {
        let host = ConfirmationHost(ttl: ttl)
        let url = hostStateURL
        if FileManager.default.fileExists(atPath: url.path) {
            try host.loadSnapshot(from: url)
        }
        return host
    }

    static func save(_ host: ConfirmationHost) throws {
        try host.saveSnapshot(to: hostStateURL)
    }

    struct KeySummary {
        let keyId: String
        let publicKey: Data
    }

    /// Reads the persisted snapshot for the menu. Returns an error string
    /// rather than throwing: a corrupt or unreadable store must still leave a
    /// usable menu (with the problem visible in it), never take the app down.
    static func enrolled() -> (keys: [KeySummary], error: String?) {
        do {
            let host = try load()
            let keys = host.enrolledKeyIds.compactMap { id -> KeySummary? in
                guard let publicKey = host.enrolledPublicKey(keyId: id) else { return nil }
                return KeySummary(keyId: id, publicKey: publicKey)
            }
            return (keys, nil)
        } catch {
            return ([], describe(error))
        }
    }

    /// Enrolls a key into the persisted store. Main thread only.
    static func enroll(keyId: String, publicKey: Data) throws {
        let host = try load()
        try host.enroll(keyId: keyId, publicKey: publicKey)
        try save(host)
    }
}
