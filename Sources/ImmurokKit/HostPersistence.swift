import Foundation

/// Snapshot/restore for `ConfirmationHost`, so replay protection and
/// enrollment survive process restarts. The core stays in-memory and
/// transport-agnostic; consumers decide where snapshots live (the CLI uses
/// a JSON file, a daemon might use nothing at all).
extension ConfirmationHost {
    public struct Snapshot: Codable {
        public var enrolledKeys: [String: Data]
        public var pending: [Pending]

        public struct Pending: Codable {
            public let challenge: Challenge
            public let attempts: Int
        }
    }

    public func snapshot() -> Snapshot {
        Snapshot(
            enrolledKeys: enrolledKeys,
            pending: pending.values.map { .init(challenge: $0.challenge, attempts: $0.attempts) }
        )
    }

    public func restore(_ snapshot: Snapshot) {
        enrolledKeys = snapshot.enrolledKeys
        pending = Dictionary(
            uniqueKeysWithValues: snapshot.pending.map {
                ($0.challenge.id, ConfirmationHost.Pending(challenge: $0.challenge, attempts: $0.attempts))
            }
        )
    }

    public func saveSnapshot(to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(snapshot()).write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    public func loadSnapshot(from url: URL) throws {
        let data = try Data(contentsOf: url)
        restore(try JSONDecoder().decode(Snapshot.self, from: data))
    }
}
