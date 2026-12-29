//
// GroupMemberDeliveryPolicy.swift
// bitchat
//
// Decisions for per-member group delivery. A mesh flood is an attempt, not
// an acknowledgement. Retries wait out a cooldown so a reconnecting peer
// cannot make the sender rebroadcast on every maintenance tick.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import Foundation

struct GroupMemberDeliverySnapshot: Equatable, Sendable {
    var expected: Set<String>
    var acknowledged: Set<String>

    var outstanding: Set<String> { expected.subtracting(acknowledged) }

    static func tracking(_ fingerprints: some Sequence<String>) -> GroupMemberDeliverySnapshot {
        GroupMemberDeliverySnapshot(expected: Set(fingerprints), acknowledged: [])
    }
}

enum GroupMemberDeliveryPolicy {
    /// Minimum gap between mesh rebroadcasts for the same undelivered member.
    static let retryCooldown: TimeInterval = 20
    /// Minimum gap between acks for the same message. A retry after this
    /// window gets a fresh ack; a duplicate flood inside it does not.
    static let ackRepeatCooldown: TimeInterval = 30

    /// Records one member's ack. A repeat ack is not a new delivery.
    static func acknowledge(
        _ snapshot: GroupMemberDeliverySnapshot,
        fingerprint: String
    ) -> (snapshot: GroupMemberDeliverySnapshot, changed: Bool) {
        guard snapshot.expected.contains(fingerprint),
              !snapshot.acknowledged.contains(fingerprint) else {
            return (snapshot, false)
        }
        var updated = snapshot
        updated.acknowledged.insert(fingerprint)
        return (updated, true)
    }

    /// Members who are reachable and whose last attempt is older than the cooldown.
    /// `lastRetryAt` missing means the member has never been retried.
    static func retryFingerprints(
        outstanding: Set<String>,
        reachable: Set<String>,
        lastRetryAt: [String: Date],
        now: Date
    ) -> Set<String> {
        outstanding.intersection(reachable).filter { fingerprint in
            guard let last = lastRetryAt[fingerprint] else { return true }
            return now.timeIntervalSince(last) >= retryCooldown
        }
    }

    static func shouldSendAck(lastSentAt: Date?, now: Date) -> Bool {
        guard let lastSentAt else { return true }
        return now.timeIntervalSince(lastSentAt) >= ackRepeatCooldown
    }

    /// Aggregate bubble status. Zero expected members (a note to yourself)
    /// stays `.sent`: there is nobody to acknowledge it.
    static func status(
        _ snapshot: GroupMemberDeliverySnapshot,
        now: Date,
        names: [String: String]
    ) -> DeliveryStatus {
        let total = snapshot.expected.count
        let reached = snapshot.acknowledged.intersection(snapshot.expected).count
        guard total > 0 else { return .sent }
        if reached == 0 { return .sent }
        if reached >= total {
            let label = displayNames(snapshot.acknowledged.intersection(snapshot.expected), names: names)
            return .delivered(to: label, at: now)
        }
        return .partiallyDelivered(reached: reached, total: total)
    }

    /// One line per recipient. A check marks a decrypted ack; an ellipsis is
    /// still outstanding. Nicknames are the members' own names, not copy.
    static func recipientLines(
        _ snapshot: GroupMemberDeliverySnapshot,
        names: [String: String]
    ) -> String? {
        guard !snapshot.expected.isEmpty else { return nil }
        let lines = snapshot.expected.sorted().map { fingerprint -> String in
            let name = names[fingerprint].flatMap { $0.isEmpty ? nil : $0 } ?? String(fingerprint.prefix(8))
            let mark = snapshot.acknowledged.contains(fingerprint) ? "✓" : "…"
            return "\(name) \(mark)"
        }
        return lines.joined(separator: "\n")
    }

    private static func displayNames(_ fingerprints: Set<String>, names: [String: String]) -> String {
        let labels = fingerprints.sorted().map { fingerprint in
            names[fingerprint].flatMap { $0.isEmpty ? nil : $0 } ?? String(fingerprint.prefix(8))
        }
        return labels.joined(separator: ", ")
    }
}
