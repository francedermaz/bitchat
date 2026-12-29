//
// ReliableOfflineMeshTests.swift
// bitchatTests
//
// Regression coverage for per-member group delivery acks. A relay OK is not
// an acknowledgement. These tests do not claim a locked iPhone receives the
// retry, and they do not execute an older client binary.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import CryptoKit
import Foundation
import Testing
@testable import bitchat

struct ReliableOfflineMeshTests {
    private struct TestIdentity {
        let signingKey = Curve25519.Signing.PrivateKey()
        let fingerprint: String

        init(seed: UInt8) {
            fingerprint = Data(repeating: seed, count: 32).hexEncodedString()
        }

        func sign(_ data: Data) -> Data? {
            try? signingKey.signature(for: data)
        }
    }

    private let groupID = Data((0..<16).map { UInt8($0 + 1) })
    private let key = Data(repeating: 0x42, count: 32)
    private let alice = TestIdentity(seed: 0x11)
    private let bob = TestIdentity(seed: 0x22)

    @Test func deliveryAckRoundTripsUnderTheGroupKey() throws {
        let sealed = try #require(GroupDeliveryAck.seal(
            messageID: "msg-1",
            ackerFingerprint: bob.fingerprint,
            groupID: groupID,
            epoch: 3,
            key: key,
            sign: bob.sign
        ))
        let envelope = try #require(GroupMessageEnvelope.decode(sealed))
        #expect(envelope.isDeliveryAck)
        #expect(!envelope.isSilentTelemetry)
        #expect(envelope.epoch == 3)

        let opened = try #require(GroupDeliveryAck.open(envelope, key: key))
        #expect(opened.messageID == "msg-1")
        #expect(opened.ackerFingerprint == bob.fingerprint)
        let content = GroupDeliveryAck.signingContent(
            groupID: groupID,
            epoch: 3,
            messageID: opened.messageID,
            ackerFingerprint: Data(hexString: opened.ackerFingerprint) ?? Data()
        )
        #expect(GroupCrypto.verify(signature: opened.signature, for: content, publicKey: bob.signingKey.publicKey.rawRepresentation))
        #expect(!GroupCrypto.verify(signature: opened.signature, for: content, publicKey: alice.signingKey.publicKey.rawRepresentation))
    }

    @Test func chatEnvelopeIsNotAnAckAndAckBodyIsNotAChatMessage() throws {
        let chat = try GroupCrypto.sealMessage(
            content: "summit at noon",
            messageID: "msg-chat",
            senderNickname: "alice",
            senderSigningKey: alice.signingKey.publicKey.rawRepresentation,
            timestampMs: 1_750_000_000_000,
            groupID: groupID,
            epoch: 1,
            key: key,
            sign: alice.sign
        )
        let chatEnvelope = try #require(GroupMessageEnvelope.decode(chat))
        #expect(!chatEnvelope.isDeliveryAck)
        #expect(GroupDeliveryAck.open(chatEnvelope, key: key) == nil)

        let ack = try #require(GroupDeliveryAck.seal(
            messageID: "msg-ack",
            ackerFingerprint: bob.fingerprint,
            groupID: groupID,
            epoch: 1,
            key: key,
            sign: bob.sign
        ))
        let ackEnvelope = try #require(GroupMessageEnvelope.decode(ack))
        // Same AAD, so the group key opens the box. The body is not a chat
        // message, which is how an older client drops the packet instead of
        // treating it as a key mismatch.
        #expect(throws: GroupCryptoError.malformedPayload) {
            try GroupCrypto.openMessage(ackEnvelope, key: key)
        }
        #expect(throws: GroupCryptoError.decryptionFailed) {
            try GroupCrypto.openMessage(ackEnvelope, key: Data(repeating: 0x99, count: 32))
        }
    }

    @Test func ackSealRejectsControlCharactersAndTheWrongKey() throws {
        #expect(GroupDeliveryAck.seal(
            messageID: "bad\nid",
            ackerFingerprint: bob.fingerprint,
            groupID: groupID,
            epoch: 1,
            key: key,
            sign: bob.sign
        ) == nil)
        let sealed = try #require(GroupDeliveryAck.seal(
            messageID: "msg-2",
            ackerFingerprint: bob.fingerprint,
            groupID: groupID,
            epoch: 1,
            key: key,
            sign: bob.sign
        ))
        let envelope = try #require(GroupMessageEnvelope.decode(sealed))
        #expect(GroupDeliveryAck.open(envelope, key: Data(repeating: 0x07, count: 32)) == nil)
    }

    @Test func memberAcksAreIdempotentAndStatusCountsOnlyExpectedMembers() {
        var snapshot = GroupMemberDeliverySnapshot.tracking(["bob", "cara"])
        let first = GroupMemberDeliveryPolicy.acknowledge(snapshot, fingerprint: "bob")
        #expect(first.changed)
        snapshot = first.snapshot
        let repeatAck = GroupMemberDeliveryPolicy.acknowledge(snapshot, fingerprint: "bob")
        #expect(!repeatAck.changed)
        let stranger = GroupMemberDeliveryPolicy.acknowledge(snapshot, fingerprint: "dana")
        #expect(!stranger.changed)
        #expect(stranger.snapshot.acknowledged == ["bob"])

        let names = ["bob": "Bob", "cara": ""]
        let now = Date(timeIntervalSince1970: 1_000)
        #expect(GroupMemberDeliveryPolicy.status(
            GroupMemberDeliverySnapshot.tracking([]),
            now: now,
            names: names
        ) == .sent)
        #expect(GroupMemberDeliveryPolicy.status(snapshot, now: now, names: names) == .partiallyDelivered(reached: 1, total: 2))
        let done = GroupMemberDeliveryPolicy.acknowledge(snapshot, fingerprint: "cara").snapshot
        if case .delivered(let to, _) = GroupMemberDeliveryPolicy.status(done, now: now, names: names) {
            #expect(to.contains("Bob"))
            #expect(to.contains(String("cara".prefix(8))) || to.contains("cara"))
        } else {
            Issue.record("Expected every expected member to count as delivered")
        }
        let lines = GroupMemberDeliveryPolicy.recipientLines(snapshot, names: names)
        #expect(lines == "Bob ✓\ncara …")
        #expect(GroupMemberDeliveryPolicy.recipientLines(GroupMemberDeliverySnapshot.tracking([]), names: names) == nil)
    }

    @Test func retriesAndAcksWaitOutTheirCooldowns() {
        let now = Date(timeIntervalSince1970: 5_000)
        let outstanding: Set<String> = ["bob", "cara"]
        let due = GroupMemberDeliveryPolicy.retryFingerprints(
            outstanding: outstanding,
            reachable: ["bob"],
            lastRetryAt: ["bob": now.addingTimeInterval(-19)],
            now: now
        )
        #expect(due.isEmpty)
        let ready = GroupMemberDeliveryPolicy.retryFingerprints(
            outstanding: outstanding,
            reachable: ["bob", "erin"],
            lastRetryAt: ["bob": now.addingTimeInterval(-20)],
            now: now
        )
        #expect(ready == ["bob"])
        #expect(GroupMemberDeliveryPolicy.shouldSendAck(lastSentAt: nil, now: now))
        #expect(!GroupMemberDeliveryPolicy.shouldSendAck(lastSentAt: now.addingTimeInterval(-29), now: now))
        #expect(GroupMemberDeliveryPolicy.shouldSendAck(lastSentAt: now.addingTimeInterval(-30), now: now))
    }

    @Test @MainActor
    func nostrConfirmationKeepsMeshDeliveryAndLegacyEntriesStillClear() throws {
        let keychain = MockKeychain()
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("reliable-mesh-nost-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("group_outbox.sealed")
        let suiteName = "reliable-mesh-nost-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent())
        }
        let store = GroupOutboxStore(
            keychain: keychain,
            fileURL: fileURL,
            defaults: defaults,
            notificationCenter: NotificationCenter(),
            loadSynchronously: true
        )
        _ = store.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "tracked",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [alice.fingerprint, bob.fingerprint],
            hadMeshDeliveryAtSend: false,
            createdAt: Date(),
            meshRecipientFingerprints: [alice.fingerprint, bob.fingerprint]
        ))
        let first = store.markDelivered(messageID: "tracked", groupID: groupID, memberFingerprint: alice.fingerprint)
        #expect(first.shouldMarkSent == false)
        #expect(store.entries.count == 1)
        let rest = store.markDelivered(messageID: "tracked", groupID: groupID, memberFingerprint: bob.fingerprint)
        #expect(rest.shouldMarkSent == false)
        #expect(store.entries.first?.pendingMemberFingerprints.isEmpty == true)
        #expect(store.entries.first?.meshAckedFingerprints.isEmpty == true)

        _ = store.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "legacy",
            payload: Data("old".utf8),
            pendingMemberFingerprints: [alice.fingerprint],
            hadMeshDeliveryAtSend: false,
            createdAt: Date()
        ))
        let legacy = store.markDelivered(messageID: "legacy", groupID: groupID, memberFingerprint: alice.fingerprint)
        #expect(legacy.shouldMarkSent)
        #expect(legacy.remainingEntry == nil)
        #expect(store.entries.map(\.messageID) == ["tracked"])
    }

    @Test @MainActor
    func meshAttemptCapAndAcksPersistAcrossReloadUntilExpiry() throws {
        let keychain = MockKeychain()
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("reliable-mesh-cap-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("group_outbox.sealed")
        let suiteName = "reliable-mesh-cap-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent())
        }
        let store = GroupOutboxStore(
            keychain: keychain,
            fileURL: fileURL,
            defaults: defaults,
            notificationCenter: NotificationCenter(),
            loadSynchronously: true
        )
        let created = Date(timeIntervalSince1970: 1_700_000_000)
        _ = store.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "persist",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [bob.fingerprint],
            hadMeshDeliveryAtSend: true,
            hadAnyNostrConfirmation: true,
            createdAt: created,
            meshRecipientFingerprints: [alice.fingerprint, bob.fingerprint]
        ))
        for _ in 0..<GroupOutboxStore.maxMeshDeliveryAttempts {
            store.recordMeshAttempts(messageID: "persist", groupID: groupID, fingerprints: [bob.fingerprint])
        }
        #expect(store.entries.first?.meshAttemptsByMember[bob.fingerprint] == GroupOutboxStore.maxMeshDeliveryAttempts)
        _ = store.acknowledgeMeshMember(messageID: "persist", groupID: groupID, memberFingerprint: alice.fingerprint)
        AppSupportFileStore.drainPendingWrites()

        let reloaded = GroupOutboxStore(
            keychain: keychain,
            fileURL: fileURL,
            defaults: defaults,
            notificationCenter: NotificationCenter(),
            loadSynchronously: true
        )
        let restored = try #require(reloaded.entries.first)
        #expect(restored.meshAckedFingerprints == [alice.fingerprint])
        #expect(restored.meshAttemptsByMember[bob.fingerprint] == GroupOutboxStore.maxMeshDeliveryAttempts)
        #expect(restored.hadAnyNostrConfirmation)
        let expired = reloaded.prune(
            now: created.addingTimeInterval(GroupOutboxStore.messageTTLSeconds + 5),
            validMembersByGroupID: [groupID: [alice.fingerprint, bob.fingerprint]]
        )
        #expect(expired.isEmpty)
        #expect(reloaded.entries.isEmpty)

        _ = reloaded.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "unacked",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [],
            hadMeshDeliveryAtSend: false,
            hadAnyNostrConfirmation: true,
            createdAt: created,
            meshRecipientFingerprints: [bob.fingerprint]
        ))
        // enqueue refuses an empty Nostr pending set, so seed through a pending member then clear it via relay OK.
        #expect(reloaded.entries.isEmpty)
        _ = reloaded.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "unacked",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [bob.fingerprint],
            hadMeshDeliveryAtSend: false,
            createdAt: created,
            meshRecipientFingerprints: [bob.fingerprint]
        ))
        _ = reloaded.markDelivered(messageID: "unacked", groupID: groupID, memberFingerprint: bob.fingerprint)
        let failed = reloaded.prune(
            now: created.addingTimeInterval(GroupOutboxStore.messageTTLSeconds + 5),
            validMembersByGroupID: [groupID: [bob.fingerprint]]
        )
        #expect(failed.map(\.messageID) == ["unacked"])
        #expect(reloaded.entries.isEmpty)
    }

    @Test @MainActor
    func duplicateGroupMessageIDsDoNotInsertASecondRow() {
        let store = ConversationStore()
        let peerID = PeerID(groupID: groupID)
        let message = BitchatMessage(
            id: "same-id",
            sender: "bob",
            content: "once",
            timestamp: Date(),
            isRelay: false,
            isPrivate: true,
            senderPeerID: PeerID(str: String(bob.fingerprint.prefix(16)))
        )
        #expect(store.append(message, to: .directPeer(peerID)))
        #expect(!store.append(message, to: .directPeer(peerID)))
        #expect(store.conversationsByID[.directPeer(peerID)]?.messages.count == 1)
    }

    @Test @MainActor
    func outboxRecordsMeshAcksAndLegacyEntriesStayFloodOnce() throws {
        let keychain = MockKeychain()
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("reliable-mesh-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("group_outbox.sealed")
        let suiteName = "reliable-mesh-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent())
        }
        let store = GroupOutboxStore(
            keychain: keychain,
            fileURL: fileURL,
            defaults: defaults,
            notificationCenter: NotificationCenter(),
            loadSynchronously: true
        )
        let entry = GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "queued",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [alice.fingerprint, bob.fingerprint],
            hadMeshDeliveryAtSend: true,
            createdAt: Date(),
            meshRecipientFingerprints: [alice.fingerprint, bob.fingerprint],
            meshAckedFingerprints: []
        )
        _ = store.enqueue(entry)
        #expect(store.acknowledgeMeshMember(messageID: "queued", groupID: groupID, memberFingerprint: "stranger") == nil)
        let first = try #require(store.acknowledgeMeshMember(
            messageID: "queued",
            groupID: groupID,
            memberFingerprint: bob.fingerprint
        ))
        #expect(first.changed)
        #expect(first.reached == 1)
        #expect(first.total == 2)
        let second = try #require(store.acknowledgeMeshMember(
            messageID: "queued",
            groupID: groupID,
            memberFingerprint: bob.fingerprint
        ))
        #expect(!second.changed)

        let departed = store.prune(
            now: Date(),
            validMembersByGroupID: [groupID: [alice.fingerprint]]
        )
        #expect(departed.isEmpty)
        #expect(store.entries.first?.meshRecipientFingerprints == [alice.fingerprint])
        #expect(store.entries.first?.meshAckedFingerprints.isEmpty == true)

        let encoded = try JSONEncoder().encode(entry)
        var object = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        object.removeValue(forKey: "meshRecipientFingerprints")
        object.removeValue(forKey: "meshAckedFingerprints")
        let legacy = try JSONSerialization.data(withJSONObject: object)
        let decoded = try JSONDecoder().decode(GroupOutboxStore.Entry.self, from: legacy)
        #expect(decoded.meshRecipientFingerprints.isEmpty)
        #expect(decoded.meshAckedFingerprints.isEmpty)
        #expect(decoded.messageID == "queued")
    }

    @Test @MainActor
    func stealthModeKeepsMeshOutboxInMemoryOnly() throws {
        let keychain = MockKeychain()
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("reliable-mesh-stealth-\(UUID().uuidString)", isDirectory: true)
        let fileURL = directory.appendingPathComponent("group_outbox.sealed")
        let suiteName = "reliable-mesh-stealth-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        let center = NotificationCenter()
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            try? FileManager.default.removeItem(at: directory)
        }
        PrivacyModeSettings.setMode(.stealth, in: defaults, notificationCenter: center)
        let store = GroupOutboxStore(
            keychain: keychain,
            fileURL: fileURL,
            defaults: defaults,
            notificationCenter: center,
            loadSynchronously: true
        )
        _ = store.enqueue(GroupOutboxStore.Entry(
            groupID: groupID,
            messageID: "ram",
            payload: Data("sealed".utf8),
            pendingMemberFingerprints: [bob.fingerprint],
            hadMeshDeliveryAtSend: false,
            createdAt: Date(),
            meshRecipientFingerprints: [bob.fingerprint]
        ))
        AppSupportFileStore.drainPendingWrites()
        #expect(store.entries.map(\.messageID) == ["ram"])
        #expect(store.entries.first?.meshRecipientFingerprints == [bob.fingerprint])
        #expect(!FileManager.default.fileExists(atPath: fileURL.path))
    }
}

