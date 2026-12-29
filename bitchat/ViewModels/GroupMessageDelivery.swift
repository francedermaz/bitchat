import BitFoundation
import BitLogger
import Foundation

/// Seals outgoing chat and crew payloads and tracks their delivery. Text and
/// check-ins without a location share a durable queue. Precise locations
/// travel directly and never enter the queue.
@MainActor
final class GroupMessageDelivery {
    private struct DeliveryID: Hashable {
        let groupID: Data
        let messageID: String
        let fingerprint: String
    }

    private weak var context: (any ChatGroupContext)?
    private let scheduleRetry: ChatGroupCoordinator.RetryScheduler
    private let crewRadarStore: CrewRadarStore
    private let requestFlush: @MainActor (Date) -> Void
    private var inFlightDeliveries: Set<DeliveryID> = []
    private var retryTask: Task<Void, Never>?
    private var wipeGeneration: UInt64 = 0
    /// Per-message mesh ack ledger. The outbox copy survives relaunch; this
    /// one drives the bubble and the retry cooldown for the current process.
    private var meshLedgers: [String: GroupMemberDeliverySnapshot] = [:]
    private var meshRetryAt: [DeliveryID: Date] = [:]
    private var memberDeliveryLines: [String: String] = [:]
    /// Cached bidirectional Ed25519 + BIP-340 Schnorr proof binding our current
    /// signing key and Nostr identity, regenerated whenever either key changes.
    private var cachedSignedNostrBinding: (signingKey: Data, nostrPubkeyHex: String, binding: GroupCrypto.SignedNostrBinding)?

    init(
        context: (any ChatGroupContext)?,
        scheduleRetry: @escaping ChatGroupCoordinator.RetryScheduler,
        crewRadarStore: CrewRadarStore = .shared,
        requestFlush: @escaping @MainActor (Date) -> Void
    ) {
        self.context = context
        self.scheduleRetry = scheduleRetry
        self.crewRadarStore = crewRadarStore
        self.requestFlush = requestFlush
    }

    deinit {
        retryTask?.cancel()
    }

    func resetForPanic() {
        wipeGeneration &+= 1
        retryTask?.cancel()
        retryTask = nil
        inFlightDeliveries.removeAll()
        meshLedgers.removeAll()
        meshRetryAt.removeAll()
        memberDeliveryLines.removeAll()
        lastAckSentAt.removeAll()
        cachedSignedNostrBinding = nil
        context?.groupOutboxStore?.wipe()
    }

    /// The winning key can replace a local key without increasing the epoch.
    /// No pending envelope sealed with the losing key can still be opened.
    func discardSupersededMessages(forGroupID groupID: Data) {
        guard let outbox = context?.groupOutboxStore else { return }
        let obsolete = outbox.entries.filter { $0.groupID == groupID }
        outbox.removeGroup(withID: groupID)
        for entry in obsolete where !entry.hadMeshDelivery && !entry.hadAnyNostrConfirmation {
            markGroupMessageFailed(entry.messageID)
        }
    }

    // MARK: - Sending

    /// Floods the mesh and queues a Nostr copy for every other member. The
    /// local echo is `.sent` when a member is on mesh (or nobody else is in
    /// the group), else `.sending` until the first relay `OK` or the first
    /// encrypted member ack. A mesh flood is not itself an acknowledgement.
    func sendGroupMessage(_ content: String, to groupPeerID: PeerID) {
        guard let context, !content.isEmpty, content.count <= TransportConfig.maxMessageLength else { return }
        guard let group = context.groupStore.group(for: groupPeerID),
              let key = context.groupStore.key(forGroupID: group.groupID) else {
            // The person is inside the group thread; the error belongs there,
            // not on the active public timeline.
            context.addLocalPrivateSystemMessage(
                String(localized: "system.group.unknown", comment: "System message when sending into an unknown group"),
                to: groupPeerID
            )
            return
        }

        let messageID = UUID().uuidString
        let timestamp = Date()
        let payload: Data
        do {
            payload = try GroupCrypto.sealMessage(
                content: content,
                messageID: messageID,
                senderNickname: context.nickname,
                senderSigningKey: context.mySigningPublicKey(),
                senderNostrBinding: currentSignedNostrBinding(),
                timestampMs: UInt64(timestamp.timeIntervalSince1970 * 1000),
                groupID: group.groupID,
                epoch: group.epoch,
                key: key,
                sign: { [weak context] data in context?.signWithNoiseKey(data) }
            )
        } catch {
            SecureLogger.error("Failed to seal group message: \(error)", category: .encryption)
            context.addLocalPrivateSystemMessage(
                String(localized: "system.group.send_failed", comment: "System message when sealing a group message fails"),
                to: groupPeerID
            )
            return
        }

        let myFingerprint = context.myNoiseFingerprint()
        let otherMembers = group.members.filter { $0.fingerprint != myFingerprint }
        rememberMeshRecipients(messageID: messageID, members: otherMembers, group: group)
        let anyMeshConnected = otherMembers.contains { context.connectedPeerID(forFingerprint: $0.fingerprint) != nil }
        let hasDurableOutbox = context.groupOutboxStore != nil
        // When nobody is on BLE mesh right now, start in `.sending`: the
        // message waits in the outbox until a DM relay confirms NIP-01 `OK`,
        // which may first need a member's Nostr pubkey to be learned. An
        // unconfirmed entry is marked `.failed` when it expires, so it must
        // not start as `.sent`, which group chats hide. Same rule as
        // `sendCrewCheckIn`.
        let initialStatus: DeliveryStatus = (hasDurableOutbox && !anyMeshConnected && !otherMembers.isEmpty) ? .sending : .sent

        let message = BitchatMessage(
            id: messageID,
            sender: context.nickname,
            content: content,
            timestamp: timestamp,
            isRelay: false,
            originalSender: nil,
            isPrivate: true,
            recipientNickname: group.name,
            senderPeerID: context.myPeerID,
            mentions: nil,
            deliveryStatus: initialStatus
        )
        context.groupStore.markLocallyParticipated(groupID: group.groupID)
        context.appendPrivateMessage(message, to: groupPeerID)
        context.broadcastGroupMessagePayload(payload)

        enqueueNostrFanout(
            sealed: payload,
            messageID: messageID,
            groupID: group.groupID,
            otherMembers: otherMembers,
            hadMeshDelivery: anyMeshConnected,
            timestamp: timestamp
        )
    }

    /// Broadcasts a silent, sender-signed, end-to-end encrypted Crew Radar location pin
    /// over BLE mesh + Nostr to all members of `groupPeerID`.
    func sendCrewLocationBeacon(_ beacon: CrewLocationBeacon, to groupPeerID: PeerID) {
        guard let context, !context.isStealthMode,
              let group = context.groupStore.group(for: groupPeerID),
              let key = context.groupStore.key(forGroupID: group.groupID) else {
            return
        }
        let messageID = UUID().uuidString
        let timestamp = Date()
        let timestampMs = UInt64(max(0, timestamp.timeIntervalSince1970 * 1000))
        let signingKey = context.mySigningPublicKey()
        guard signingKey.count == 32 else { return }

        guard let sealed = try? GroupCrypto.sealMessage(
            content: "",
            messageID: messageID,
            senderNickname: context.nickname,
            senderSigningKey: signingKey,
            senderNostrBinding: currentSignedNostrBinding(),
            crewLocation: beacon,
            crewCheckIn: nil,
            timestampMs: timestampMs,
            groupID: group.groupID,
            epoch: group.epoch,
            key: key,
            sign: { [weak context] data in context?.signWithNoiseKey(data) }
        ) else {
            return
        }

        let myFingerprint = context.myNoiseFingerprint()

        context.groupStore.markLocallyParticipated(groupID: group.groupID)
        crewRadarStore.recordTelemetry(
            groupID: group.groupID,
            memberFingerprint: myFingerprint,
            nickname: context.nickname,
            location: beacon,
            checkIn: nil,
            timestamp: timestamp
        )
        context.broadcastGroupMessagePayload(sealed)
        // Privacy invariant: exact GPS coordinates are RAM-only and must never
        // be persisted in `GroupOutboxStore` on disk or retried hours past TTL.
        sendDirectNostrFanout(sealed: sealed, group: group)
    }

    /// Broadcasts a structured Crew Check-In (e.g. Safe / Moving / Meetup / SOS)
    /// with optional encrypted GPS pin over BLE mesh + Nostr.
    func sendCrewCheckIn(
        _ status: CrewCheckInStatus,
        location: CrewLocationBeacon? = nil,
        to groupPeerID: PeerID
    ) {
        guard let context, let group = context.groupStore.group(for: groupPeerID),
              let key = context.groupStore.key(forGroupID: group.groupID) else {
            return
        }
        let messageID = UUID().uuidString
        let timestamp = Date()
        let timestampMs = UInt64(max(0, timestamp.timeIntervalSince1970 * 1000))
        let signingKey = context.mySigningPublicKey()
        guard signingKey.count == 32 else { return }

        let safeLocation = context.isStealthMode ? nil : location
        let checkIn = CrewCheckInPayload(status: status, batteryPercent: safeLocation?.batteryPercent)
        var text = status.fallbackText
        if let battery = checkIn.batteryPercent {
            text += " · \(battery)%"
        }

        guard let sealed = try? GroupCrypto.sealMessage(
            content: text,
            messageID: messageID,
            senderNickname: context.nickname,
            senderSigningKey: signingKey,
            senderNostrBinding: currentSignedNostrBinding(),
            crewLocation: safeLocation,
            crewCheckIn: checkIn,
            timestampMs: timestampMs,
            groupID: group.groupID,
            epoch: group.epoch,
            key: key,
            sign: { [weak context] data in context?.signWithNoiseKey(data) }
        ) else {
            return
        }

        let myFingerprint = context.myNoiseFingerprint()
        let otherMembers = group.members.filter { $0.fingerprint != myFingerprint }
        rememberMeshRecipients(messageID: messageID, members: otherMembers, group: group)
        let anyMeshConnected = otherMembers.contains { context.connectedPeerID(forFingerprint: $0.fingerprint) != nil }
        let nostrTargetPubkeys = otherMembers.compactMap { context.resolvedNostrPubkeyHex(for: $0) }
        let anyNostrRoute = !nostrTargetPubkeys.isEmpty
        let hasDurableOutbox = safeLocation == nil && context.groupOutboxStore != nil
        let canAttemptConfirmedDirectNostr = safeLocation != nil && anyNostrRoute && context.isNostrDMRelayConnected()
        let initialStatus: DeliveryStatus
        if otherMembers.isEmpty || anyMeshConnected {
            initialStatus = .sent
        } else if hasDurableOutbox || canAttemptConfirmedDirectNostr || (safeLocation == nil && anyNostrRoute) {
            initialStatus = .sending
        } else {
            initialStatus = .failed(
                reason: String(
                    localized: "content.delivery.reason.not_delivered",
                    comment: "Failure reason shown when the router gave up delivering a message"
                )
            )
        }

        crewRadarStore.recordTelemetry(
            groupID: group.groupID,
            memberFingerprint: myFingerprint,
            nickname: context.nickname,
            location: safeLocation,
            checkIn: checkIn,
            timestamp: timestamp
        )

        let localMessage = BitchatMessage(
            id: messageID,
            sender: context.nickname,
            content: text,
            timestamp: timestamp,
            isRelay: false,
            isPrivate: true,
            recipientNickname: group.name,
            senderPeerID: context.myPeerID,
            deliveryStatus: initialStatus
        )
        context.groupStore.markLocallyParticipated(groupID: group.groupID)
        _ = context.appendPrivateMessage(localMessage, to: groupPeerID)
        context.broadcastGroupMessagePayload(sealed)
        if safeLocation != nil {
            // Privacy invariant: check-ins carrying exact GPS coordinates are
            // sent immediately in RAM only (never written to disk outbox) and
            // are not marked delivered because a relay accepted the gift wrap.
            noteInitialMeshAttempt(messageID: messageID, groupID: group.groupID, members: otherMembers, now: timestamp)
            if canAttemptConfirmedDirectNostr {
                sendConfirmedDirectNostrFanout(
                    sealed: sealed,
                    messageID: messageID,
                    recipientPubkeys: nostrTargetPubkeys,
                    hadMeshDelivery: anyMeshConnected
                )
            }
        } else {
            enqueueNostrFanout(
                sealed: sealed,
                messageID: messageID,
                groupID: group.groupID,
                otherMembers: otherMembers,
                hadMeshDelivery: anyMeshConnected,
                timestamp: timestamp
            )
        }
    }

    // MARK: - Durable delivery

    /// Re-offer locally queued messages when a group member comes back into
    /// range. Tracked mesh recipients are retried only while under the attempt
    /// cap and outside the cooldown, one broadcast per flush. Legacy entries
    /// with no mesh recipient set keep the old single flood.
    func flushPendingMeshDeliveries(now: Date) {
        guard let context, let outbox = context.groupOutboxStore, !outbox.entries.isEmpty else { return }
        var connectedMembersByGroup: [Data: Set<String>] = [:]
        var sentIDsByGroup: [Data: Set<String>] = [:]
        var attemptsByMessage: [(messageID: String, groupID: Data, fingerprints: Set<String>)] = []
        for entry in outbox.entries {
            guard now.timeIntervalSince(entry.createdAt) <= GroupOutboxStore.messageTTLSeconds,
                  let group = context.groupStore.group(withID: entry.groupID),
                  entry.epoch == group.epoch else { continue }
            restoreMeshLedgerIfNeeded(messageID: entry.messageID, group: group, now: now)
            if connectedMembersByGroup[group.groupID] == nil {
                connectedMembersByGroup[group.groupID] = Set(group.members.compactMap { member in
                    context.connectedPeerID(forFingerprint: member.fingerprint) == nil ? nil : member.fingerprint
                })
            }
            guard let connected = connectedMembersByGroup[group.groupID] else { continue }
            let meshTracked = !entry.meshRecipientFingerprints.isEmpty
            let legacyFirstFlood = !meshTracked
                && !entry.hadMeshDelivery
                && !entry.pendingMemberFingerprints.isDisjoint(with: connected)
            let outstanding = entry.meshRecipientFingerprints.subtracting(entry.meshAckedFingerprints)
            let eligible = Set(outstanding.filter { fingerprint in
                (entry.meshAttemptsByMember[fingerprint] ?? 0) < GroupOutboxStore.maxMeshDeliveryAttempts
            })
            var lastRetry: [String: Date] = [:]
            for fingerprint in eligible {
                let key = DeliveryID(groupID: entry.groupID, messageID: entry.messageID, fingerprint: fingerprint)
                if let at = meshRetryAt[key] { lastRetry[fingerprint] = at }
            }
            let due = GroupMemberDeliveryPolicy.retryFingerprints(
                outstanding: eligible,
                reachable: connected,
                lastRetryAt: lastRetry,
                now: now
            )
            guard legacyFirstFlood || !due.isEmpty else { continue }
            context.broadcastGroupMessagePayload(entry.payload)
            sentIDsByGroup[entry.groupID, default: []].insert(entry.messageID)
            let attempted = meshTracked ? due : Set<String>()
            if !attempted.isEmpty {
                attemptsByMessage.append((entry.messageID, entry.groupID, attempted))
            }
            for fingerprint in attempted {
                let key = DeliveryID(groupID: entry.groupID, messageID: entry.messageID, fingerprint: fingerprint)
                meshRetryAt[key] = now
            }
            let firstMeshFlood = meshTracked && !entry.hadMeshDelivery && !due.isEmpty
            if entry.meshAckedFingerprints.isEmpty && !entry.hadAnyNostrConfirmation && (legacyFirstFlood || firstMeshFlood) {
                context.setPrivateMessageDeliveryStatus(.sent, forMessageID: entry.messageID)
            }
        }
        outbox.markMeshDeliveries(sentIDsByGroup)
        for attempt in attemptsByMessage {
            outbox.recordMeshAttempts(
                messageID: attempt.messageID,
                groupID: attempt.groupID,
                fingerprints: attempt.fingerprints
            )
        }
    }

    /// Flushes any queued group Nostr deliveries over currently connected DM
    /// relays. Safe to call on launch, relay reconnect, foreground resume,
    /// periodic sweep, or after learning a member's Nostr pubkey.
    func flushPendingNostrDeliveries(now: Date) {
        guard let context, let outboxStore = context.groupOutboxStore, !outboxStore.entries.isEmpty else { return }

        if context.groupStore.hasCompleteRosterState {
            let myFingerprint = context.myNoiseFingerprint()
            var validMembersByGroupID: [Data: Set<String>] = [:]
            var currentEpochs: [Data: UInt32] = [:]
            for group in context.groupStore.groups {
                currentEpochs[group.groupID] = group.epoch
                validMembersByGroupID[group.groupID] = Set(
                    group.members.filter { $0.fingerprint != myFingerprint }.map(\.fingerprint)
                )
            }
            let expiredFailures = outboxStore.prune(
                now: now, validMembersByGroupID: validMembersByGroupID, currentEpochs: currentEpochs
            )
            for dropped in expiredFailures {
                markGroupMessageFailed(dropped.messageID)
            }
        }

        flushPendingMeshDeliveries(now: now)
        guard context.isNostrDMRelayConnected() else { return }

        let generation = wipeGeneration
        let snapshot = outboxStore.entries
        // Resolve each (group, memberFingerprint) -> Nostr pubkey ONCE per flush
        // instead of scanning `group.members` and querying Keychain/favorites per message.
        var groupCache: [Data: BitchatGroup] = [:]
        var memberPubkeysByGroupID: [Data: [String: String?]] = [:]
        for entry in snapshot {
            let group: BitchatGroup
            if let cached = groupCache[entry.groupID] {
                group = cached
            } else if let fetched = context.groupStore.group(withID: entry.groupID) {
                groupCache[entry.groupID] = fetched
                group = fetched
            } else {
                continue
            }
            guard now.timeIntervalSince(entry.createdAt) <= GroupOutboxStore.messageTTLSeconds,
                  entry.epoch == group.epoch else { continue }
            var pubkeysByFP: [String: String?]
            if let cachedMap = memberPubkeysByGroupID[entry.groupID] {
                pubkeysByFP = cachedMap
            } else {
                var built: [String: String?] = [:]
                built.reserveCapacity(group.members.count)
                for member in group.members {
                    built[member.fingerprint] = context.resolvedNostrPubkeyHex(for: member)
                }
                memberPubkeysByGroupID[entry.groupID] = built
                pubkeysByFP = built
            }
            for memberFingerprint in entry.pendingMemberFingerprints {
                guard let resolved = pubkeysByFP[memberFingerprint],
                      let pubkeyHex = resolved else {
                    continue
                }
                let deliveryKey = DeliveryID(groupID: entry.groupID, messageID: entry.messageID, fingerprint: memberFingerprint)
                guard inFlightDeliveries.insert(deliveryKey).inserted else { continue }

                context.sendGroupMessageViaNostrConfirmed(entry.payload, toPubkeyHex: pubkeyHex) { [weak self, epoch = entry.epoch] succeeded in
                    guard let self, let context = self.context, self.wipeGeneration == generation else { return }
                    self.inFlightDeliveries.remove(deliveryKey)
                    guard let outboxStore = context.groupOutboxStore,
                          let current = context.groupStore.group(withID: deliveryKey.groupID),
                          current.epoch == epoch, current.isMember(fingerprint: deliveryKey.fingerprint) else { return }
                    if succeeded {
                        let (_, shouldMarkSent) = outboxStore.markDelivered(
                            messageID: deliveryKey.messageID,
                            groupID: deliveryKey.groupID,
                            memberFingerprint: deliveryKey.fingerprint
                        )
                        if shouldMarkSent {
                            context.setPrivateMessageDeliveryStatus(.sent, forMessageID: deliveryKey.messageID)
                        }
                    } else if context.isNostrDMRelayConnected() {
                        // Only burn retry budget when a DM relay was still up
                        // (e.g. relay rejected/timed out); offline drops keep
                        // the entry intact for reconnect.
                        if let dropped = outboxStore.recordRelayAttemptFailure(
                            messageID: deliveryKey.messageID,
                            groupID: deliveryKey.groupID,
                            memberFingerprint: deliveryKey.fingerprint
                        ) {
                            if !dropped.hadMeshDelivery && !dropped.hadAnyNostrConfirmation {
                                self.markGroupMessageFailed(dropped.messageID)
                            }
                        } else {
                            self.scheduleOutboxRetryIfNeeded()
                        }
                    }
                }
            }
        }
    }

    func memberDeliveryDetail(forMessageID messageID: String) -> String? {
        memberDeliveryLines[messageID]
    }

    /// Sends a rate-limited encrypted ack after a group message was accepted.
    /// A duplicate presentation does not create a second row; the ack may
    /// still be repeated once the cooldown has elapsed so a sender retry
    /// can complete.
    func noteAcceptedForAck(group: BitchatGroup, messageID: String, member: GroupMember) {
        guard let context else { return }
        let now = Date()
        guard GroupMemberDeliveryPolicy.shouldSendAck(lastSentAt: lastAckSentAt[messageID], now: now) else { return }
        guard let key = context.groupStore.key(forGroupID: group.groupID),
              let payload = GroupDeliveryAck.seal(
                messageID: messageID,
                ackerFingerprint: context.myNoiseFingerprint(),
                groupID: group.groupID,
                epoch: group.epoch,
                key: key,
                sign: { [weak context] data in context?.signWithNoiseKey(data) }
              ) else { return }
        lastAckSentAt[messageID] = now
        if lastAckSentAt.count > 512 {
            lastAckSentAt.removeAll(keepingCapacity: false)
            lastAckSentAt[messageID] = now
        }
        context.broadcastGroupMessagePayload(payload)
        if let pubkeyHex = context.resolvedNostrPubkeyHex(for: member) {
            context.sendGroupMessageViaNostr(payload, toPubkeyHex: pubkeyHex)
        }
    }

    /// Verifies an inbound delivery ack and moves that member to acknowledged.
    func handleDeliveryAck(_ payload: Data, now: Date) {
        guard let context,
              let envelope = GroupMessageEnvelope.decode(payload),
              envelope.isDeliveryAck,
              let group = context.groupStore.group(withID: envelope.groupID),
              envelope.epoch == group.epoch,
              let key = context.groupStore.key(forGroupID: group.groupID),
              let ack = GroupDeliveryAck.open(envelope, key: key) else { return }
        guard ack.ackerFingerprint != context.myNoiseFingerprint(),
              let member = group.members.first(where: { $0.fingerprint == ack.ackerFingerprint }) else { return }
        let content = GroupDeliveryAck.signingContent(
            groupID: group.groupID,
            epoch: group.epoch,
            messageID: ack.messageID,
            ackerFingerprint: Data(hexString: ack.ackerFingerprint) ?? Data()
        )
        guard GroupCrypto.verify(signature: ack.signature, for: content, publicKey: member.signingKey) else { return }
        restoreMeshLedgerIfNeeded(messageID: ack.messageID, group: group, now: now)
        guard var ledger = meshLedgers[ack.messageID],
              ledger.expected.contains(ack.ackerFingerprint) else { return }
        let result = GroupMemberDeliveryPolicy.acknowledge(ledger, fingerprint: ack.ackerFingerprint)
        guard result.changed else { return }
        ledger = result.snapshot
        meshLedgers[ack.messageID] = ledger
        _ = context.groupOutboxStore?.acknowledgeMeshMember(
            messageID: ack.messageID,
            groupID: group.groupID,
            memberFingerprint: ack.ackerFingerprint
        )
        publishMemberDelivery(messageID: ack.messageID, snapshot: ledger, group: group, now: now, updateStatus: true)
    }

    /// Rebuilds the in-memory ledger from the durable outbox after this
    /// process is relaunched. Retries already read the outbox directly; the
    /// bubble and a late ack need the same sets back in memory.
    private func restoreMeshLedgerIfNeeded(messageID: String, group: BitchatGroup, now: Date) {
        guard meshLedgers[messageID] == nil,
              let entry = context?.groupOutboxStore?.entries.first(where: {
                  $0.groupID == group.groupID && $0.messageID == messageID
              }),
              !entry.meshRecipientFingerprints.isEmpty else {
            if memberDeliveryLines[messageID] == nil, let snapshot = meshLedgers[messageID] {
                memberDeliveryLines[messageID] = GroupMemberDeliveryPolicy.recipientLines(
                    snapshot,
                    names: nicknames(in: group)
                )
            }
            return
        }
        let snapshot = GroupMemberDeliverySnapshot(
            expected: entry.meshRecipientFingerprints,
            acknowledged: entry.meshAckedFingerprints.intersection(entry.meshRecipientFingerprints)
        )
        meshLedgers[messageID] = snapshot
        publishMemberDelivery(
            messageID: messageID,
            snapshot: snapshot,
            group: group,
            now: now,
            updateStatus: !snapshot.acknowledged.isEmpty
        )
    }

    private func publishMemberDelivery(
        messageID: String,
        snapshot: GroupMemberDeliverySnapshot,
        group: BitchatGroup,
        now: Date,
        updateStatus: Bool
    ) {
        let names = nicknames(in: group)
        memberDeliveryLines[messageID] = GroupMemberDeliveryPolicy.recipientLines(snapshot, names: names)
        guard updateStatus else { return }
        context?.setPrivateMessageDeliveryStatus(
            GroupMemberDeliveryPolicy.status(snapshot, now: now, names: names),
            forMessageID: messageID
        )
    }

    private func nicknames(in group: BitchatGroup) -> [String: String] {
        var names: [String: String] = [:]
        names.reserveCapacity(group.members.count)
        for member in group.members where names[member.fingerprint] == nil {
            names[member.fingerprint] = member.nickname
        }
        return names
    }

    private var lastAckSentAt: [String: Date] = [:]

    private func isTrackingMeshRecipients(_ messageID: String) -> Bool {
        meshLedgers[messageID].map { !$0.expected.isEmpty } ?? false
    }

    private func rememberMeshRecipients(messageID: String, members: [GroupMember], group: BitchatGroup) {
        let snapshot = GroupMemberDeliverySnapshot.tracking(members.map(\.fingerprint))
        meshLedgers[messageID] = snapshot
        memberDeliveryLines[messageID] = GroupMemberDeliveryPolicy.recipientLines(snapshot, names: nicknames(in: group))
    }

    /// The send itself is the first attempt for members already on the mesh.
    /// Without this stamp the outbox flush would flood again immediately.
    private func noteInitialMeshAttempt(
        messageID: String,
        groupID: Data,
        members: [GroupMember],
        now: Date
    ) {
        guard let context else { return }
        var connected: Set<String> = []
        for member in members {
            guard context.connectedPeerID(forFingerprint: member.fingerprint) != nil else { continue }
            let key = DeliveryID(groupID: groupID, messageID: messageID, fingerprint: member.fingerprint)
            meshRetryAt[key] = now
            connected.insert(member.fingerprint)
        }
        context.groupOutboxStore?.recordMeshAttempts(messageID: messageID, groupID: groupID, fingerprints: connected)
    }
}

private extension GroupMessageDelivery {
    func scheduleOutboxRetryIfNeeded() {
        guard retryTask == nil else { return }
        let generation = wipeGeneration
        retryTask = scheduleRetry(15) { [weak self] in
            guard let self, self.wipeGeneration == generation, let context = self.context else { return }
            self.retryTask = nil
            withExtendedLifetime(context) { self.requestFlush(Date()) }
        }
    }

    func enqueueNostrFanout(
        sealed: Data,
        messageID: String,
        groupID: Data,
        otherMembers: [GroupMember],
        hadMeshDelivery: Bool,
        timestamp: Date
    ) {
        guard let context, !otherMembers.isEmpty else { return }
        if let outbox = context.groupOutboxStore {
            let evicted = outbox.enqueue(GroupOutboxStore.Entry(
                groupID: groupID,
                messageID: messageID,
                payload: sealed,
                pendingMemberFingerprints: Set(otherMembers.map(\.fingerprint)),
                hadMeshDeliveryAtSend: hadMeshDelivery,
                createdAt: timestamp,
                meshRecipientFingerprints: Set(otherMembers.map(\.fingerprint))
            ))
            for dropped in evicted where !dropped.hadMeshDelivery && !dropped.hadAnyNostrConfirmation && dropped.meshAckedFingerprints.isEmpty {
                markGroupMessageFailed(dropped.messageID)
            }
            noteInitialMeshAttempt(messageID: messageID, groupID: groupID, members: otherMembers, now: timestamp)
            requestFlush(timestamp)
        } else {
            for member in otherMembers {
                if let nostrPeerID = context.nostrReachablePeerID(forFingerprint: member.fingerprint) {
                    context.sendGroupMessageViaNostr(sealed, to: nostrPeerID)
                } else if let pubkeyHex = context.resolvedNostrPubkeyHex(for: member) {
                    context.sendGroupMessageViaNostr(sealed, toPubkeyHex: pubkeyHex)
                }
            }
        }
    }

    // MARK: - Ephemeral delivery

    func sendDirectNostrFanout(sealed: Data, group: BitchatGroup) {
        guard let context, context.isNostrDMRelayConnected() else { return }
        let myFP = context.myNoiseFingerprint()
        let otherMembers = group.members.filter { $0.fingerprint != myFP }
        for member in otherMembers {
            if let pubkeyHex = context.resolvedNostrPubkeyHex(for: member) {
                context.sendGroupMessageViaNostrConfirmed(sealed, toPubkeyHex: pubkeyHex) { _ in }
            }
        }
    }

    func sendConfirmedDirectNostrFanout(
        sealed: Data,
        messageID: String,
        recipientPubkeys: [String],
        hadMeshDelivery: Bool
    ) {
        guard let context, !recipientPubkeys.isEmpty else { return }
        let gen = wipeGeneration
        var remaining = recipientPubkeys.count
        var anyConfirmed = false
        for pubkeyHex in recipientPubkeys {
            context.sendGroupMessageViaNostrConfirmed(sealed, toPubkeyHex: pubkeyHex) { [weak self] accepted in
                guard let self, let context = self.context, self.wipeGeneration == gen else { return }
                remaining -= 1
                if accepted {
                    if !anyConfirmed {
                        anyConfirmed = true
                        // A relay OK is not a recipient ack. Mesh-tracked messages
                        // stay `.sending` until a member's signed ack arrives.
                        if !hadMeshDelivery && !self.isTrackingMeshRecipients(messageID) {
                            context.setPrivateMessageDeliveryStatus(.sent, forMessageID: messageID)
                        }
                    }
                } else if remaining == 0 && !anyConfirmed && !hadMeshDelivery {
                    self.markGroupMessageFailed(messageID)
                }
            }
        }
    }

    func currentSignedNostrBinding() -> GroupCrypto.SignedNostrBinding? {
        guard let context, let identity = context.currentNostrIdentity() else { return nil }
        let signingKey = context.mySigningPublicKey()
        let normalizedHex = identity.publicKeyHex.lowercased()
        if let cached = cachedSignedNostrBinding,
           cached.signingKey == signingKey,
           cached.nostrPubkeyHex == normalizedHex {
            return cached.binding
        }
        guard let binding = GroupCrypto.makeSignedNostrBinding(
            senderSigningKey: signingKey,
            nostrIdentity: identity,
            signWithEd25519: { [weak context] data in context?.signWithNoiseKey(data) }
        ) else {
            return nil
        }
        cachedSignedNostrBinding = (signingKey, normalizedHex, binding)
        return binding
    }

    func markGroupMessageFailed(_ messageID: String) {
        context?.setPrivateMessageDeliveryStatus(
            .failed(reason: String(localized: "content.delivery.reason.not_delivered", comment: "Failure reason shown when the router gave up delivering a message")),
            forMessageID: messageID
        )
    }
}
