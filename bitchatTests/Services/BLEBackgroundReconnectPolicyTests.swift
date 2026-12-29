//
// BLEBackgroundReconnectPolicyTests.swift
// bitchatTests
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import Foundation
import Testing
@testable import bitchat

@Suite("Background BLE reconnect policy")
struct BLEBackgroundReconnectPolicyTests {
    @Test func oneConnectCarriesAutoReconnectWhenTheSystemSupportsIt() {
        #expect(BLEReconnectPolicy.backgroundDecision(
            supportsSystemAutoReconnect: true,
            verifiedBitChatPeer: true,
            alreadyConnectingOrConnected: false,
            panicSuspended: false,
            knownNonBitChat: false,
            redundantLinkCooldown: false
        ) == .systemAutoReconnect)
    }

    @Test func olderSystemsKeepWakeOnProximity() {
        #expect(BLEReconnectPolicy.backgroundDecision(
            supportsSystemAutoReconnect: false,
            verifiedBitChatPeer: true,
            alreadyConnectingOrConnected: false,
            panicSuspended: false,
            knownNonBitChat: false,
            redundantLinkCooldown: false
        ) == .wakeOnProximity)
    }

    @Test func blockedPeersAreNotConnected() {
        let blocked = [
            BLEReconnectPolicy.backgroundDecision(
                supportsSystemAutoReconnect: true,
                verifiedBitChatPeer: true,
                alreadyConnectingOrConnected: true,
                panicSuspended: false,
                knownNonBitChat: false,
                redundantLinkCooldown: false
            ),
            BLEReconnectPolicy.backgroundDecision(
                supportsSystemAutoReconnect: true,
                verifiedBitChatPeer: false,
                alreadyConnectingOrConnected: false,
                panicSuspended: false,
                knownNonBitChat: false,
                redundantLinkCooldown: false
            ),
            BLEReconnectPolicy.backgroundDecision(
                supportsSystemAutoReconnect: true,
                verifiedBitChatPeer: true,
                alreadyConnectingOrConnected: false,
                panicSuspended: true,
                knownNonBitChat: false,
                redundantLinkCooldown: false
            ),
            BLEReconnectPolicy.backgroundDecision(
                supportsSystemAutoReconnect: true,
                verifiedBitChatPeer: true,
                alreadyConnectingOrConnected: false,
                panicSuspended: false,
                knownNonBitChat: true,
                redundantLinkCooldown: false
            ),
            BLEReconnectPolicy.backgroundDecision(
                supportsSystemAutoReconnect: true,
                verifiedBitChatPeer: true,
                alreadyConnectingOrConnected: false,
                panicSuspended: false,
                knownNonBitChat: false,
                redundantLinkCooldown: true
            )
        ]
        #expect(blocked.allSatisfy { $0 == .doNotConnect })
    }
}
