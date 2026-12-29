//
// BLEReconnectPolicy.swift
// bitchat
//
// One background reconnect attempt per peripheral. On iOS 17 and later the
// same `connect` that arms wake-on-proximity also sets
// `CBConnectPeripheralOptionEnableAutoReconnect`, so bluetoothd can keep
// retrying after this process is suspended. Older systems, and any peer that
// is not a confirmed bitchat peripheral, keep the existing pending connect
// with no extra option. A second connect is never started while one is
// already in flight.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import Foundation

enum BLEBackgroundReconnectDecision: Equatable, Sendable {
    /// Do not call `connect`. A link is already up or in progress, or the
    /// peer must not be pursued (panic, non-bitchat, redundant-link cooldown).
    case doNotConnect
    /// One pending connect with `CBConnectPeripheralOptionEnableAutoReconnect`.
    /// There is no second wake-on-proximity connect beside it: if the system
    /// ignores the option, this pending connect is the fallback.
    case systemAutoReconnect
    /// One pending connect with no options. This is today's wake-on-proximity.
    case wakeOnProximity
}

enum BLEReconnectPolicy {
    static func backgroundDecision(
        supportsSystemAutoReconnect: Bool,
        verifiedBitChatPeer: Bool,
        alreadyConnectingOrConnected: Bool,
        panicSuspended: Bool,
        knownNonBitChat: Bool,
        redundantLinkCooldown: Bool
    ) -> BLEBackgroundReconnectDecision {
        if panicSuspended
            || !verifiedBitChatPeer
            || knownNonBitChat
            || redundantLinkCooldown
            || alreadyConnectingOrConnected {
            return .doNotConnect
        }
        if supportsSystemAutoReconnect {
            return .systemAutoReconnect
        }
        return .wakeOnProximity
    }
}
