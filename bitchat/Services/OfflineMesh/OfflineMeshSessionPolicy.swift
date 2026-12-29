//
// OfflineMeshSessionPolicy.swift
// bitchat
//
// Pure decisions for the opt-in iOS 26 offline mesh session.
// ActivityKit and CoreBluetooth stay outside this type so the rules can be
// tested on any host, and so the default (session off) cannot change scan,
// duty-cycle, or connection behavior.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import Foundation

/// What the lock screen shows while an offline mesh session is running.
struct OfflineMeshSessionSnapshot: Equatable, Sendable {
    var peerCount: Int
    var startedAt: Date
}

enum OfflineMeshSessionCommand: Equatable, Sendable {
    case start(OfflineMeshSessionSnapshot)
    case update(OfflineMeshSessionSnapshot)
    case end
    case none
}

/// iOS 26 is the first release where a Live Activity started while a
/// `CBManager` exists keeps foreground Core Bluetooth scan privileges in
/// the background, including `AllowDuplicates`. Earlier systems ignore the
/// activity for scanning, so the session stays off there.
enum OfflineMeshSessionPolicy {
    static let minimumMajorVersion = 26

    static func isSupported(majorVersion: Int) -> Bool {
        majorVersion >= minimumMajorVersion
    }

    static func isSupportedOnThisProcess(
        majorVersion: Int = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
    ) -> Bool {
        #if os(iOS)
        return isSupported(majorVersion: majorVersion)
        #else
        return false
        #endif
    }

    /// Foreground-equivalent scanning does not mean the app is active.
    /// Connection admission, wake-on-proximity, and scan duty-cycle keep
    /// using the real app-active bit. Only duplicate-advertisement delivery
    /// is lifted, and only while the Live Activity is actually running.
    static func shouldAllowDuplicateDiscoveries(
        appIsActive: Bool,
        lowPowerMode: Bool,
        connectedOrConnectingCount: Int,
        foregroundEquivalentSession: Bool = false
    ) -> Bool {
        let foregroundPrivileges = appIsActive || foregroundEquivalentSession
        return foregroundPrivileges && !lowPowerMode && connectedOrConnectingCount == 0
    }

    static func command(
        optedIn: Bool,
        osSupported: Bool,
        activitiesEnabled: Bool,
        meshRunning: Bool,
        sessionRunning: Bool,
        suppressRestart: Bool,
        peerCount: Int,
        now: Date,
        current: OfflineMeshSessionSnapshot?
    ) -> OfflineMeshSessionCommand {
        let shouldRun = optedIn && osSupported && activitiesEnabled && meshRunning
        if !shouldRun {
            return sessionRunning ? .end : .none
        }
        // The user (or the system) ended the activity while we were
        // backgrounded. Don't fight that until the next foreground, when a
        // new activity can be started before the following background.
        if suppressRestart && !sessionRunning {
            return .none
        }
        guard sessionRunning, let current else {
            return .start(OfflineMeshSessionSnapshot(peerCount: max(0, peerCount), startedAt: now))
        }
        let count = max(0, peerCount)
        guard current.peerCount != count else { return .none }
        return .update(OfflineMeshSessionSnapshot(peerCount: count, startedAt: current.startedAt))
    }
}
