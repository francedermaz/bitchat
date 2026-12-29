//
// OfflineMeshSessionPolicyTests.swift
// bitchatTests
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import Foundation
import Testing
@testable import bitchat

struct OfflineMeshSessionPolicyTests {
    private let now = Date(timeIntervalSince1970: 1_700_000_000)

    @Test
    func supportedOnlyOnIOS26AndLater() {
        #expect(!OfflineMeshSessionPolicy.isSupported(majorVersion: 18))
        #expect(!OfflineMeshSessionPolicy.isSupported(majorVersion: 25))
        #expect(OfflineMeshSessionPolicy.isSupported(majorVersion: 26))
        #expect(OfflineMeshSessionPolicy.isSupported(majorVersion: 27))
    }

    @Test
    func defaultOffDoesNotStartOrChangeDuplicateScanning() {
        let command = OfflineMeshSessionPolicy.command(
            optedIn: false,
            osSupported: true,
            activitiesEnabled: true,
            meshRunning: true,
            sessionRunning: false,
            suppressRestart: false,
            peerCount: 2,
            now: now,
            current: nil
        )
        #expect(command == .none)
        #expect(!OfflineMeshSessionPolicy.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: false,
            connectedOrConnectingCount: 0,
            foregroundEquivalentSession: false
        ))
    }

    @Test
    func optedInSessionStartsOnlyWhenEveryGateIsOpen() {
        let started = OfflineMeshSessionPolicy.command(
            optedIn: true,
            osSupported: true,
            activitiesEnabled: true,
            meshRunning: true,
            sessionRunning: false,
            suppressRestart: false,
            peerCount: 3,
            now: now,
            current: nil
        )
        #expect(started == .start(OfflineMeshSessionSnapshot(peerCount: 3, startedAt: now)))

        for blocked in [
            command(optedIn: true, osSupported: false, activitiesEnabled: true, meshRunning: true),
            command(optedIn: true, osSupported: true, activitiesEnabled: false, meshRunning: true),
            command(optedIn: true, osSupported: true, activitiesEnabled: true, meshRunning: false),
            command(optedIn: false, osSupported: true, activitiesEnabled: true, meshRunning: true)
        ] {
            #expect(blocked == .none)
        }
    }

    @Test
    func peerCountChangeUpdatesWithoutResettingTheStartTime() {
        let current = OfflineMeshSessionSnapshot(peerCount: 1, startedAt: now)
        let later = now.addingTimeInterval(30)
        let command = OfflineMeshSessionPolicy.command(
            optedIn: true,
            osSupported: true,
            activitiesEnabled: true,
            meshRunning: true,
            sessionRunning: true,
            suppressRestart: false,
            peerCount: 4,
            now: later,
            current: current
        )
        #expect(command == .update(OfflineMeshSessionSnapshot(peerCount: 4, startedAt: now)))

        let unchanged = OfflineMeshSessionPolicy.command(
            optedIn: true,
            osSupported: true,
            activitiesEnabled: true,
            meshRunning: true,
            sessionRunning: true,
            suppressRestart: false,
            peerCount: 1,
            now: later,
            current: current
        )
        #expect(unchanged == .none)
    }

    @Test
    func optOutMeshStopOrDisabledActivitiesEndARunningSession() {
        let current = OfflineMeshSessionSnapshot(peerCount: 1, startedAt: now)
        #expect(runningCommand(optedIn: false, meshRunning: true, activitiesEnabled: true, current: current) == .end)
        #expect(runningCommand(optedIn: true, meshRunning: false, activitiesEnabled: true, current: current) == .end)
        #expect(runningCommand(optedIn: true, meshRunning: true, activitiesEnabled: false, current: current) == .end)
        #expect(runningCommand(optedIn: false, meshRunning: false, activitiesEnabled: false, current: nil) == .none)
    }

    @Test
    func dismissedActivityIsNotRestartedUntilForegroundClearsSuppression() {
        let suppressed = OfflineMeshSessionPolicy.command(
            optedIn: true,
            osSupported: true,
            activitiesEnabled: true,
            meshRunning: true,
            sessionRunning: false,
            suppressRestart: true,
            peerCount: 1,
            now: now,
            current: nil
        )
        #expect(suppressed == .none)
    }

    @Test
    func runningSessionAllowsDuplicateDiscoveriesOnlyWhileSoloAndNotInLowPowerMode() {
        #expect(OfflineMeshSessionPolicy.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: false,
            connectedOrConnectingCount: 0,
            foregroundEquivalentSession: true
        ))
        #expect(!OfflineMeshSessionPolicy.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: false,
            connectedOrConnectingCount: 1,
            foregroundEquivalentSession: true
        ))
        #expect(!OfflineMeshSessionPolicy.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: true,
            connectedOrConnectingCount: 0,
            foregroundEquivalentSession: true
        ))
        // Foreground behavior is unchanged when the session is off.
        #expect(BLERadioController.shouldAllowDuplicateDiscoveries(
            appIsActive: true,
            lowPowerMode: false,
            connectedOrConnectingCount: 0
        ))
        #expect(!BLERadioController.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: false,
            connectedOrConnectingCount: 0
        ))
        #expect(BLERadioController.shouldAllowDuplicateDiscoveries(
            appIsActive: false,
            lowPowerMode: false,
            connectedOrConnectingCount: 0,
            foregroundEquivalentSession: true
        ))
    }

    @Test
    func backgroundDutyCycleStaysIndependentOfTheSession() {
        // The session must not flip app-active, or a backgrounded phone with
        // peers would start duty-cycling and miss the continuous background
        // scan the link layer already keeps.
        #expect(BLEScanDutyPolicy.plan(
            appIsActive: false,
            connectedCount: 3,
            hasRecentTraffic: false
        ) == .continuous)
    }

    private func command(
        optedIn: Bool,
        osSupported: Bool,
        activitiesEnabled: Bool,
        meshRunning: Bool
    ) -> OfflineMeshSessionCommand {
        OfflineMeshSessionPolicy.command(
            optedIn: optedIn,
            osSupported: osSupported,
            activitiesEnabled: activitiesEnabled,
            meshRunning: meshRunning,
            sessionRunning: false,
            suppressRestart: false,
            peerCount: 0,
            now: now,
            current: nil
        )
    }

    private func runningCommand(
        optedIn: Bool,
        meshRunning: Bool,
        activitiesEnabled: Bool,
        current: OfflineMeshSessionSnapshot?
    ) -> OfflineMeshSessionCommand {
        OfflineMeshSessionPolicy.command(
            optedIn: optedIn,
            osSupported: true,
            activitiesEnabled: activitiesEnabled,
            meshRunning: meshRunning,
            sessionRunning: current != nil,
            suppressRestart: false,
            peerCount: 1,
            now: now,
            current: current
        )
    }
}

#if os(iOS)
struct OfflineMeshSessionSettingsTests {
    @Test
    func defaultsOffAndStealthForcesOffWithoutErasingThePreference() {
        let defaults = makeDefaults()
        #expect(!OfflineMeshSessionSettings.storedEnabled(in: defaults))
        #expect(!OfflineMeshSessionSettings.isEffectivelyEnabled(in: defaults))

        let center = NotificationCenter()
        OfflineMeshSessionSettings.setEnabled(true, in: defaults, notificationCenter: center)
        #expect(OfflineMeshSessionSettings.isEffectivelyEnabled(in: defaults))

        defaults.set(PrivacyMode.stealth.rawValue, forKey: PrivacyModeSettings.modeKey)
        #expect(OfflineMeshSessionSettings.storedEnabled(in: defaults))
        #expect(!OfflineMeshSessionSettings.isEffectivelyEnabled(in: defaults))

        defaults.set(PrivacyMode.everyday.rawValue, forKey: PrivacyModeSettings.modeKey)
        #expect(OfflineMeshSessionSettings.isEffectivelyEnabled(in: defaults))
    }

    @Test
    func panicWipeRemovesTheOptIn() {
        let defaults = makeDefaults()
        let center = NotificationCenter()
        OfflineMeshSessionSettings.setEnabled(true, in: defaults, notificationCenter: center)
        OfflineMeshSessionSettings.resetForPanic(in: defaults, notificationCenter: center)
        #expect(!OfflineMeshSessionSettings.storedEnabled(in: defaults))
        #expect(!OfflineMeshSessionSettings.isEffectivelyEnabled(in: defaults))
    }

    private func makeDefaults() -> UserDefaults {
        let name = "OfflineMeshSessionSettingsTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        return defaults
    }
}
#endif
