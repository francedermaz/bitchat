//
// OfflineMeshSessionController.swift
// bitchat
//
// Starts, updates, and ends the opt-in offline mesh Live Activity.
// The activity has to be running before the app backgrounds for iOS 26 to
// keep foreground Core Bluetooth scan privileges. Failure to start leaves
// the scan path untouched.
//
// Main-thread confined. Public methods hop to the main queue.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

#if os(iOS)
@preconcurrency import ActivityKit
import BitLogger
import Foundation

final class OfflineMeshSessionController: @unchecked Sendable {
    private struct SessionState {
        var meshRunning = false
        var sessionRunning = false
        var suppressRestart = false
        var current: OfflineMeshSessionSnapshot?
        var activity: Activity<OfflineMeshSessionAttributes>?
        var refreshTask: Task<Void, Never>?
    }

    var peerCountProvider: @Sendable () -> Int = { 0 }
    var onForegroundEquivalentScanChanged: (@Sendable (Bool) -> Void)?

    private var state = SessionState()
    private var observers: [NSObjectProtocol] = []

    init(notificationCenter: NotificationCenter = .default) {
        let refresh: @Sendable (Notification) -> Void = { [weak self] _ in
            self?.refresh()
        }
        observers.append(
            notificationCenter.addObserver(
                forName: OfflineMeshSessionSettings.didChangeNotification,
                object: nil,
                queue: .main,
                using: refresh
            )
        )
        observers.append(
            notificationCenter.addObserver(
                forName: PrivacyModeSettings.didChangeNotification,
                object: nil,
                queue: .main,
                using: refresh
            )
        )
    }

    deinit {
        state.refreshTask?.cancel()
        for observer in observers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    func setMeshRunning(_ running: Bool) {
        onMain { [weak self] in
            guard let self else { return }
            self.state.meshRunning = running
            self.refreshOnMain(becameActive: false)
        }
    }

    func noteBecameActive() {
        onMain { [weak self] in
            guard let self else { return }
            self.state.suppressRestart = false
            self.refreshOnMain(becameActive: true)
        }
    }

    func refresh() {
        onMain { [weak self] in
            self?.refreshOnMain(becameActive: false)
        }
    }

    private func onMain(_ body: @escaping @MainActor () -> Void) {
        if Thread.isMainThread {
            MainActor.assumeIsolated(body)
        } else {
            DispatchQueue.main.async {
                MainActor.assumeIsolated(body)
            }
        }
    }

    @MainActor
    private func refreshOnMain(becameActive: Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        if becameActive {
            state.suppressRestart = false
        }
        let peerCount = max(0, peerCountProvider())
        let osSupported = OfflineMeshSessionPolicy.isSupportedOnThisProcess()
        let activitiesEnabled = liveActivitiesEnabled(osSupported: osSupported)
        let command = OfflineMeshSessionPolicy.command(
            optedIn: OfflineMeshSessionSettings.isEffectivelyEnabled(),
            osSupported: osSupported,
            activitiesEnabled: activitiesEnabled,
            meshRunning: state.meshRunning,
            sessionRunning: state.sessionRunning,
            suppressRestart: state.suppressRestart,
            peerCount: peerCount,
            now: Date(),
            current: state.current
        )
        switch command {
        case .start(let snapshot):
            start(snapshot)
        case .update(let snapshot):
            update(snapshot)
        case .end:
            end()
        case .none:
            break
        }
    }

    @MainActor
    private func liveActivitiesEnabled(osSupported: Bool) -> Bool {
        guard osSupported else { return false }
        guard #available(iOS 26, *) else { return false }
        return ActivityAuthorizationInfo().areActivitiesEnabled
    }

    @MainActor
    private func start(_ snapshot: OfflineMeshSessionSnapshot) {
        guard #available(iOS 26, *) else { return }
        let attributes = OfflineMeshSessionAttributes(startedAt: snapshot.startedAt)
        let content = ActivityContent(
            state: OfflineMeshSessionAttributes.ContentState(peerCount: snapshot.peerCount),
            staleDate: nil
        )
        do {
            let activity = try Activity.request(
                attributes: attributes,
                content: content,
                pushType: nil
            )
            state.activity = activity
            state.current = snapshot
            state.sessionRunning = true
            state.suppressRestart = false
            observe(activity)
            setScanPrivilege(true)
            ensureRefreshLoop()
            SecureLogger.info("Offline mesh session started", category: .ble)
        } catch {
            state.activity = nil
            state.current = nil
            state.sessionRunning = false
            setScanPrivilege(false)
            SecureLogger.warning(
                "Offline mesh session could not start: \(error.localizedDescription)",
                category: .ble
            )
        }
    }

    @MainActor
    private func observe(_ activity: Activity<OfflineMeshSessionAttributes>) {
        Task { @MainActor [weak self] in
            for await activityState in activity.activityStateUpdates {
                guard let self else { return }
                guard activityState == .ended || activityState == .dismissed else { continue }
                guard self.state.activity?.id == activity.id else { continue }
                self.state.activity = nil
                self.state.current = nil
                self.state.sessionRunning = false
                self.state.suppressRestart = true
                self.stopRefreshLoop()
                self.setScanPrivilege(false)
            }
        }
    }

    @MainActor
    private func update(_ snapshot: OfflineMeshSessionSnapshot) {
        guard #available(iOS 26, *), let activity = state.activity else { return }
        state.current = snapshot
        let content = ActivityContent(
            state: OfflineMeshSessionAttributes.ContentState(peerCount: snapshot.peerCount),
            staleDate: nil
        )
        Task { @MainActor in
            await activity.update(content)
        }
    }

    @MainActor
    private func end() {
        let activity = state.activity
        state.activity = nil
        state.current = nil
        state.sessionRunning = false
        stopRefreshLoop()
        setScanPrivilege(false)
        guard #available(iOS 26, *), let activity else { return }
        Task { @MainActor in
            await activity.end(nil, dismissalPolicy: .immediate)
        }
    }

    @MainActor
    private func ensureRefreshLoop() {
        guard state.refreshTask == nil else { return }
        state.refreshTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 30_000_000_000)
                guard !Task.isCancelled else { return }
                self?.refreshOnMain(becameActive: false)
            }
        }
    }

    @MainActor
    private func stopRefreshLoop() {
        state.refreshTask?.cancel()
        state.refreshTask = nil
    }

    @MainActor
    private func setScanPrivilege(_ enabled: Bool) {
        onForegroundEquivalentScanChanged?(enabled)
    }
}
#endif
