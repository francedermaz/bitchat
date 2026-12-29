//
// OfflineMeshSessionSettings.swift
// bitchat
//
// Opt-in preference for the iOS 26 offline mesh Live Activity.
// Defaults off. Stealth Mode forces it off so the lock screen does not
// advertise an active mesh. Panic wipe removes the preference.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

#if os(iOS)
import Foundation

enum OfflineMeshSessionSettings {
    static let enabledKey = "offlineMesh.sessionEnabled"
    static let didChangeNotification = Notification.Name("bitchat.offlineMeshSessionDidChange")

    /// Stored user preference. Absent means off, so existing installs keep
    /// today's background scan behavior.
    static func storedEnabled(in defaults: UserDefaults = .standard) -> Bool {
        defaults.object(forKey: enabledKey) as? Bool ?? false
    }

    /// Effective state. Stealth Mode never shows a mesh Live Activity, even
    /// when the stored preference is on.
    static func isEffectivelyEnabled(in defaults: UserDefaults = .standard) -> Bool {
        guard PrivacyModeSettings.currentMode(in: defaults) != .stealth else { return false }
        return storedEnabled(in: defaults)
    }

    static func setEnabled(
        _ enabled: Bool,
        in defaults: UserDefaults = .standard,
        notificationCenter: NotificationCenter = .default
    ) {
        defaults.set(enabled, forKey: enabledKey)
        notificationCenter.post(name: didChangeNotification, object: nil)
    }

    static func resetForPanic(
        in defaults: UserDefaults = .standard,
        notificationCenter: NotificationCenter = .default
    ) {
        defaults.removeObject(forKey: enabledKey)
        notificationCenter.post(name: didChangeNotification, object: nil)
    }
}
#endif
