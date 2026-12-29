//
// OfflineMeshSessionAttributes.swift
// bitchat
//
// Shared by the app and the Live Activity widget. Compiled into both
// targets so ActivityKit matches the attributes by the same source.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

#if os(iOS)
@preconcurrency import ActivityKit
import Foundation

struct OfflineMeshSessionAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable, Sendable {
        var peerCount: Int
    }

    var startedAt: Date
}
#endif
