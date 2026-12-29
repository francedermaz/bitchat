//
// OfflineMeshSessionWidget.swift
// bitchatOfflineMeshWidget
//
// Lock Screen and Dynamic Island presentation for the opt-in offline mesh
// session. The activity itself is what iOS 26 uses to keep Core Bluetooth
// foreground scan privileges after the app backgrounds. No message contents
// are shown.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import ActivityKit
import SwiftUI
import WidgetKit

@main
struct OfflineMeshWidgetBundle: WidgetBundle {
    var body: some Widget {
        OfflineMeshSessionLiveActivity()
    }
}

struct OfflineMeshSessionLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: OfflineMeshSessionAttributes.self) { context in
            OfflineMeshSessionLockScreen(
                peerCount: context.state.peerCount,
                startedAt: context.attributes.startedAt
            )
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Image(systemName: "dot.radiowaves.left.and.right")
                        .foregroundStyle(.green)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(OfflineMeshSessionCopy.peerCount(context.state.peerCount))
                        .font(.caption.monospacedDigit())
                }
                DynamicIslandExpandedRegion(.bottom) {
                    Text(OfflineMeshSessionCopy.title)
                        .font(.headline)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } compactLeading: {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .foregroundStyle(.green)
            } compactTrailing: {
                Text("\(max(0, context.state.peerCount))")
                    .font(.caption.monospacedDigit())
            } minimal: {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .foregroundStyle(.green)
            }
            .keylineTint(.green)
        }
    }
}

private struct OfflineMeshSessionLockScreen: View {
    let peerCount: Int
    let startedAt: Date

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "dot.radiowaves.left.and.right")
                .font(.title2)
                .foregroundStyle(.green)
            VStack(alignment: .leading, spacing: 2) {
                Text(OfflineMeshSessionCopy.title)
                    .font(.headline)
                Text(OfflineMeshSessionCopy.peerCount(peerCount))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            Text(startedAt, style: .timer)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(OfflineMeshSessionCopy.accessibility(peerCount: peerCount))
    }
}

enum OfflineMeshSessionCopy {
    static let title = String(
        localized: "offline_mesh.session.title",
        defaultValue: "Offline mesh",
        comment: "Live Activity title while the opt-in offline mesh session is running"
    )

    static func peerCount(_ count: Int) -> String {
        let count = max(0, count)
        if count == 1 {
            return String(
                localized: "offline_mesh.session.peers.one",
                defaultValue: "1 nearby peer",
                comment: "Live Activity subtitle when one mesh peer is connected"
            )
        }
        return String(
            format: String(
                localized: "offline_mesh.session.peers.other",
                defaultValue: "%lld nearby peers",
                comment: "Live Activity subtitle with the connected mesh peer count"
            ),
            locale: .current,
            Int64(count)
        )
    }

    static func accessibility(peerCount: Int) -> String {
        "\(title). \(self.peerCount(peerCount))"
    }
}
