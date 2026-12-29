//
// GroupMemberNicknameRepair.swift
// bitchat
//
// Some invites stored a member's peer ID or fingerprint in the roster
// nickname field. Repair that display name only from identity material
// already authenticated for the same Noise fingerprint and Ed25519 signing
// key. A real roster nickname is never overwritten.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import Foundation

enum GroupMemberNicknameRepair {
    /// True when `nickname` is this member's own cryptographic identifier,
    /// not a name that merely looks short or hexadecimal.
    static func isCryptographicIdentifier(
        _ nickname: String,
        fingerprint: String,
        signingKey: Data
    ) -> Bool {
        let trimmed = nickname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let lower = trimmed.lowercased()
        if lower == fingerprint.lowercased() { return true }
        if fingerprint.count >= 16, lower == fingerprint.prefix(16).lowercased() { return true }
        if !signingKey.isEmpty, lower == signingKey.hexEncodedString() { return true }
        return false
    }

    /// Name to store for a new invite. A live announced nickname wins.
    /// A missing name, or a name that is this peer's own id, is replaced
    /// by an authenticated claim. Returns nil rather than storing the id.
    static func inviteNickname(
        liveNickname: String?,
        fingerprint: String,
        signingKey: Data,
        authenticatedClaim: String?
    ) -> String? {
        if let live = sanitized(liveNickname),
           !isCryptographicIdentifier(live, fingerprint: fingerprint, signingKey: signingKey) {
            return live
        }
        return acceptedClaim(authenticatedClaim, fingerprint: fingerprint, signingKey: signingKey)
    }

    /// Replacement for a roster nickname that is already a cryptographic id.
    /// Returns nil when the stored nickname is a real name, or the claim is
    /// missing, unsigned-looking, or itself an identifier.
    static func replacement(
        for member: GroupMember,
        authenticatedClaim: String?
    ) -> String? {
        guard isCryptographicIdentifier(
            member.nickname,
            fingerprint: member.fingerprint,
            signingKey: member.signingKey
        ) else { return nil }
        return acceptedClaim(
            authenticatedClaim,
            fingerprint: member.fingerprint,
            signingKey: member.signingKey
        )
    }

    private static func acceptedClaim(
        _ claim: String?,
        fingerprint: String,
        signingKey: Data
    ) -> String? {
        guard let name = sanitized(claim),
              name.caseInsensitiveCompare("Unknown") != .orderedSame,
              !isCryptographicIdentifier(name, fingerprint: fingerprint, signingKey: signingKey) else {
            return nil
        }
        return name
    }

    /// Roster nicknames are length-capped on the wire. Drop controls and
    /// anything that would not fit that field.
    private static func sanitized(_ raw: String?) -> String? {
        guard var value = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
        if value.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) { return nil }
        while Data(value.utf8).count > 64, !value.isEmpty {
            value.removeLast()
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
