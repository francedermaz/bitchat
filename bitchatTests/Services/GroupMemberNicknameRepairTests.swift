//
// GroupMemberNicknameRepairTests.swift
// bitchatTests
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import CryptoKit
import Foundation
import Testing
@testable import bitchat

@Suite("Group member nickname repair")
struct GroupMemberNicknameRepairTests {
    private let fingerprint = Data(repeating: 0xAB, count: 32).hexEncodedString()
    private let signingKey = Data(repeating: 0x11, count: 32)

    private func member(nickname: String) -> GroupMember {
        GroupMember(fingerprint: fingerprint, signingKey: signingKey, nickname: nickname)
    }

    @Test func cryptographicIdentifiersAreRecognizedOnlyForThisMember() {
        #expect(GroupMemberNicknameRepair.isCryptographicIdentifier(
            fingerprint, fingerprint: fingerprint, signingKey: signingKey
        ))
        #expect(GroupMemberNicknameRepair.isCryptographicIdentifier(
            String(fingerprint.prefix(16)), fingerprint: fingerprint, signingKey: signingKey
        ))
        #expect(GroupMemberNicknameRepair.isCryptographicIdentifier(
            signingKey.hexEncodedString(), fingerprint: fingerprint, signingKey: signingKey
        ))
        #expect(!GroupMemberNicknameRepair.isCryptographicIdentifier(
            "Ada", fingerprint: fingerprint, signingKey: signingKey
        ))
        #expect(!GroupMemberNicknameRepair.isCryptographicIdentifier(
            String(repeating: "c", count: 16), fingerprint: fingerprint, signingKey: signingKey
        ))
    }

    @Test func realRosterNamesAreNotReplaced() {
        #expect(GroupMemberNicknameRepair.replacement(for: member(nickname: "Ada"), authenticatedClaim: "Mallory") == nil)
    }

    @Test func storedPeerIDIsReplacedOnlyByAnAuthenticatedClaim() {
        let peerID = String(fingerprint.prefix(16))
        #expect(GroupMemberNicknameRepair.replacement(for: member(nickname: peerID), authenticatedClaim: nil) == nil)
        #expect(GroupMemberNicknameRepair.replacement(for: member(nickname: peerID), authenticatedClaim: "Unknown") == nil)
        #expect(GroupMemberNicknameRepair.replacement(for: member(nickname: peerID), authenticatedClaim: fingerprint) == nil)
        #expect(GroupMemberNicknameRepair.replacement(for: member(nickname: peerID), authenticatedClaim: "Ada") == "Ada")
    }

    @Test func inviteRefusesToStoreTheCryptographicID() {
        let peerID = String(fingerprint.prefix(16))
        #expect(GroupMemberNicknameRepair.inviteNickname(
            liveNickname: "Ada",
            fingerprint: fingerprint,
            signingKey: signingKey,
            authenticatedClaim: "Other"
        ) == "Ada")
        #expect(GroupMemberNicknameRepair.inviteNickname(
            liveNickname: peerID,
            fingerprint: fingerprint,
            signingKey: signingKey,
            authenticatedClaim: "Ada"
        ) == "Ada")
        #expect(GroupMemberNicknameRepair.inviteNickname(
            liveNickname: nil,
            fingerprint: fingerprint,
            signingKey: signingKey,
            authenticatedClaim: nil
        ) == nil)
    }
}
