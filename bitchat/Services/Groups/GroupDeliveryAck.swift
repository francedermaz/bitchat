//
// GroupDeliveryAck.swift
// bitchat
//
// Per-member proof that a private-group message was decrypted. The cleartext
// flag lets new clients route the packet; the body stays under the group key
// so relays learn neither the message id nor who acknowledged it. Older
// clients ignore the flag, fail to open the body as a chat message, and drop
// it without displaying anything.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import CryptoKit
import Foundation

struct GroupDeliveryAckPlaintext: Equatable, Sendable {
    let messageID: String
    let ackerFingerprint: String
    let signature: Data
}

enum GroupDeliveryAck {
    static let signingDomain = Data("bitchat-group-delivery-ack-v1".utf8)
    static let maxMessageIDLength = 64

    private enum InnerField: UInt8 {
        case messageID = 0xA1
        case ackerFingerprint = 0xA2
        case signature = 0xA3
    }

    static func signingContent(
        groupID: Data,
        epoch: UInt32,
        messageID: String,
        ackerFingerprint: Data
    ) -> Data {
        var out = signingDomain
        out.append(groupID)
        out.append(GroupTLV.epochData(epoch))
        out.append(Data(messageID.utf8))
        out.append(ackerFingerprint)
        return out
    }

    /// Seals an acknowledgement as a `MessageType.groupMessage` envelope with
    /// the delivery-ack flag set. Returns nil when the identity cannot sign.
    static func seal(
        messageID: String,
        ackerFingerprint: String,
        groupID: Data,
        epoch: UInt32,
        key: Data,
        sign: (Data) -> Data?
    ) -> Data? {
        guard isAcceptableMessageID(messageID),
              groupID.count == BitchatGroup.groupIDLength,
              key.count == 32,
              let fingerprint = Data(hexString: ackerFingerprint),
              fingerprint.count == 32 else { return nil }
        let content = signingContent(
            groupID: groupID,
            epoch: epoch,
            messageID: messageID,
            ackerFingerprint: fingerprint
        )
        guard let signature = sign(content), signature.count == 64 else { return nil }
        var inner = Data()
        do {
            try GroupTLV.put(InnerField.messageID.rawValue, Data(messageID.utf8), into: &inner)
            try GroupTLV.put(InnerField.ackerFingerprint.rawValue, fingerprint, into: &inner)
            try GroupTLV.put(InnerField.signature.rawValue, signature, into: &inner)
            let symmetricKey = SymmetricKey(data: key)
            var aad = groupID
            aad.append(GroupTLV.epochData(epoch))
            let sealed = try ChaChaPoly.seal(inner, using: symmetricKey, authenticating: aad)
            var ciphertext = sealed.ciphertext
            ciphertext.append(sealed.tag)
            let envelope = GroupMessageEnvelope(
                groupID: groupID,
                epoch: epoch,
                nonce: Data(sealed.nonce),
                ciphertext: ciphertext,
                isDeliveryAck: true
            )
            return try envelope.encode()
        } catch {
            return nil
        }
    }

    /// Decrypts an ack envelope. The caller still checks the signature against
    /// the roster member's pinned signing key.
    static func open(_ envelope: GroupMessageEnvelope, key: Data) -> GroupDeliveryAckPlaintext? {
        guard envelope.isDeliveryAck, key.count == 32, envelope.ciphertext.count > 16 else { return nil }
        let inner: Data
        do {
            let symmetricKey = SymmetricKey(data: key)
            var aad = envelope.groupID
            aad.append(GroupTLV.epochData(envelope.epoch))
            let nonce = try ChaChaPoly.Nonce(data: envelope.nonce)
            let tag = envelope.ciphertext.suffix(16)
            let body = envelope.ciphertext.prefix(envelope.ciphertext.count - 16)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: body, tag: tag)
            inner = try ChaChaPoly.open(box, using: symmetricKey, authenticating: aad)
        } catch {
            return nil
        }
        guard let fields = GroupTLV.parse(inner) else { return nil }
        var messageID: String?
        var fingerprint: Data?
        var signature: Data?
        for (type, value) in fields {
            switch InnerField(rawValue: type) {
            case .messageID:
                messageID = String(data: value, encoding: .utf8)
            case .ackerFingerprint where value.count == 32:
                fingerprint = value
            case .signature where value.count == 64:
                signature = value
            default:
                break
            }
        }
        guard let messageID, isAcceptableMessageID(messageID),
              let fingerprint, let signature else { return nil }
        return GroupDeliveryAckPlaintext(
            messageID: messageID,
            ackerFingerprint: fingerprint.hexEncodedString(),
            signature: signature
        )
    }

    static func isAcceptableMessageID(_ messageID: String) -> Bool {
        !messageID.isEmpty
            && messageID.utf8.count <= maxMessageIDLength
            && !messageID.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F })
    }
}
