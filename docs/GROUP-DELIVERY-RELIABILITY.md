# Group delivery reliability

A Nostr relay `OK` means that relay accepted a ciphertext. It does not mean a group member decrypted it.

Mesh-tracked messages stay in the outbox after every relay copy is accepted. Each member acks over Bluetooth and, when their Nostr key is known, directly to the sender. The ack is a separate encrypted group envelope: message id, fingerprint, and signature. It does not contain the message text. The same message id is not inserted twice. Retries are one broadcast per flush, at most once per 20 seconds, and at most 8 mesh transmissions per member. Entries expire after 24 hours. A departed member is removed from the pending set. Stealth mode keeps the queue in memory only.

Legacy outbox entries that have no mesh recipient set keep the old flood-once and relay-`OK` behavior so older queues still drain.

## Verified here

The logic and integration tests were written. This environment has no Swift compiler and no Xcode, so they were not executed here. A pull request to `permissionlesstech/bitchat` runs `.github/workflows/swift-tests.yml` on `macos-latest` when Actions is allowed.

## Not verified on devices

Locked iPhones, background delivery, and real relay timing were not tested. Older clients drop the ack as a malformed group message instead of requesting a key sync; that is what the framing is designed to do, and it was not tested against a shipped old build. GPS check-ins stay out of the durable outbox on purpose, so their ack state does not survive a relaunch.
