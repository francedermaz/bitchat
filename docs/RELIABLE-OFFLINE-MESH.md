# Reliable offline mesh

Branch: `reliable-offline-mesh`. This is not on upstream `main`, and no pull
request was opened.

Two changes, both local to a small private group. Neither one adds a Live
Activity, a new `UIBackgroundModes` entry, a server, or extra hardware.

## What the code does

### Per-member delivery

A group chat message is still a flood of `MessageType.groupMessage` (0x25),
sealed with the group epoch key. A flood is an attempt, not an acknowledgement.

A member who decrypts the message sends one ack:

- Same 0x25 envelope and the same ChaCha20-Poly1305 additional data
  (`groupID || epoch`).
- A cleartext TLV flag (`0x06`) so a new client can route it before trying to
  open it as chat.
- An inner body that is only the message id, the acker's Noise fingerprint,
  and an Ed25519 signature over `bitchat-group-delivery-ack-v1`. No message
  text. Relays that do not know the group key learn neither the id nor who
  acked. Group members can see who acked, because they can open the group key.

The sender keeps the expected fingerprints in the existing group outbox and
shows one line per recipient (`Name ✓` or `Name …`). The bubble uses the
existing delivery states: `.sent` until the first ack, `.partiallyDelivered`
until the rest, `.delivered` when every current recipient has acked. A message
with nobody else in the group stays `.sent`.

While a recipient is back on the mesh and still outstanding, the sealed
original is broadcast again at most once every 20 seconds. A duplicate of the
same message id does not insert a second row. The receiver may repeat the ack
after 30 seconds so that retry can finish. A member who leaves the roster is
removed from the expected set and cannot block "delivered".

Entries written by older builds have an empty recipient set and keep the old
single flood.

An older client ignores the unknown flag, decrypts with the same additional
data, fails to parse the body as a chat message (`malformedPayload`), and
drops it. That is not `decryptionFailed`, so it does not ask for a key sync.
This was checked against the current `GroupCrypto.openMessage` path, which is
the same open an older build uses. It was not run on a binary built from an
older commit.

Stealth mode still uses the existing RAM-only outbox. Exact GPS check-ins are
still not written to disk.

### Hybrid Bluetooth reconnect

Background reconnect is still one `central.connect` per confirmed bitchat
peripheral. On iOS 17 and later that same call sets
`CBConnectPeripheralOptionEnableAutoReconnect`. There is no second connect
beside it. If the system ignores the option, the pending connect is the
existing wake-on-proximity fallback.

The option is not set when the peer is unverified, known non-bitchat, in a
redundant-link cooldown, already connecting or connected, or when panic mode
is on. Foreground connects stay `options: nil`, so the scheduler timeout still
owns them. Opening the app still cancels stale pending connects. State
restoration is unchanged. `CBConnectPeripheralOptionNotifyOnConnection` and
`NotifyOnDisconnection` are still not set, so this does not add the lock-screen
"accessory would like to open bitchat" prompt.

Apple does not document that `EnableAutoReconnect` works for two iPhones whose
Bluetooth addresses rotate. Treat any extra locked-phone recovery as
**expected, not verified**.

## What was verified here

This tree was edited on a Linux host. `swift`, `swiftc`, and `xcodebuild` are
not installed, so the following were **not** run:

- the Swift test suite
- an Xcode compile of `bitchat (iOS)` or `bitchat (macOS)`
- a signed IPA

The regression tests in `bitchatTests/Services/ReliableOfflineMeshTests.swift`
cover ack seal and open, the old-client `malformedPayload` drop, ack
idempotence, retry and ack cooldowns, status aggregation, the reconnect
decision matrix, duplicate message ids, and legacy outbox decoding. They still
need `xcodebuild test` on a Mac.

`Info.plist` was not given a new background mode. This branch does not contain
ActivityKit or the offline-mesh Live Activity.

## IPA

A free-sideload IPA cannot be produced in this environment. On a Mac, with the
phone's Apple ID signed in to Xcode and the device registered:

```sh
xcodebuild -project bitchat.xcodeproj \
  -scheme "bitchat (iOS)" \
  -configuration Debug \
  -destination 'generic/platform=iOS' \
  -allowProvisioningUpdates \
  CODE_SIGN_STYLE=Automatic \
  DEVELOPMENT_TEAM=L3N5LHJD5Y \
  archive -archivePath build/bitchat.xcarchive

xcodebuild -exportArchive \
  -archivePath build/bitchat.xcarchive \
  -exportPath build/ipa \
  -exportOptionsPlist build/ExportOptions.plist
```

`DEVELOPMENT_TEAM` above is the value already in `Configs/Release.xcconfig`.
A free personal team is a different id and must be substituted. Use one
configuration on every phone: Debug and Release advertise different Bluetooth
service identifiers.

A free development signature lasts about 7 days and only installs on devices
registered to that Apple ID. That is the sideload limit, not something this
branch changes.

## Locked iPhones, no internet

Use two or three physical iPhones. One may stay on an older build for the
compatibility row. Do not use the simulator. Record model, iOS version, and
the commit.

1. Install the same signed build. Create a fresh identity on each phone.
   Everyday mode. Allow Bluetooth. Turn off push notifications and mesh
   bridging. Disconnect the debugger.
2. Turn on airplane mode, then turn Bluetooth back on. Confirm Wi-Fi and
   cellular stay off. Create a private group of two or three members while
   the phones are next to each other, so the invite itself is over Bluetooth.
3. Send one short group text from phone A. Expect one row on A and one row on
   each other phone. Expect A's caption to list each other member with `…`,
   then `✓` only after that phone has the message. Expect no second row if A
   sends nothing else.
4. Lock every phone. Walk them out of Bluetooth range until the link drops.
   Send another group text from A. It should stay waiting (`…`) and must not
   require Wi-Fi. Walk back. Expect the waiting text to show up once, and the
   caption to flip that member to `✓`. A burst of duplicate rows is a failure.
5. Force-quit A after sending and before B has acked. Relaunch A with the
   phones together and still offline. Expect the retry to still be offered
   from the outbox and the caption to update when B acks. This is the relaunch
   path; it is implemented, not device-proven.
6. Lock the phones for at least a minute, then bring them together without
   unlocking. Note whether the message moves at all while the screens stay
   off. Movement here would be the auto-reconnect or the existing pending
   connect. Write down which iOS versions did it. Do not treat a miss as a
   code defect until the same phones also fail step 4 after unlock: the
   system option is not a documented iPhone-to-iPhone guarantee.
7. Confirm no new lock-screen prompt of the form "bitchat accessory would like
   to open". Confirm Settings shows no new background mode beyond the existing
   Bluetooth central/peripheral use.
8. Repeat one send with a phone still on the previous build. The new phone
   should still show that phone's chat text once. The old phone should not
   show a fake message for the ack, and should not loop key-sync alerts.
9. Turn Stealth mode on, send a group text, and force-quit. After relaunch the
   queued copy must not come back from disk. That is the existing stealth
   rule; this branch does not persist stealth outbox entries.

Write pass or fail per step. Steps 3, 4, and 8 are the delivery claim. Step 6
is the reconnect claim and stays "expected" until a phone actually does it.
