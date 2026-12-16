# Midnight NFC Light Wallet Demo (iPhone + Nitrokey 3)

Signs Midnight Preview unshielded (`tNIGHT`) transfers directly over **NFC** from an iPhone using a
Nitrokey 3A NFC Hacker running this repository's firmware.

## Architecture

- **`demo/ios/`** — Native SwiftUI + CoreNFC iOS app. Talks directly to the Nitrokey 3 over ISO
  7816-4 APDUs (AID `F04D49444E49474854`): reads the x-only public key and signs all transaction
  segments in **one single NFC tap**.
- **`demo/server/`** — Thin companion HTTP bridge running on your machine/LAN. Syncs a read-only
  unshielded wallet for the Nitrokey's public key, builds unsigned transfer recipes, verifies every
  signature from the iPhone against `ledger-v9`, proves via your local Midnight proof server, and
  submits to Preview. **Never sees any NIGHT private key.**

## 1. Start the companion bridge

Make sure your Midnight proof server is running (e.g. on `http://127.0.0.1:6310` or `:6300`), then:

```sh
cd wallet
MN_PROOF_SERVER=http://127.0.0.1:6310 PORT=8787 npx tsx ../demo/server/index.ts
```

Note your host's LAN IP (e.g. `http://192.168.1.10:8787` or Tailscale IP) so the iPhone can reach it.

## 2. Install & run the iPhone app

Requires a Mac with Xcode 15+, an iPhone (iOS 16+), and an Apple Developer account (Apple requires a
paid Apple Developer team for the CoreNFC `TAG` entitlement):

1. Open `demo/ios/MidnightNFC.xcodeproj` in Xcode.
2. Select the **MidnightNFC** target → **Signing & Capabilities**:
   - Choose your **Team**.
   - Change **Bundle Identifier** if needed (default: `network.midnight.nitrokey.nfc`).
3. Connect your iPhone over USB (with Developer Mode enabled) and press **Run (⌘R)**.

## 3. Sign a Preview transaction over NFC

1. Enter your bridge URL (e.g. `http://<host-ip>:8787`) and choose your Nitrokey slot (`0`).
2. Tap **Tap Nitrokey to Load Key** and hold the top of your iPhone against the Nitrokey 3.
3. Wait for **Synced** (the first sync on the bridge takes ~4 minutes; tap **Refresh Balance** to
   update; subsequent transactions are instant while the bridge stays running).
4. Enter a `mn_addr_preview1…` recipient and amount (e.g. `1`), then tap **Tap Nitrokey to Sign &
   Send** and hold the iPhone against the Nitrokey for ~1–2 seconds until all segments are signed.
