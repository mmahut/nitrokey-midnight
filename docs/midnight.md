# Midnight signing firmware

A fork of the [Nitrokey 3 firmware](https://github.com/Nitrokey/nitrokey-3-firmware) for the
Nitrokey 3A NFC Hacker (NK3ANH, NXP LPC55S69). It signs Midnight unshielded (NIGHT) transaction
data with a key that is generated on the device and never leaves it.

- Branch `midnight`, based on upstream `v2.0.0` (`d0de7abb`).
- The image contains two apps: Nitrokey's admin app (version, status, reboot to bootloader) and the
  Midnight app. FIDO2, OpenPGP, PIV, secrets and NDEF are left out.

## Status

| Part | State |
|---|---|
| Midnight app (`components/midnight-app`) | Done; host tests pass |
| Host client and CLI (`components/nitrokey-midnight-cli`) | Done; host tests pass |
| Firmware image for the NK3ANH | Builds (about 250 kB of the 588 kB firmware region) |
| Flashing the NK3ANH | Done: first flash with the steps of `provision`, update with `flash` |
| On the device | Verified: `info`, key generation, a signature over 100 kB (checked with an independent BIP-340 verifier), refusals, the touch timeout, the key surviving a reboot and a firmware update |
| On the device, not run yet | `delete`; `provision` as one target; the BIP-340 vectors cannot run on the device, since keys cannot be imported |
| Midnight wallet integration (`wallet/`) | Done: DUST registration and a tNIGHT transfer on Preview, signed by the device (see [Preview results](#preview-results)) |
| Shielded and DUST keys | Out of scope: they need a ZK prover, which does not fit this device |

The host tests run the app on Trussed's virtual platform, which replaces the flash, the RNG and
the touch button.

## What is signed

Midnight's unshielded signature is BIP-340 Schnorr over secp256k1, applied to `sha256(data)`. The
verifying key is the 32-byte x-only public key, and the address is `sha256(verifying key)`.

The host sends the data itself; the device computes the SHA-256. It never accepts a digest. The
device has no display, so a touch confirms that *something* is signed, not *what*. The host must
be trusted to show the user the right transaction.

## Device protocol

The app is reachable over two transports using the same opcodes and argument/payload layouts:

1. **USB CTAPHID** vendor command `0x73`:
   - Request: `op || arguments`
   - Reply: `status || payload`; the payload is present only when the status is `0x00`
2. **NFC (ISO 14443-4) and USB CCID** via ISO 7816-4 APDUs:
   - AID: `F0 4D 49 44 4E 49 47 48 54` (`0xF0` + ASCII `"MIDNIGHT"`)
   - `SELECT` (`00 A4 04 00 09 F04D49444E49474854`) clears any stale signing session and returns the 7-byte `Info` payload
   - Commands: `CLA = 0x80`, `INS = op`, `P1 = 0x00`, `P2 = 0x00`, `Data = arguments`; reply data is `payload` followed by SW1/SW2 (`90 00` on success)
   - Over NFC (`Interface::Contactless`), tapping the device is the user-presence confirmation (the capacitive touch button is unavailable while NFC-powered); over USB CCID (`Interface::Contact`), touch is still required.

| Op | Name | Arguments | Payload | Touch |
|---:|---|---|---|---|
| `0x00` | Info | none | `version(1) ‖ slot_count(1) ‖ used_slots(1) ‖ max_data_len(4, BE)` | no |
| `0x01` | Generate | `slot(1)` | `public_key(32)` | yes |
| `0x02` | PublicKey | `slot(1)` | `public_key(32)` | no |
| `0x03` | SignInit | `slot(1) ‖ data_len(4, BE)` | none | no |
| `0x04` | SignUpdate | chunk of data | none | no |
| `0x05` | SignFinish | none | `signature(64)` | yes |
| `0x06` | Delete | `slot(1)` | none | yes |
| `0x10` | SeedImport | `seed(64)` | `fingerprint(4)` | yes |
| `0x11` | SeedDelete | none | none | yes |
| `0x12` | SeedInfo | none | `present(1) ‖ fingerprint(4)` | no |
| `0x13` | HdPublicKey | `account(4, BE) ‖ role(1) ‖ index(4, BE)` | `public_key(32)` | no |
| `0x14` | HdSignInit | `account(4, BE) ‖ role(1) ‖ index(4, BE) ‖ data_len(4, BE)` | none | no |
| `0x15` | Entropy | `len(1)` (`16` or `32`) | `entropy(len)` | yes |

| Status | Meaning |
|---:|---|
| `0x00` | Ok |
| `0x01` | InvalidOp |
| `0x02` | InvalidLength |
| `0x03` | InvalidSlot |
| `0x04` | KeyExists |
| `0x05` | NoKey |
| `0x06` | UserPresenceRequired: no touch within 30 s, or cancelled |
| `0x07` | NoSession: SignUpdate or SignFinish without SignInit |
| `0x08` | DataTooLarge |
| `0x09` | Internal |
| `0x0a` | InvalidPath: HD path component out of bounds (`>= 2^31`) or disallowed role |

Rules:

- There are 4 raw key slots (0 to 3), completely independent of the optional HD seed. Generate refuses a slot that holds a key; delete it first.
- The optional HD seed (`0x10`–`0x15`) stores a BIP-32 secp256k1 root extended key derived from a 64-byte BIP-39 seed. Paths are restricted on-device to Midnight's canonical `m/44'/2400'/account'/role/index` with `role ∈ {0 (NightExternal), 1 (NightInternal)}`, matching Lace and `@midnight-ntwrk/wallet-sdk-hd`. `HdSignInit` reuses `SignUpdate` and `SignFinish`.
- One signature covers 1 byte to 1 MiB of data. SignInit announces the length; SignFinish refuses
  unless exactly that many bytes arrived.
- Any request other than SignUpdate and SignFinish ends a signing session, as does any error in
  one. A session produces at most one signature.
- CTAPHID messages on this board carry at most 3072 bytes, so the host sends chunks of 2048.

These numbers are an interface. `protocol.rs` holds them and the regression tests pin them.

## Security properties and limits

- **Key generation:** 32 bytes from the device RNG through Trussed; no import, no export.
- **Key storage:** the secret is a file in the app's directory on the internal flash, in the MCU.
  It is **not** in the SE050 secure element: the SE050 does not offer BIP-340.
- **Development configuration:** the Hacker board is provisioned without secure boot, and the
  `develop` feature turns off flash encryption. Anyone with the board and a debugger can read the
  key. This is a prototype, not custody-grade hardware.
- **Signing:** fresh auxiliary randomness per signature; the device verifies each signature before
  returning it, and the host client verifies it again against the slot's public key.
- **No PIN yet:** possession of the device plus a touch is enough to sign.

## Layout

| Path | Content |
|---|---|
| `components/midnight-app/` | The app: `protocol.rs` (wire format), `crypto.rs` (BIP-340), `lib.rs` (commands) |
| `components/nitrokey-midnight-cli/` | Host library and the `midnight-nk3` tool: CTAPHID over Linux hidraw |
| `wallet/` | Midnight wallet scripts (TypeScript) with the NIGHT key in the device |
| `midnight.mk` | Build, test and flash targets, apart from upstream's Makefiles |
| `flake.nix`, `nix/lpc55.nix` | Toolchain shell (rustup, ARM GCC, flip-link, nitropy) and the `lpc55` flashing tool as a package |
| `docs/midnight.md` | This document |

## Build and test

Everything runs inside the Nix flake's shell; nothing is installed on the system.

```sh
nix develop
make -f midnight.mk test     # app and host client tests, clippy, rustfmt
make -f midnight.mk build    # artifacts/midnight-nk3xn.bin
```

`rustup` fetches the toolchain pinned in `rust-toolchain.toml` on first use.

### Tests

Every command has tests of three kinds, as modules in `components/*/tests/`:

- `positive`: it does what it should, including the official BIP-340 signing vectors.
- `negative`: it refuses what it should: malformed requests, missing keys, no touch, a device
  that returns a wrong signature, CTAPHID violations.
- `regression`: properties that must not drift: wire constants and packet bytes, `sha256(data)`
  hashed exactly once, key persistence across a power cycle, session rules.

A new command or behaviour gets all three.

## USB access (udev)

Without a udev rule, only root can open the device. The rules below use the `plugdev` group instead
of `uaccess`, because `uaccess` does not apply to SSH sessions:

```udev
# /etc/udev/rules.d/70-nitrokey-midnight.rules
# NXP LPC55 ROM bootloader (blank NK3ANH)
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1fc9", ATTRS{idProduct}=="0021", GROUP="plugdev", MODE="0660"
# Nitrokey 3 bootloader
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="20a0", ATTRS{idProduct}=="42dd", GROUP="plugdev", MODE="0660"
# Nitrokey 3 firmware
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="20a0", ATTRS{idProduct}=="42b2", GROUP="plugdev", MODE="0660"
SUBSYSTEM=="usb", ATTRS{idVendor}=="20a0", ATTRS{idProduct}=="42b2", GROUP="plugdev", MODE="0660"
```

Ensure your user is in the `plugdev` group, then reload rules and replug the device:

```sh
sudo udevadm control --reload
```

## Flashing

The targets follow upstream's `utils/lpc55-builder` flow for the development
configuration, without the FIDO provisioning step, which this image does not need. The steps of
`provision` were run by hand on one board and `flash` as a target; `provision` as one target has
not been run yet. `flash` keeps the keys: it erases only the firmware region.

The [`lpc55`](https://github.com/lpc55/lpc55-host) tool is not in nixpkgs; the flake packages it
(`nix build .#lpc55`) and puts it in the shell.

```sh
make -f midnight.mk provision   # blank board, shown by lsusb as 1fc9:0021
make -f midnight.mk flash       # board that already runs this firmware
make -f midnight.mk reset       # erase everything, back to the blank state
```

`provision` writes the development CMPA configuration and the keystore. It burns no fuses and seals
nothing; `reset` undoes it. If the firmware does not start, force the ROM bootloader with the
bootloader pin (see `docs/lpc55-quickstart.md`, Troubleshooting).

## Using the device

```sh
cargo run -p nitrokey-midnight-cli -- info
cargo run -p nitrokey-midnight-cli -- generate 0          # touch (on-device key, no seed phrase)
cargo run -p nitrokey-midnight-cli -- pubkey 0
cargo run -p nitrokey-midnight-cli -- sign 0 data.bin     # touch; prints the signature in hex
cargo run -p nitrokey-midnight-cli -- verify <pubkey> <signature> data.bin   # no device needed
cargo run -p nitrokey-midnight-cli -- delete 0            # touch

# Optional BIP-39 / Lace-compatible HD seed (m/44'/2400'/account'/role/index):
cargo run -p nitrokey-midnight-cli -- seed generate --words 24 [--passphrase] [--export-wallet-seeds wallet/.wallet-seed]
cargo run -p nitrokey-midnight-cli -- seed restore [--passphrase] [--export-wallet-seeds wallet/.wallet-seed]
cargo run -p nitrokey-midnight-cli -- seed info
cargo run -p nitrokey-midnight-cli -- hd pubkey [--account 0] [--role 0] [--index 0]
cargo run -p nitrokey-midnight-cli -- hd sign [--account 0] [--role 0] [--index 0] data.bin
cargo run -p nitrokey-midnight-cli -- seed delete
```

`nitropy nk3 version`, `status` and `reboot --bootloader` keep working through the admin app.

## Midnight wallet

`wallet/` holds scripts on the Midnight wallet SDK. The unshielded wallet is started from the
device's public key only; the SDK's `SignSegment` callback runs `midnight-nk3 sign`, and each
signature is checked with the ledger's `verifySignature` before the wallet gets it.

The DUST and shielded keys come from a software seed in `wallet/.wallet-seed` (git-ignored).
They are witnesses of ZK proofs and cannot live in the device. They pay fees and own no NIGHT.

```sh
cargo build -p nitrokey-midnight-cli                       # the scripts call target/debug/midnight-nk3
docker run -d -p 127.0.0.1:6300:6300 midnightntwrk/proof-server:9.0.2
cd wallet && npm install
npx tsx src/probe.ts            # signature format check, no device needed
npx tsx src/status.ts           # address and balances; fund the address at the Preview faucet
npx tsx src/register-dust.ts    # touch: registers the NIGHT for DUST generation
npx tsx src/transfer.ts 10      # touch: 10 tNIGHT to the key in slot 1 (or pass an address)
```

Settings come from the environment, see `wallet/src/config.ts` (`MN_PROOF_SERVER`, `NK3_MODE` (`slot` or `hd`), `NK3_SLOT`,
`NK3_RECEIVER_SLOT`, `NK3_ACCOUNT`, `NK3_ROLE`, `NK3_INDEX`, `MN_SEED_FILE`, `NK3_TOUCH_ATTEMPTS`). A sync of Preview takes about four minutes, so the
signer asks for the touch again, ten times by default, before it gives up.

### Preview results

2026-11-25, Midnight Preview, device UUID `113EC3A3…3153`, firmware image
`9ad12269…b975` (sha256). Looked up in the Preview indexer by transaction identifier.

| What | Identifier | Block | Result |
|---|---|---:|---|
| DUST registration, 2 device signatures | `005e1420e074420780c0af7cb3cc2f2fd653b98d007a71be5e9831c380085f8ac3` | 268541 | `SUCCESS` |
| Transfer of 10 tNIGHT from slot 0 to slot 1, 2 device signatures | `00a4c621cf3c6be15207d4386b5ddaa56a732ceece61f0421c41ef411ad82d7b24` | 268596 | `SUCCESS` |

- Sender (slot 0): `mn_addr_preview18j4r3nkv4nv9llsyujsryxgken6zrj4pv86h6y2aahhf9uz59jwq38drcj`,
  5,000 tNIGHT from the faucet, 4,990 after the transfer.
- Receiver (slot 1): `mn_addr_preview12kz6xjpwr0yxg8f232c4wezgxg2ylea4q6tgsnj9mnu0a2lrwtps9hw954`,
  10 tNIGHT after the transfer.
- The signed segments were 372, 372, 366 and 178 bytes.
- No negative test reached the chain; a wrong signature is stopped by `verifySignature` on the
  host before submission.

## Staying up to date with upstream

The fork is meant to be rebased onto upstream releases. To keep that cheap:

- New code lives in new files and directories (see [Layout](#layout)).
- Changes to upstream files are small, additive and marked with a `midnight:` comment where the
  format allows one.
- The stock image still builds from this branch (`make -C runners/embedded build-nk3xn`), so a
  rebase problem shows up as a build failure, not as a silent change.

Upstream files this branch touches:

| File | Change |
|---|---|
| `components/apps/Cargo.toml` | optional dependency `midnight-app` |
| `components/apps/src/lib.rs` | `MidnightApp` type, field, client count, CTAPHID dispatch entry, `App` impl |
| `components/boards/Cargo.toml` | FIDO behind a default feature `fido` |
| `components/boards/src/init.rs` | `FidoData` behind `cfg(feature = "fido")` |
| `runners/embedded/Cargo.toml` | app set as features: `nk3` (default) and `midnight` |
| `docs/ctaphid-commands.md` | row for vendor command `0x73` |
| `README.md` | replaced by this fork's README; keep ours in a conflict |
| `Cargo.lock`, `.gitignore` | new crates; `/artifacts/` |

Procedure:

```sh
git fetch upstream --tags
git rebase <new upstream tag>       # branch midnight
# Cargo.lock conflict: take upstream's file ("ours" during a rebase), let cargo add our crates
#   git checkout --ours Cargo.lock && cargo metadata --format-version 1 >/dev/null
#   git add Cargo.lock && git rebase --continue
make -f midnight.mk test
make -f midnight.mk build
make -C runners/embedded check-nk3xn    # the stock image still checks
```

After a rebase, look at three things upstream may have changed under us:

1. `CTAPHID_MESSAGE_SIZE` in `components/boards/src/init.rs` (3072): `CHUNK_LEN` in the host
   client must stay below it.
2. `docs/ctaphid-commands.md`: vendor command `0x73` must still be free.
3. The `trussed`, `trussed-core` and `ctaphid-app` versions: the app uses only the client traits
   and `trussed::virt` in tests.

## Next steps

1. A scripted hardware test run (it needs a person for the touches), including `delete` and
   malformed frames.
2. A version string that names this fork's commit; the image still reports upstream's.
3. Automated tests for the wallet scripts.
4. Hardening: PIN, a decision on backup, parsing the data on the device so that it can enforce a
   policy.
