# Nitrokey firmware with Midnight support

<br>

<p align="center">Nitrokey 3A NFC Hacker firmware and tools for <a href="https://midnight.network">Midnight</a> signing over USB and unplugged passive NFC.</p>
<p align="center">
  <a href="#getting-started">Getting started</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#troubleshooting">Troubleshooting</a><br>
  Experimental and unaudited for now.
</p>
<br>

## Getting started

`nitrokey-midnight` turns a **Nitrokey 3A NFC Hacker** into a hardware signer for [Midnight](https://midnight.network). It is forked from [Nitrokey 3 firmware](https://github.com/Nitrokey/nitrokey-3-firmware) with unrelated apps stripped out so only the keystore, USB/NFC transports, and Midnight signer remain.

- **BIP-340 Schnorr signing:** Keys are generated and stored on chip and never leave flash.
- **Lace-compatible HD wallet or raw slots:** Store a BIP-39 seed or use raw key slots.
- **On-device PIN & touch:** Touch button confirmation over USB with physical tap but also PIN over NFC.
- **Unplugged passive NFC:** Tap directly against an iPhone without USB power or batteries.
## Installation

You need a Nitrokey 3A NFC Hacker on Linux with udev rules configured ([USB udev setup](docs/midnight.md#usb-access-udev)).

1. Install build dependencies, Rust (`rust-toolchain.toml` picks the exact target), and flashing tools:

  ```console
  sudo apt install git make curl pkg-config build-essential \
      clang libclang-dev llvm gcc-arm-none-eabi libudev-dev usbutils pipx
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  cargo install flip-link lpc55
  pipx install pynitrokey
  ```

2. Build and flash the firmware:

  ```console
  # First-time setup on a blank Hacker board (erases flash):
  make -f midnight.mk provision

  # Update an already-provisioned stick (keeps your keys and PIN):
  make -f midnight.mk flash
  ```
3. Check that the stick answers over USB:

  ```console
  cargo run -p nitrokey-midnight-cli -- info
  ```

<details>
<summary>:bulb: Optional: using Nix</summary>

If you already use Nix with flakes, `nix develop` drops you into a shell with all build and flash tools preinstalled.

</details>

## Usage

### Wallet setup

Create a new Lace-compatible HD seed on the stick (or restore an existing mnemonic) and print your public key:

```console
midnight-nk3 seed generate --words 24   # or: midnight-nk3 seed restore
midnight-nk3 hd pubkey
```

### Sign & verify

```console
NK3_PIN=1234 midnight-nk3 hd sign payload.bin
midnight-nk3 verify <verifying_key_hex> <signature_hex> payload.bin
```

### Passive NFC (iPhone)

Unplug the stick from USB so passive NFC activates, then hold the **back face** of the bare PCB flat against the top-back of your iPhone with the metal USB-A plug angled away. See [demo/README.md](demo/README.md) for the iPhone CoreNFC wallet and LAN bridge.

Keep in mind this is just for demo and we strongly recommend using a PIN with NFC.

### Midnight Preview wallet (USB)

Register DUST and send `tNIGHT` on Midnight Preview using your stick over USB (requires Node 24+ and a local proof server):

```console
cargo build -p nitrokey-midnight-cli
docker run -d -p 127.0.0.1:6300:6300 midnightntwrk/proof-server:9.0.2
cd wallet && npm install
npx tsx src/status.ts
npx tsx src/register-dust.ts
npx tsx src/transfer.ts 1 mn_addr_preview1…
```

## Documentation

- [Protocol, CLI reference & security notes](docs/midnight.md)
- [iPhone NFC wallet & bridge](demo/README.md)
- [Upstream Nitrokey 3 firmware](https://github.com/Nitrokey/nitrokey-3-firmware)

## Troubleshooting

#### no Nitrokey 3 found
Run `lsusb`: `20a0:42b2` is running firmware; `1fc9:0021` is a blank bootloader waiting for `make -f midnight.mk provision`.

#### permission denied on /dev/hidraw*
Install `70-nitrokey-midnight.rules` and reload udev rules ([instructions](docs/midnight.md#usb-access-udev)).

#### Tag response error on iPhone
Make sure USB is unplugged, angle the metal USB-A plug away from the phone, and keep fingers off the PCB antenna traces.

#### PinRequired or PinLocked
Export `NK3_PIN=...` for USB commands or enter your PIN in the iPhone app. If locked out, `make -f midnight.mk reset` wipes the stick clean.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
