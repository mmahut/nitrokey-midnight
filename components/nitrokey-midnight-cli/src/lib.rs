//! Host client for the Midnight app of the Nitrokey 3.
//!
//! [`Device`] speaks the app's protocol over any [`Transport`]; [`ctaphid::Channel`] is the
//! transport for a real device, reached through [`hidraw`].

pub mod bip39;
mod bip39_words;
pub mod ctaphid;
pub mod hex;
pub mod hidraw;

use std::{fmt, io};

use midnight_app::{
    bip32, crypto,
    protocol::{Op, Status},
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize;

/// CTAPHID vendor command of the Midnight app.
pub const COMMAND: u8 = midnight_app::COMMAND as u8;
/// Bytes of data per SignUpdate.  The firmware's CTAPHID buffer holds 3072 bytes.
pub const CHUNK_LEN: usize = 2048;

pub type PublicKey = [u8; crypto::PUBLIC_LEN];
pub type Signature = [u8; crypto::SIGNATURE_LEN];

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The device broke the CTAPHID or the app protocol.
    Protocol(&'static str),
    /// CTAPHID error code from the device.
    Ctaphid(u8),
    /// The app refused the request.
    Status(Status),
    RequestTooLarge(usize),
    /// The device returned a signature that does not verify under its own public key.
    BadSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "device I/O failed: {error}"),
            Self::Protocol(what) => write!(f, "protocol error: {what}"),
            Self::Ctaphid(0x01) => write!(
                f,
                "the device has no Midnight app (CTAPHID invalid command)"
            ),
            Self::Ctaphid(code) => write!(f, "CTAPHID error 0x{code:02x}"),
            Self::Status(Status::UserPresenceRequired) => {
                write!(f, "the device was not touched in time")
            }
            Self::Status(Status::NoKey) => write!(f, "the slot holds no key"),
            Self::Status(Status::KeyExists) => write!(f, "the slot already holds a key"),
            Self::Status(Status::InvalidSlot) => write!(f, "no such slot"),
            Self::Status(Status::InvalidPath) => write!(f, "invalid HD derivation path"),
            Self::Status(Status::PinRequired) => write!(
                f,
                "PIN verification required (set NK3_PIN or run `pin verify`)"
            ),
            Self::Status(Status::PinInvalid) => write!(f, "wrong PIN"),
            Self::Status(Status::PinLocked) => {
                write!(f, "PIN locked after too many failed attempts")
            }
            Self::Status(Status::DataTooLarge) => write!(f, "the data is too large for the device"),
            Self::Status(status) => write!(f, "the device refused the request: {status:?}"),
            Self::RequestTooLarge(len) => {
                write!(f, "a request of {len} bytes does not fit CTAPHID")
            }
            Self::BadSignature => write!(f, "the device returned a signature that does not verify"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Carries one request to the device and returns its reply.
pub trait Transport {
    fn call(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub protocol_version: u8,
    pub slot_count: u8,
    /// Bit `n` is set if slot `n` holds a key.
    pub used_slots: u8,
    pub max_data_len: u32,
}

impl Info {
    pub fn slot_used(&self, slot: u8) -> bool {
        slot < 8 && self.used_slots & (1 << slot) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinStatus {
    pub set: bool,
    pub verified: bool,
    pub retries_remaining: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedInfo {
    pub present: bool,
    pub fingerprint: [u8; bip32::FINGERPRINT_LEN],
}

/// Derived 32-byte DUST and Shielded (Zswap) seeds for host-side ZK proving.
///
/// Contains neither the BIP-39 master seed nor any parent chain code, so it cannot be used to
/// derive the hardware-held unshielded NIGHT key.
pub struct ExportedWalletSeeds {
    pub dust: [u8; 32],
    pub shielded: [u8; 32],
}

impl Drop for ExportedWalletSeeds {
    fn drop(&mut self) {
        self.dust.zeroize();
        self.shielded.zeroize();
    }
}

/// Derives only the host-side DUST (`role=2`) and Shielded/Zswap (`role=3`) seeds from a 64-byte
/// BIP-39 master seed at `m/44'/2400'/account'/{2,3}/index`.
pub fn derive_host_wallet_seeds(
    seed: &[u8; bip32::SEED_LEN],
    account: u32,
    index: u32,
) -> Result<ExportedWalletSeeds, bip32::Bip32Error> {
    let root = bip32::ExtendedKey::from_seed(seed)?;
    let dust = root.derive_midnight(account, bip32::ROLE_DUST, index)?;
    let shielded = root.derive_midnight(account, bip32::ROLE_ZSWAP, index)?;
    Ok(ExportedWalletSeeds {
        dust: *dust.secret(),
        shielded: *shielded.secret(),
    })
}

/// The Midnight address bytes of a verifying key: `sha256(vk)`.
pub fn address_bytes(public: &PublicKey) -> [u8; 32] {
    Sha256::digest(public).into()
}

/// Whether `signature` is Midnight's signature of `data` under `public`.
pub fn verify(public: &PublicKey, data: &[u8], signature: &Signature) -> bool {
    crypto::verify_digest(public, &Sha256::digest(data).into(), signature)
}

pub struct Device<T> {
    transport: T,
}

impl<T: Transport> Device<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    fn request(&mut self, op: Op, args: &[u8]) -> Result<Vec<u8>, Error> {
        let mut request = Vec::with_capacity(1 + args.len());
        request.push(op as u8);
        request.extend_from_slice(args);
        let mut reply = self.transport.call(COMMAND, &request)?;
        let Some(&status) = reply.first() else {
            return Err(Error::Protocol("empty reply"));
        };
        match Status::try_from(status) {
            Ok(Status::Ok) => {
                reply.remove(0);
                Ok(reply)
            }
            Ok(status) if reply.len() == 1 => Err(Error::Status(status)),
            Ok(_) => Err(Error::Protocol("error reply with a payload")),
            Err(_) => Err(Error::Protocol("unknown status")),
        }
    }

    fn request_exact<const N: usize>(&mut self, op: Op, args: &[u8]) -> Result<[u8; N], Error> {
        self.request(op, args)?
            .try_into()
            .map_err(|_| Error::Protocol("reply of the wrong length"))
    }

    pub fn info(&mut self) -> Result<Info, Error> {
        let reply: [u8; 7] = self.request_exact(Op::Info, &[])?;
        Ok(Info {
            protocol_version: reply[0],
            slot_count: reply[1],
            used_slots: reply[2],
            max_data_len: u32::from_be_bytes([reply[3], reply[4], reply[5], reply[6]]),
        })
    }

    /// Generates a key in an empty slot.  Needs a touch.
    pub fn generate(&mut self, slot: u8) -> Result<PublicKey, Error> {
        self.request_exact(Op::Generate, &[slot])
    }

    pub fn public_key(&mut self, slot: u8) -> Result<PublicKey, Error> {
        self.request_exact(Op::PublicKey, &[slot])
    }

    /// Deletes the key of a slot for good.  Needs a touch.
    pub fn delete(&mut self, slot: u8) -> Result<(), Error> {
        self.request_exact::<0>(Op::Delete, &[slot]).map(|_| ())
    }

    /// Signs `data` as Midnight does: BIP-340 over `sha256(data)`.  Needs a touch.
    ///
    /// The signature is checked against the slot's public key before it is returned.
    pub fn sign(&mut self, slot: u8, data: &[u8]) -> Result<Signature, Error> {
        let len = u32::try_from(data.len()).map_err(|_| Error::Status(Status::DataTooLarge))?;
        let public = self.public_key(slot)?;

        let mut init = [slot, 0, 0, 0, 0];
        init[1..].copy_from_slice(&len.to_be_bytes());
        self.request_exact::<0>(Op::SignInit, &init)?;
        for chunk in data.chunks(CHUNK_LEN) {
            self.request_exact::<0>(Op::SignUpdate, chunk)?;
        }
        let signature: Signature = self.request_exact(Op::SignFinish, &[])?;

        if !verify(&public, data, &signature) {
            return Err(Error::BadSignature);
        }
        Ok(signature)
    }

    /// Imports a 64-byte BIP-39 master seed onto the device.  Needs a touch.
    pub fn seed_import(
        &mut self,
        seed: &[u8; bip32::SEED_LEN],
    ) -> Result<[u8; bip32::FINGERPRINT_LEN], Error> {
        self.request_exact(Op::SeedImport, seed)
    }

    /// Deletes the stored HD seed for good.  Needs a touch.
    pub fn seed_delete(&mut self) -> Result<(), Error> {
        self.request_exact::<0>(Op::SeedDelete, &[]).map(|_| ())
    }

    /// Reports whether an HD seed is stored and its 4-byte master fingerprint.
    pub fn seed_info(&mut self) -> Result<SeedInfo, Error> {
        let reply: [u8; 5] = self.request_exact(Op::SeedInfo, &[])?;
        match reply[0] {
            0 | 1 => Ok(SeedInfo {
                present: reply[0] == 1,
                fingerprint: [reply[1], reply[2], reply[3], reply[4]],
            }),
            _ => Err(Error::Protocol("invalid seed presence byte")),
        }
    }

    /// Reads the x-only verifying key derived at `m/44'/2400'/account'/role/index`.
    pub fn hd_public_key(
        &mut self,
        account: u32,
        role: u8,
        index: u32,
    ) -> Result<PublicKey, Error> {
        let mut args = [0u8; 9];
        args[0..4].copy_from_slice(&account.to_be_bytes());
        args[4] = role;
        args[5..9].copy_from_slice(&index.to_be_bytes());
        self.request_exact(Op::HdPublicKey, &args)
    }

    /// Signs `data` with the HD key at `m/44'/2400'/account'/role/index`.  Needs a touch.
    ///
    /// The signature is checked against the derived public key before it is returned.
    pub fn hd_sign(
        &mut self,
        account: u32,
        role: u8,
        index: u32,
        data: &[u8],
    ) -> Result<Signature, Error> {
        let len = u32::try_from(data.len()).map_err(|_| Error::Status(Status::DataTooLarge))?;
        let public = self.hd_public_key(account, role, index)?;

        let mut init = [0u8; 13];
        init[0..4].copy_from_slice(&account.to_be_bytes());
        init[4] = role;
        init[5..9].copy_from_slice(&index.to_be_bytes());
        init[9..13].copy_from_slice(&len.to_be_bytes());
        self.request_exact::<0>(Op::HdSignInit, &init)?;
        for chunk in data.chunks(CHUNK_LEN) {
            self.request_exact::<0>(Op::SignUpdate, chunk)?;
        }
        let signature: Signature = self.request_exact(Op::SignFinish, &[])?;

        if !verify(&public, data, &signature) {
            return Err(Error::BadSignature);
        }
        Ok(signature)
    }

    /// Requests 16 or 32 bytes of hardware TRNG entropy from the device.  Needs a touch.
    pub fn entropy(&mut self, len: u8) -> Result<Vec<u8>, Error> {
        let bytes = self.request(Op::Entropy, &[len])?;
        if bytes.len() != usize::from(len) {
            return Err(Error::Protocol("entropy reply of the wrong length"));
        }
        Ok(bytes)
    }

    /// Reports whether a PIN is set, whether it is verified in this session, and remaining retries.
    pub fn pin_status(&mut self) -> Result<PinStatus, Error> {
        let reply: [u8; 3] = self.request_exact(Op::PinStatus, &[])?;
        match (reply[0], reply[1]) {
            (0 | 1, 0 | 1) => Ok(PinStatus {
                set: reply[0] == 1,
                verified: reply[1] == 1,
                retries_remaining: reply[2],
            }),
            _ => Err(Error::Protocol("invalid pin status reply")),
        }
    }

    /// Verifies the device PIN for the current session.
    pub fn pin_verify(&mut self, pin: &[u8]) -> Result<(), Error> {
        self.request_exact::<0>(Op::PinVerify, pin).map(|_| ())
    }

    /// Sets, changes, or clears (empty slice) the device PIN.  Needs a touch.
    pub fn pin_set(&mut self, new_pin: &[u8]) -> Result<(), Error> {
        self.request_exact::<0>(Op::PinSet, new_pin).map(|_| ())
    }
}
