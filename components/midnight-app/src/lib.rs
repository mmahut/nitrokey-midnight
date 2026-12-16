//! Midnight signing app for the Nitrokey 3.
//!
//! Signs Midnight unshielded (NIGHT) transaction data: BIP-340 Schnorr over secp256k1 on
//! `sha256(data)`.  The verifying key is the 32-byte x-only public key.
//!
//! The app is reached through CTAPHID vendor command `0x73`.  The wire format is described in
//! `docs/midnight.md` and fixed by the constants in [`protocol`].

#![cfg_attr(not(test), no_std)]

pub mod apdu;
pub mod bip32;
pub mod crypto;
pub mod protocol;

use ctaphid_app::{Command, Error as CtaphidError, VendorCommand};
use heapless_bytes::BytesView;
use littlefs2_core::{path, Path, PathBuf};
use protocol::{Op, Status, MAX_DATA_LEN, PROTOCOL_VERSION, SLOT_COUNT};
use sha2::{Digest as _, Sha256};
use trussed_core::{
    try_syscall,
    types::{Location, Message},
    CryptoClient, FilesystemClient, InterruptFlag, UiClient,
};
use zeroize::Zeroize;

pub const COMMAND: VendorCommand = VendorCommand::H73;

const KEY_LOCATION: Location = Location::Internal;
const KEY_PATHS: [&Path; SLOT_COUNT as usize] = [
    path!("key.0"),
    path!("key.1"),
    path!("key.2"),
    path!("key.3"),
];
const SEED_PATH: &Path = path!("seed");
const PIN_PATH: &Path = path!("pin");
const PIN_SALT_LEN: usize = 16;
const PIN_RECORD_LEN: usize = PIN_SALT_LEN + 32 + 1;
pub const PIN_MIN_LEN: usize = 4;
pub const PIN_MAX_LEN: usize = 64;
pub const PIN_MAX_RETRIES: u8 = 5;
/// Draws of the RNG before key generation gives up.  One draw fails with probability 2^-128.
const KEYGEN_ATTEMPTS: usize = 4;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// How long the device waits for a touch, in milliseconds.
    pub user_presence_timeout_ms: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            user_presence_timeout_ms: 30_000,
        }
    }
}

struct Session {
    secret: [u8; crypto::SECRET_LEN],
    expected: u32,
    received: u32,
    hasher: Sha256,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

pub(crate) trait ReplyBuf {
    fn put(&mut self, data: &[u8]) -> Result<(), Status>;
}

impl ReplyBuf for BytesView {
    fn put(&mut self, data: &[u8]) -> Result<(), Status> {
        self.extend_from_slice(data).map_err(|_| Status::Internal)
    }
}

pub struct App<T> {
    trussed: T,
    options: Options,
    pub(crate) session: Option<Session>,
    pub(crate) pin_verified: bool,
}

impl<T> App<T>
where
    T: CryptoClient + FilesystemClient + UiClient,
{
    pub fn new(trussed: T, options: Options) -> Self {
        Self {
            trussed,
            options,
            session: None,
            pin_verified: false,
        }
    }

    /// Handles one CTAPHID request and writes the payload of a successful reply.
    fn handle(&mut self, request: &[u8], reply: &mut BytesView) -> Result<(), Status> {
        let op = request.first().map(|&op| Op::try_from(op));
        let args = request.get(1..).unwrap_or(&[]);
        self.handle_op(op, args, false, reply)
    }

    /// Handles one parsed operation and writes the payload of a successful reply.
    ///
    /// When `contactless` is true (NFC), tapping the device is the user-presence confirmation.
    pub(crate) fn handle_op<R: ReplyBuf + ?Sized>(
        &mut self,
        op: Option<Result<Op, Status>>,
        args: &[u8],
        contactless: bool,
        reply: &mut R,
    ) -> Result<(), Status> {
        // Only the data of one signature may sit between SignInit and SignFinish: anything
        // else, malformed requests included, ends the session.
        if !matches!(op, Some(Ok(Op::SignUpdate | Op::SignFinish))) {
            self.session = None;
        }
        let op = op.ok_or(Status::InvalidLength)??;

        match op {
            Op::Info => {
                expect_len(args, 0)?;
                let mut used = 0u8;
                for slot in 0..SLOT_COUNT {
                    if matches!(self.secret_exists(slot), Ok(true)) {
                        used |= 1 << slot;
                    }
                }
                reply.put(&[PROTOCOL_VERSION, SLOT_COUNT, used])?;
                reply.put(&MAX_DATA_LEN.to_be_bytes())
            }
            Op::Generate => {
                let slot = slot_arg(args)?;
                self.require_pin()?;
                if self.secret_exists(slot)? {
                    return Err(Status::KeyExists);
                }
                self.user_presence(contactless)?;
                let public = self.generate(slot)?;
                reply.put(&public)
            }
            Op::PublicKey => {
                let slot = slot_arg(args)?;
                let mut secret = self.read_secret(slot)?;
                let public = crypto::public_key(&secret);
                secret.zeroize();
                reply.put(&public.map_err(|_| Status::Internal)?)
            }
            Op::SignInit => {
                expect_len(args, 5)?;
                let slot = check_slot(args[0])?;
                let expected = u32::from_be_bytes([args[1], args[2], args[3], args[4]]);
                if expected == 0 {
                    return Err(Status::InvalidLength);
                }
                if expected > MAX_DATA_LEN {
                    return Err(Status::DataTooLarge);
                }
                self.require_pin()?;
                let secret = self.read_secret(slot)?;
                self.session = Some(Session {
                    secret,
                    expected,
                    received: 0,
                    hasher: Sha256::new(),
                });
                Ok(())
            }
            Op::SignUpdate => {
                let session = self.session.as_mut().ok_or(Status::NoSession)?;
                let len = u32::try_from(args.len()).map_err(|_| Status::DataTooLarge)?;
                if len == 0 {
                    self.session = None;
                    return Err(Status::InvalidLength);
                }
                if len > session.expected - session.received {
                    self.session = None;
                    return Err(Status::DataTooLarge);
                }
                session.hasher.update(args);
                session.received += len;
                Ok(())
            }
            Op::SignFinish => {
                // The session ends here whatever happens next.
                let mut session = self.session.take().ok_or(Status::NoSession)?;
                expect_len(args, 0)?;
                if session.received != session.expected {
                    return Err(Status::InvalidLength);
                }
                self.require_pin()?;
                let digest: [u8; crypto::DIGEST_LEN] = session.hasher.finalize_reset().into();
                self.user_presence(contactless)?;
                let signature = self.sign_with_secret(&session.secret, &digest)?;
                session.secret.zeroize();
                reply.put(&signature)
            }
            Op::Delete => {
                let slot = slot_arg(args)?;
                self.require_pin()?;
                if !self.secret_exists(slot)? {
                    return Err(Status::NoKey);
                }
                self.user_presence(contactless)?;
                try_syscall!(self
                    .trussed
                    .remove_file(KEY_LOCATION, PathBuf::from(KEY_PATHS[slot as usize])))
                .map_err(|_| Status::Internal)?;
                Ok(())
            }
            Op::SeedImport => {
                expect_len(args, bip32::SEED_LEN)?;
                self.require_pin()?;
                if self.seed_exists()? {
                    return Err(Status::KeyExists);
                }
                let root = bip32::ExtendedKey::from_seed(args).map_err(|_| Status::Internal)?;
                let fingerprint = root.fingerprint().map_err(|_| Status::Internal)?;
                self.user_presence(contactless)?;
                self.write_root_key(&root)?;
                reply.put(&fingerprint)
            }
            Op::SeedDelete => {
                expect_len(args, 0)?;
                self.require_pin()?;
                if !self.seed_exists()? {
                    return Err(Status::NoKey);
                }
                self.user_presence(contactless)?;
                try_syscall!(self
                    .trussed
                    .remove_file(KEY_LOCATION, PathBuf::from(SEED_PATH)))
                .map_err(|_| Status::Internal)?;
                Ok(())
            }
            Op::SeedInfo => {
                expect_len(args, 0)?;
                if !self.seed_exists()? {
                    reply.put(&[0u8; 1 + bip32::FINGERPRINT_LEN])
                } else {
                    let root = self.read_root_key()?;
                    let fingerprint = root.fingerprint().map_err(|_| Status::Internal)?;
                    reply.put(&[1u8])?;
                    reply.put(&fingerprint)
                }
            }
            Op::HdPublicKey => {
                let (account, role, index) = parse_hd_path(args)?;
                let root = self.read_root_key()?;
                let child = root
                    .derive_midnight(account, role, index)
                    .map_err(|_| Status::Internal)?;
                let public = crypto::public_key(child.secret()).map_err(|_| Status::Internal)?;
                reply.put(&public)
            }
            Op::HdSignInit => {
                expect_len(args, 13)?;
                let (account, role, index) = parse_hd_path(&args[..9])?;
                let expected = u32::from_be_bytes([args[9], args[10], args[11], args[12]]);
                if expected == 0 {
                    return Err(Status::InvalidLength);
                }
                if expected > MAX_DATA_LEN {
                    return Err(Status::DataTooLarge);
                }
                self.require_pin()?;
                let root = self.read_root_key()?;
                let child = root
                    .derive_midnight(account, role, index)
                    .map_err(|_| Status::Internal)?;
                self.session = Some(Session {
                    secret: *child.secret(),
                    expected,
                    received: 0,
                    hasher: Sha256::new(),
                });
                Ok(())
            }
            Op::Entropy => {
                expect_len(args, 1)?;
                let len = match args[0] {
                    16 | 32 => usize::from(args[0]),
                    _ => return Err(Status::InvalidLength),
                };
                self.require_pin()?;
                self.user_presence(contactless)?;
                let mut rand =
                    try_syscall!(self.trussed.random_bytes(len)).map_err(|_| Status::Internal)?;
                if rand.bytes.len() != len {
                    rand.bytes.zeroize();
                    return Err(Status::Internal);
                }
                let result = reply.put(&rand.bytes);
                rand.bytes.zeroize();
                result
            }
            Op::PinStatus => {
                expect_len(args, 0)?;
                if !self.pin_exists()? {
                    reply.put(&[0, 1, PIN_MAX_RETRIES])
                } else {
                    let (_, _, retries) = self.read_pin_record()?;
                    reply.put(&[1, u8::from(self.pin_verified), retries])
                }
            }
            Op::PinVerify => {
                if !(PIN_MIN_LEN..=PIN_MAX_LEN).contains(&args.len()) {
                    return Err(Status::InvalidLength);
                }
                if !self.pin_exists()? {
                    return Err(Status::NoKey);
                }
                let (salt, expected, retries) = self.read_pin_record()?;
                if retries == 0 {
                    self.pin_verified = false;
                    return Err(Status::PinLocked);
                }
                let computed = hash_pin(&salt, args);
                let mut diff = 0u8;
                for (a, b) in computed.iter().zip(expected.iter()) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    if retries < PIN_MAX_RETRIES {
                        self.write_pin_record(&salt, &expected, PIN_MAX_RETRIES)?;
                    }
                    self.pin_verified = true;
                    Ok(())
                } else {
                    self.pin_verified = false;
                    let remaining = retries - 1;
                    self.write_pin_record(&salt, &expected, remaining)?;
                    if remaining == 0 {
                        Err(Status::PinLocked)
                    } else {
                        Err(Status::PinInvalid)
                    }
                }
            }
            Op::PinSet => {
                if !args.is_empty() && !(PIN_MIN_LEN..=PIN_MAX_LEN).contains(&args.len()) {
                    return Err(Status::InvalidLength);
                }
                let had_pin = self.pin_exists()?;
                if had_pin && !self.pin_verified {
                    return Err(Status::PinRequired);
                }
                self.user_presence(contactless)?;
                if args.is_empty() {
                    if had_pin {
                        try_syscall!(self
                            .trussed
                            .remove_file(KEY_LOCATION, PathBuf::from(PIN_PATH)))
                        .map_err(|_| Status::Internal)?;
                    }
                    self.pin_verified = false;
                    Ok(())
                } else {
                    let mut rand = self.random()?;
                    let mut salt = [0u8; PIN_SALT_LEN];
                    salt.copy_from_slice(&rand[..PIN_SALT_LEN]);
                    rand.zeroize();
                    let hash = hash_pin(&salt, args);
                    self.write_pin_record(&salt, &hash, PIN_MAX_RETRIES)?;
                    self.pin_verified = true;
                    Ok(())
                }
            }
        }
    }

    fn user_presence(&mut self, contactless: bool) -> Result<(), Status> {
        if contactless {
            return Ok(());
        }
        let reply = try_syscall!(self
            .trussed
            .confirm_user_present(self.options.user_presence_timeout_ms))
        .map_err(|_| Status::Internal)?;
        reply.result.map_err(|_| Status::UserPresenceRequired)
    }

    fn random(&mut self) -> Result<[u8; 32], Status> {
        let reply = try_syscall!(self.trussed.random_bytes(32)).map_err(|_| Status::Internal)?;
        <[u8; 32]>::try_from(reply.bytes.as_slice()).map_err(|_| Status::Internal)
    }

    fn secret_exists(&mut self, slot: u8) -> Result<bool, Status> {
        let path = PathBuf::from(KEY_PATHS[slot as usize]);
        let metadata = try_syscall!(self.trussed.entry_metadata(KEY_LOCATION, path))
            .map_err(|_| Status::Internal)?
            .metadata;
        match metadata {
            None => Ok(false),
            Some(meta) if meta.is_file() && meta.len() == crypto::SECRET_LEN => Ok(true),
            // A file of another length (or non-file) is damage, not an empty slot.
            Some(_) => Err(Status::Internal),
        }
    }

    fn read_secret(&mut self, slot: u8) -> Result<[u8; crypto::SECRET_LEN], Status> {
        if !self.secret_exists(slot)? {
            return Err(Status::NoKey);
        }
        let path = PathBuf::from(KEY_PATHS[slot as usize]);
        let mut reply = try_syscall!(self.trussed.read_file(KEY_LOCATION, path))
            .map_err(|_| Status::Internal)?;
        let secret = <[u8; crypto::SECRET_LEN]>::try_from(reply.data.as_slice());
        reply.data.zeroize();
        secret.map_err(|_| Status::Internal)
    }

    fn generate(&mut self, slot: u8) -> Result<[u8; crypto::PUBLIC_LEN], Status> {
        for _ in 0..KEYGEN_ATTEMPTS {
            let mut candidate = self.random()?;
            let pair = crypto::keypair(&candidate);
            candidate.zeroize();
            let Ok((mut secret, public)) = pair else {
                continue;
            };
            let data = Message::try_from(&secret[..]).map_err(|_| Status::Internal);
            secret.zeroize();
            let written = try_syscall!(self.trussed.write_file(
                KEY_LOCATION,
                PathBuf::from(KEY_PATHS[slot as usize]),
                data?,
                None
            ));
            written.map_err(|_| Status::Internal)?;
            return Ok(public);
        }
        Err(Status::Internal)
    }

    fn seed_exists(&mut self) -> Result<bool, Status> {
        let path = PathBuf::from(SEED_PATH);
        let metadata = try_syscall!(self.trussed.entry_metadata(KEY_LOCATION, path))
            .map_err(|_| Status::Internal)?
            .metadata;
        match metadata {
            None => Ok(false),
            Some(meta) if meta.is_file() && meta.len() == bip32::EXTENDED_KEY_LEN => Ok(true),
            Some(_) => Err(Status::Internal),
        }
    }

    fn read_root_key(&mut self) -> Result<bip32::ExtendedKey, Status> {
        if !self.seed_exists()? {
            return Err(Status::NoKey);
        }
        let path = PathBuf::from(SEED_PATH);
        let mut reply = try_syscall!(self.trussed.read_file(KEY_LOCATION, path))
            .map_err(|_| Status::Internal)?;
        let parsed = <[u8; bip32::EXTENDED_KEY_LEN]>::try_from(reply.data.as_slice())
            .map_err(|_| Status::Internal)
            .and_then(|mut bytes| {
                let key = bip32::ExtendedKey::from_bytes(&bytes).map_err(|_| Status::Internal);
                bytes.zeroize();
                key
            });
        reply.data.zeroize();
        parsed
    }

    fn write_root_key(&mut self, root: &bip32::ExtendedKey) -> Result<(), Status> {
        let mut raw = root.to_bytes();
        let data = Message::try_from(&raw[..]).map_err(|_| Status::Internal);
        raw.zeroize();
        let written = try_syscall!(self.trussed.write_file(
            KEY_LOCATION,
            PathBuf::from(SEED_PATH),
            data?,
            None
        ));
        written.map_err(|_| Status::Internal)?;
        Ok(())
    }

    fn pin_exists(&mut self) -> Result<bool, Status> {
        let path = PathBuf::from(PIN_PATH);
        let metadata = try_syscall!(self.trussed.entry_metadata(KEY_LOCATION, path))
            .map_err(|_| Status::Internal)?
            .metadata;
        match metadata {
            None => Ok(false),
            Some(meta) if meta.is_file() && meta.len() == PIN_RECORD_LEN => Ok(true),
            Some(_) => Err(Status::Internal),
        }
    }

    fn require_pin(&mut self) -> Result<(), Status> {
        if self.pin_exists()? && !self.pin_verified {
            return Err(Status::PinRequired);
        }
        Ok(())
    }

    fn read_pin_record(&mut self) -> Result<([u8; PIN_SALT_LEN], [u8; 32], u8), Status> {
        let reply = try_syscall!(self
            .trussed
            .read_file(KEY_LOCATION, PathBuf::from(PIN_PATH)))
        .map_err(|_| Status::Internal)?;
        let bytes: [u8; PIN_RECORD_LEN] = reply
            .data
            .as_slice()
            .try_into()
            .map_err(|_| Status::Internal)?;
        let mut salt = [0u8; PIN_SALT_LEN];
        let mut hash = [0u8; 32];
        salt.copy_from_slice(&bytes[..PIN_SALT_LEN]);
        hash.copy_from_slice(&bytes[PIN_SALT_LEN..PIN_SALT_LEN + 32]);
        Ok((salt, hash, bytes[PIN_RECORD_LEN - 1]))
    }

    fn write_pin_record(
        &mut self,
        salt: &[u8; PIN_SALT_LEN],
        hash: &[u8; 32],
        retries: u8,
    ) -> Result<(), Status> {
        let mut record = [0u8; PIN_RECORD_LEN];
        record[..PIN_SALT_LEN].copy_from_slice(salt);
        record[PIN_SALT_LEN..PIN_SALT_LEN + 32].copy_from_slice(hash);
        record[PIN_RECORD_LEN - 1] = retries;
        let data = Message::try_from(&record[..]).map_err(|_| Status::Internal)?;
        try_syscall!(self
            .trussed
            .write_file(KEY_LOCATION, PathBuf::from(PIN_PATH), data, None))
        .map_err(|_| Status::Internal)?;
        Ok(())
    }

    fn sign_with_secret(
        &mut self,
        secret: &[u8; crypto::SECRET_LEN],
        digest: &[u8; crypto::DIGEST_LEN],
    ) -> Result<[u8; crypto::SIGNATURE_LEN], Status> {
        let mut aux_rand = self.random()?;
        let signature = crypto::sign_digest(secret, digest, &aux_rand);
        aux_rand.zeroize();
        signature.map_err(|_| Status::Internal)
    }
}

fn expect_len(args: &[u8], len: usize) -> Result<(), Status> {
    if args.len() == len {
        Ok(())
    } else {
        Err(Status::InvalidLength)
    }
}

fn check_slot(slot: u8) -> Result<u8, Status> {
    if slot < SLOT_COUNT {
        Ok(slot)
    } else {
        Err(Status::InvalidSlot)
    }
}

fn slot_arg(args: &[u8]) -> Result<u8, Status> {
    expect_len(args, 1)?;
    check_slot(args[0])
}

fn parse_hd_path(args: &[u8]) -> Result<(u32, u8, u32), Status> {
    expect_len(args, 9)?;
    let account = u32::from_be_bytes([args[0], args[1], args[2], args[3]]);
    let role = args[4];
    let index = u32::from_be_bytes([args[5], args[6], args[7], args[8]]);
    if account >= bip32::HARDENED_BIT || index >= bip32::HARDENED_BIT {
        return Err(Status::InvalidPath);
    }
    if role != bip32::ROLE_NIGHT_EXTERNAL && role != bip32::ROLE_NIGHT_INTERNAL {
        return Err(Status::InvalidPath);
    }
    Ok((account, role, index))
}

fn hash_pin(salt: &[u8; PIN_SALT_LEN], pin: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"midnight-nk3:pin:v1");
    hasher.update(salt);
    hasher.update(pin);
    hasher.finalize().into()
}

impl<T> ctaphid_app::App<'static> for App<T>
where
    T: CryptoClient + FilesystemClient + UiClient,
{
    fn commands(&self) -> &'static [Command] {
        &[Command::Vendor(COMMAND)]
    }

    fn interrupt(&self) -> Option<&'static InterruptFlag> {
        self.trussed.interrupt()
    }

    fn call(
        &mut self,
        command: Command,
        request: &[u8],
        response: &mut BytesView,
    ) -> Result<(), CtaphidError> {
        if command != Command::Vendor(COMMAND) {
            return Err(CtaphidError::InvalidCommand);
        }
        // Every reply starts with a status byte; the payload follows only on success.
        response.clear();
        response
            .push(Status::Ok as u8)
            .map_err(|_| CtaphidError::InvalidLength)?;
        if let Err(status) = self.handle(request, response) {
            response.clear();
            response
                .push(status as u8)
                .map_err(|_| CtaphidError::InvalidLength)?;
        }
        Ok(())
    }
}
