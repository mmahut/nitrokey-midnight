//! Wire format of the Midnight app.  These values are an interface: never renumber them.
//!
//! Request: `op || arguments`.  Reply: `status || payload`, with a payload only for `Status::Ok`.

pub const PROTOCOL_VERSION: u8 = 1;
pub const SLOT_COUNT: u8 = 4;
/// Largest `data` accepted for one signature, in bytes.
pub const MAX_DATA_LEN: u32 = 1 << 20;
/// ISO 7816-4 AID for NFC / CCID (`0xF0` proprietary prefix + ASCII `"MIDNIGHT"`).
pub const AID: &[u8] = b"\xf0MIDNIGHT";
/// Proprietary ISO 7816-4 CLA byte used by all Midnight APDU commands.
pub const APDU_CLA: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    /// `-> version(1) || slot_count(1) || used_slots_bitmask(1) || max_data_len(4, BE)`
    Info = 0x00,
    /// `slot(1) -> public_key(32)`; needs a touch; fails if the slot holds a key.
    Generate = 0x01,
    /// `slot(1) -> public_key(32)`
    PublicKey = 0x02,
    /// `slot(1) || data_len(4, BE) ->`
    SignInit = 0x03,
    /// `chunk ->`
    SignUpdate = 0x04,
    /// `-> signature(64)`; needs a touch.
    SignFinish = 0x05,
    /// `slot(1) ->`; needs a touch.
    Delete = 0x06,
    /// `seed(64) -> fingerprint(4)`; needs a touch; fails if a seed is already stored.
    SeedImport = 0x10,
    /// `->`; needs a touch; fails if no seed is stored.
    SeedDelete = 0x11,
    /// `-> present(1) || fingerprint(4)`
    SeedInfo = 0x12,
    /// `account(4, BE) || role(1) || index(4, BE) -> public_key(32)`
    HdPublicKey = 0x13,
    /// `account(4, BE) || role(1) || index(4, BE) || data_len(4, BE) ->`
    HdSignInit = 0x14,
    /// `len(1) -> entropy(len)` (`len` is 16 or 32); needs a touch.
    Entropy = 0x15,
    /// `-> pin_set(1) || verified(1) || retries_remaining(1)`
    PinStatus = 0x20,
    /// `pin(4..=64) ->`
    PinVerify = 0x21,
    /// `pin(0 or 4..=64) ->`; needs a touch; if a PIN is already set, must be verified first.
    PinSet = 0x22,
}

impl TryFrom<u8> for Op {
    type Error = Status;

    fn try_from(op: u8) -> Result<Self, Status> {
        Ok(match op {
            0x00 => Self::Info,
            0x01 => Self::Generate,
            0x02 => Self::PublicKey,
            0x03 => Self::SignInit,
            0x04 => Self::SignUpdate,
            0x05 => Self::SignFinish,
            0x06 => Self::Delete,
            0x10 => Self::SeedImport,
            0x11 => Self::SeedDelete,
            0x12 => Self::SeedInfo,
            0x13 => Self::HdPublicKey,
            0x14 => Self::HdSignInit,
            0x15 => Self::Entropy,
            0x20 => Self::PinStatus,
            0x21 => Self::PinVerify,
            0x22 => Self::PinSet,
            _ => return Err(Status::InvalidOp),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0x00,
    InvalidOp = 0x01,
    InvalidLength = 0x02,
    InvalidSlot = 0x03,
    KeyExists = 0x04,
    NoKey = 0x05,
    /// No touch within the timeout, or the request was cancelled.
    UserPresenceRequired = 0x06,
    /// SignUpdate or SignFinish without a SignInit before it.
    NoSession = 0x07,
    DataTooLarge = 0x08,
    Internal = 0x09,
    /// HD derivation path component out of bounds or role disallowed.
    InvalidPath = 0x0a,
    /// A PIN is set and must be verified before this operation.
    PinRequired = 0x0b,
    /// The supplied PIN did not match.
    PinInvalid = 0x0c,
    /// Too many failed PIN attempts; PIN is locked.
    PinLocked = 0x0d,
}

impl TryFrom<u8> for Status {
    type Error = u8;

    fn try_from(status: u8) -> Result<Self, u8> {
        Ok(match status {
            0x00 => Self::Ok,
            0x01 => Self::InvalidOp,
            0x02 => Self::InvalidLength,
            0x03 => Self::InvalidSlot,
            0x04 => Self::KeyExists,
            0x05 => Self::NoKey,
            0x06 => Self::UserPresenceRequired,
            0x07 => Self::NoSession,
            0x08 => Self::DataTooLarge,
            0x09 => Self::Internal,
            0x0a => Self::InvalidPath,
            0x0b => Self::PinRequired,
            0x0c => Self::PinInvalid,
            0x0d => Self::PinLocked,
            other => return Err(other),
        })
    }
}
