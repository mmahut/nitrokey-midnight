//! ISO 7816-4 APDU transport (NFC and USB CCID) for the Midnight app.
//!
//! Commands use `CLA = 0x80`, `INS = Op as u8`, `P1 = 0x00`, `P2 = 0x00`, and carry the same
//! argument bytes and reply payload as the CTAPHID transport.
//!
//! On [`Interface::Contactless`] (NFC), tapping the device is itself the user-presence
//! confirmation, since the capacitive touch button is unavailable while NFC-powered.

use apdu_app::{App as ApduApp, CommandView, Interface, Result as ApduResult};
use heapless::VecView;
use iso7816::{Aid, Status as IsoStatus};
use trussed_core::{CryptoClient, FilesystemClient, UiClient};

use crate::{
    protocol::{Op, Status, AID, APDU_CLA},
    App, ReplyBuf,
};

impl ReplyBuf for VecView<u8> {
    fn put(&mut self, data: &[u8]) -> Result<(), Status> {
        self.extend_from_slice(data).map_err(|_| Status::Internal)
    }
}

impl From<Status> for IsoStatus {
    fn from(status: Status) -> Self {
        match status {
            Status::Ok => Self::Success,
            Status::InvalidOp => Self::InstructionNotSupportedOrInvalid,
            Status::InvalidLength | Status::DataTooLarge => Self::WrongLength,
            Status::InvalidSlot | Status::InvalidPath => Self::IncorrectDataParameter,
            Status::KeyExists | Status::NoSession => Self::ConditionsOfUseNotSatisfied,
            Status::NoKey => Self::NotFound,
            Status::UserPresenceRequired | Status::PinRequired => Self::SecurityStatusNotSatisfied,
            Status::PinInvalid => Self::VerificationFailed,
            Status::PinLocked => Self::ConditionsOfUseNotSatisfied,
            Status::Internal => Self::UnspecifiedCheckingError,
        }
    }
}

impl<T> iso7816::App for App<T>
where
    T: CryptoClient + FilesystemClient + UiClient,
{
    fn aid(&self) -> Aid {
        Aid::new(AID)
    }
}

impl<T> ApduApp for App<T>
where
    T: CryptoClient + FilesystemClient + UiClient,
{
    fn select(
        &mut self,
        interface: Interface,
        apdu: CommandView<'_>,
        reply: &mut VecView<u8>,
    ) -> ApduResult {
        // CoreNFC's automatic `select-identifiers` probe omits Le (expected == 0);
        // writing reply data then makes apdu-dispatch reply 61 07 instead of 90 00,
        // causing CoreNFC to reject the tag. Only return Info when Le > 0.
        self.session = None;
        if apdu.expected() == 0 {
            return Ok(());
        }
        self.handle_op(
            Some(Ok(Op::Info)),
            &[],
            interface == Interface::Contactless,
            reply,
        )
        .map_err(IsoStatus::from)
    }

    fn deselect(&mut self) {
        self.session = None;
        self.pin_verified = false;
    }

    fn call(
        &mut self,
        interface: Interface,
        apdu: CommandView<'_>,
        reply: &mut VecView<u8>,
    ) -> ApduResult {
        if apdu.class().into_inner() != APDU_CLA {
            self.session = None;
            return Err(IsoStatus::ClassNotSupported);
        }
        if apdu.p1 != 0 || apdu.p2 != 0 {
            self.session = None;
            return Err(IsoStatus::IncorrectP1OrP2Parameter);
        }
        let op = Op::try_from(u8::from(apdu.instruction()));
        self.handle_op(
            Some(op),
            apdu.data(),
            interface == Interface::Contactless,
            reply,
        )
        .map_err(IsoStatus::from)
    }
}
