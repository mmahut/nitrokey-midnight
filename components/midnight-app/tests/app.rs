//! Tests of the Midnight app against Trussed's virtual platform.
//!
//! Every command has tests in each of the three modules: `positive` (it does what it should),
//! `negative` (it refuses what it should) and `regression` (properties that must not drift:
//! the wire format, the signed message, persistence, session rules).

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

use apdu_app::{App as ApduApp, CommandView, Interface};
use ctaphid_app::{App as CtaphidApp, Command, Error as CtaphidError, VendorCommand};
use heapless::Vec as HeaplessVec;
use heapless_bytes::Bytes;
use iso7816::{App as _, Status as IsoStatus};
use midnight_app::{
    bip32, crypto,
    protocol::{Op, Status, AID, APDU_CLA, MAX_DATA_LEN, PROTOCOL_VERSION, SLOT_COUNT},
    App, Options, COMMAND,
};
use sha2::{Digest as _, Sha256};
use trussed::{
    platform::{Platform as _, UserInterface},
    virt::{self, StorageConfig, StoreConfig},
};
use trussed_core::types::consent::Level;

type Client<'a> = virt::Client<'a>;

/// A touch button the test controls, which also counts how often it was asked.
#[derive(Clone, Default)]
struct Button {
    pressed: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
}

impl Button {
    fn press(&self) {
        self.pressed.store(true, Ordering::SeqCst);
    }
    fn release(&self) {
        self.pressed.store(false, Ordering::SeqCst);
    }
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl UserInterface for Button {
    fn check_user_presence(&mut self) -> Level {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.pressed.load(Ordering::SeqCst) {
            Level::Normal
        } else {
            Level::None
        }
    }
}

fn with_store<R>(store: StoreConfig, f: impl FnOnce(&mut App<Client<'_>>, &Button) -> R) -> R {
    let button = Button::default();
    button.press();
    virt::with_platform(store, |mut platform| {
        platform
            .user_interface()
            .set_inner(Box::new(button.clone()));
        platform.run_client("midnight", |client| {
            let options = Options {
                user_presence_timeout_ms: 20,
            };
            f(&mut App::new(client, options), &button)
        })
    })
}

fn with_app<R>(f: impl FnOnce(&mut App<Client<'_>>, &Button) -> R) -> R {
    with_store(StoreConfig::ram(), f)
}

/// Sends one request; returns the status and the payload.
fn call(app: &mut App<Client<'_>>, request: &[u8]) -> (Status, Vec<u8>) {
    let mut response = Bytes::<7609>::new();
    CtaphidApp::call(app, Command::Vendor(COMMAND), request, &mut response)
        .expect("the app answers every request to its command");
    let status = Status::try_from(response[0]).expect("known status");
    (status, response[1..].to_vec())
}

fn ok(app: &mut App<Client<'_>>, request: &[u8]) -> Vec<u8> {
    let (status, payload) = call(app, request);
    assert_eq!(status, Status::Ok, "request {request:02x?}");
    payload
}

fn fails(app: &mut App<Client<'_>>, request: &[u8], expected: Status) {
    let (status, payload) = call(app, request);
    assert_eq!(status, expected, "request {request:02x?}");
    assert!(payload.is_empty(), "an error carries no payload");
}

fn generate(app: &mut App<Client<'_>>, slot: u8) -> [u8; 32] {
    ok(app, &[Op::Generate as u8, slot]).try_into().unwrap()
}

fn sign_init(slot: u8, len: u32) -> Vec<u8> {
    let mut request = vec![Op::SignInit as u8, slot];
    request.extend_from_slice(&len.to_be_bytes());
    request
}

fn update(chunk: &[u8]) -> Vec<u8> {
    let mut request = vec![Op::SignUpdate as u8];
    request.extend_from_slice(chunk);
    request
}

fn sign_chunked(app: &mut App<Client<'_>>, slot: u8, data: &[u8], chunk: usize) -> [u8; 64] {
    ok(app, &sign_init(slot, data.len() as u32));
    for chunk in data.chunks(chunk) {
        ok(app, &update(chunk));
    }
    ok(app, &[Op::SignFinish as u8]).try_into().unwrap()
}

fn sign(app: &mut App<Client<'_>>, slot: u8, data: &[u8]) -> [u8; 64] {
    sign_chunked(app, slot, data, 1024)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn info(app: &mut App<Client<'_>>) -> Vec<u8> {
    ok(app, &[Op::Info as u8])
}

fn seed_import_req(seed: &[u8]) -> Vec<u8> {
    let mut req = vec![Op::SeedImport as u8];
    req.extend_from_slice(seed);
    req
}

fn hd_pubkey_req(account: u32, role: u8, index: u32) -> Vec<u8> {
    let mut req = vec![Op::HdPublicKey as u8];
    req.extend_from_slice(&account.to_be_bytes());
    req.push(role);
    req.extend_from_slice(&index.to_be_bytes());
    req
}

fn hd_sign_init_req(account: u32, role: u8, index: u32, len: u32) -> Vec<u8> {
    let mut req = vec![Op::HdSignInit as u8];
    req.extend_from_slice(&account.to_be_bytes());
    req.push(role);
    req.extend_from_slice(&index.to_be_bytes());
    req.extend_from_slice(&len.to_be_bytes());
    req
}

fn hd_sign(app: &mut App<Client<'_>>, account: u32, role: u8, index: u32, data: &[u8]) -> [u8; 64] {
    ok(
        app,
        &hd_sign_init_req(account, role, index, data.len() as u32),
    );
    for chunk in data.chunks(1024) {
        ok(app, &update(chunk));
    }
    ok(app, &[Op::SignFinish as u8]).try_into().unwrap()
}

fn apdu_bytes(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut raw = vec![cla, ins, p1, p2];
    if !data.is_empty() {
        assert!(data.len() <= 255);
        raw.push(data.len() as u8);
        raw.extend_from_slice(data);
    }
    raw
}

fn apdu_select(app: &mut App<Client<'_>>, interface: Interface) -> Result<Vec<u8>, IsoStatus> {
    let mut raw = apdu_bytes(0x00, 0xa4, 0x04, 0x00, AID);
    raw.push(0x00);
    let cmd = CommandView::try_from(raw.as_slice()).unwrap();
    let mut reply = HeaplessVec::<u8, 256>::new();
    app.select(interface, cmd, &mut reply)?;
    Ok(reply.to_vec())
}

fn apdu_call(
    app: &mut App<Client<'_>>,
    interface: Interface,
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<Vec<u8>, IsoStatus> {
    let raw = apdu_bytes(cla, ins, p1, p2, data);
    let cmd = CommandView::try_from(raw.as_slice()).unwrap();
    let mut reply = HeaplessVec::<u8, 256>::new();
    ApduApp::call(app, interface, cmd, &mut reply)?;
    Ok(reply.to_vec())
}

mod positive {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn info_on_a_new_device() {
        with_app(|app, _| {
            let mut expected = vec![PROTOCOL_VERSION, SLOT_COUNT, 0];
            expected.extend_from_slice(&MAX_DATA_LEN.to_be_bytes());
            assert_eq!(info(app), expected);
        })
    }

    #[test]
    fn info_lists_used_slots() {
        with_app(|app, _| {
            generate(app, 0);
            generate(app, 3);
            assert_eq!(info(app)[2], 0b1001);
        })
    }

    #[test]
    fn generate_returns_the_public_key() {
        with_app(|app, _| {
            let public = generate(app, 1);
            assert_eq!(ok(app, &[Op::PublicKey as u8, 1]), public);
        })
    }

    #[test]
    fn slots_hold_different_keys() {
        with_app(|app, _| {
            let keys: Vec<_> = (0..SLOT_COUNT).map(|slot| generate(app, slot)).collect();
            for (i, a) in keys.iter().enumerate() {
                for b in &keys[i + 1..] {
                    assert_ne!(a, b);
                }
            }
        })
    }

    #[test]
    fn signature_verifies_over_sha256_of_data() {
        with_app(|app, _| {
            let public = generate(app, 0);
            let data = b"midnight:intent-data";
            let signature = sign(app, 0, data);
            assert!(crypto::verify_digest(&public, &sha256(data), &signature));
        })
    }

    #[test]
    fn chunking_does_not_change_what_is_signed() {
        with_app(|app, _| {
            let public = generate(app, 0);
            let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
            for chunk in [1, 63, 64, 65, 5000] {
                let signature = sign_chunked(app, 0, &data, chunk);
                assert!(crypto::verify_digest(&public, &sha256(&data), &signature));
            }
        })
    }

    #[test]
    fn largest_data_is_accepted() {
        with_app(|app, _| {
            let public = generate(app, 0);
            let data = vec![0xa5; MAX_DATA_LEN as usize];
            let signature = sign_chunked(app, 0, &data, 7000);
            assert!(crypto::verify_digest(&public, &sha256(&data), &signature));
        })
    }

    #[test]
    fn each_slot_signs_with_its_own_key() {
        with_app(|app, _| {
            let first = generate(app, 0);
            let second = generate(app, 1);
            let signature = sign(app, 1, b"data");
            assert!(crypto::verify_digest(&second, &sha256(b"data"), &signature));
            assert!(!crypto::verify_digest(&first, &sha256(b"data"), &signature));
        })
    }

    #[test]
    fn delete_frees_the_slot() {
        with_app(|app, _| {
            let old = generate(app, 2);
            ok(app, &[Op::Delete as u8, 2]);
            assert_eq!(info(app)[2], 0);
            fails(app, &[Op::PublicKey as u8, 2], Status::NoKey);
            assert_ne!(generate(app, 2), old);
        })
    }

    #[test]
    fn touch_is_asked_once_per_guarded_operation() {
        with_app(|app, button| {
            generate(app, 0);
            assert_eq!(button.asked(), 1);
            sign(app, 0, b"data");
            assert_eq!(button.asked(), 2);
            ok(app, &[Op::Delete as u8, 0]);
            assert_eq!(button.asked(), 3);
        })
    }

    /// Official BIP-340 test vectors 0 and 1 (bitcoin/bips, bip-0340/test-vectors.csv).
    #[test]
    fn bip340_signing_vectors() {
        // secret, public key, auxiliary randomness, message, signature
        type Vector = ([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 64]);
        let vectors: [Vector; 2] = [
            (
                hex!("0000000000000000000000000000000000000000000000000000000000000003"),
                hex!("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"),
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                hex!("0000000000000000000000000000000000000000000000000000000000000000"),
                hex!("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
                     "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"),
            ),
            (
                hex!("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"),
                hex!("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659"),
                hex!("0000000000000000000000000000000000000000000000000000000000000001"),
                hex!("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"),
                hex!("6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
                     "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"),
            ),
        ];
        for (secret, public, aux_rand, message, signature) in vectors {
            assert_eq!(crypto::public_key(&secret), Ok(public));
            assert_eq!(
                crypto::sign_digest(&secret, &message, &aux_rand),
                Ok(signature)
            );
            assert!(crypto::verify_digest(&public, &message, &signature));
        }
    }

    #[test]
    fn apdu_select_returns_info() {
        with_app(|app, _| {
            generate(app, 2);
            let reply = apdu_select(app, Interface::Contactless).unwrap();
            assert_eq!(reply, info(app));
        })
    }

    #[test]
    fn apdu_select_without_le_returns_empty() {
        with_app(|app, _| {
            generate(app, 0);
            let mut init = vec![0u8];
            init.extend_from_slice(&4u32.to_be_bytes());
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();

            let raw = apdu_bytes(0x00, 0xa4, 0x04, 0x00, AID);
            let cmd = CommandView::try_from(raw.as_slice()).unwrap();
            let mut reply = HeaplessVec::<u8, 256>::new();
            app.select(Interface::Contactless, cmd, &mut reply).unwrap();
            assert!(reply.is_empty());

            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::SignFinish as u8,
                    0,
                    0,
                    &[]
                ),
                Err(IsoStatus::ConditionsOfUseNotSatisfied)
            );
        })
    }

    #[test]
    fn apdu_contactless_signs_without_touch() {
        with_app(|app, button| {
            let public = generate(app, 0);
            let asked_before = button.asked();
            button.release();

            // 366 bytes split across 200-byte short APDUs, matching a Midnight tx segment.
            let data: Vec<u8> = (0..366u32).map(|i| (i % 251) as u8).collect();
            let mut init = vec![0u8];
            init.extend_from_slice(&(data.len() as u32).to_be_bytes());
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            for chunk in data.chunks(200) {
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::SignUpdate as u8,
                    0,
                    0,
                    chunk,
                )
                .unwrap();
            }
            let sig: [u8; 64] = apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignFinish as u8,
                0,
                0,
                &[],
            )
            .unwrap()
            .try_into()
            .unwrap();

            assert!(crypto::verify_digest(&public, &sha256(&data), &sig));
            assert_eq!(
                button.asked(),
                asked_before,
                "NFC tap is user presence; touch button is not polled"
            );
        })
    }

    #[test]
    fn apdu_contact_signs_with_touch() {
        with_app(|app, button| {
            let public = generate(app, 0);
            let asked_before = button.asked();
            let data = b"usb ccid signing";
            let mut init = vec![0u8];
            init.extend_from_slice(&(data.len() as u32).to_be_bytes());
            apdu_call(
                app,
                Interface::Contact,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            apdu_call(
                app,
                Interface::Contact,
                APDU_CLA,
                Op::SignUpdate as u8,
                0,
                0,
                data,
            )
            .unwrap();
            let sig: [u8; 64] = apdu_call(
                app,
                Interface::Contact,
                APDU_CLA,
                Op::SignFinish as u8,
                0,
                0,
                &[],
            )
            .unwrap()
            .try_into()
            .unwrap();

            assert!(crypto::verify_digest(&public, &sha256(data), &sig));
            assert_eq!(button.asked(), asked_before + 1);
        })
    }

    #[test]
    fn seed_lifecycle_and_hd_signing() {
        with_app(|app, button| {
            // 24-word "abandon ... art" BIP-39 seed (no passphrase).
            let seed = hex!(
                "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
                "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
            );
            assert_eq!(ok(app, &[Op::SeedInfo as u8]), [0, 0, 0, 0, 0]);

            let fp: [u8; 4] = ok(app, &seed_import_req(&seed)).try_into().unwrap();
            assert_eq!(button.asked(), 1);
            let mut expected_info = vec![1u8];
            expected_info.extend_from_slice(&fp);
            assert_eq!(ok(app, &[Op::SeedInfo as u8]), expected_info);

            // Matches @midnight-ntwrk/wallet-sdk-hd + ledger-v9 vector.
            let pk0: [u8; 32] = ok(app, &hd_pubkey_req(0, bip32::ROLE_NIGHT_EXTERNAL, 0))
                .try_into()
                .unwrap();
            assert_eq!(
                pk0,
                hex!("1a106adf788d757917bcb7efab1eb2170c357dd12091f05114e85c1bcfad67ca")
            );
            let pk1: [u8; 32] = ok(app, &hd_pubkey_req(0, bip32::ROLE_NIGHT_EXTERNAL, 1))
                .try_into()
                .unwrap();
            let pk_int: [u8; 32] = ok(app, &hd_pubkey_req(0, bip32::ROLE_NIGHT_INTERNAL, 0))
                .try_into()
                .unwrap();
            assert_ne!(pk0, pk1);
            assert_ne!(pk0, pk_int);

            // Slot keys remain independent and optional alongside an HD seed.
            let slot_pk = generate(app, 0);
            assert_ne!(slot_pk, pk0);

            let data = b"midnight hd tx segment";
            let sig = hd_sign(app, 0, bip32::ROLE_NIGHT_EXTERNAL, 0, data);
            assert!(crypto::verify_digest(&pk0, &sha256(data), &sig));
            assert!(!crypto::verify_digest(&pk1, &sha256(data), &sig));

            ok(app, &[Op::SeedDelete as u8]);
            assert_eq!(ok(app, &[Op::SeedInfo as u8]), [0, 0, 0, 0, 0]);
            fails(
                app,
                &hd_pubkey_req(0, bip32::ROLE_NIGHT_EXTERNAL, 0),
                Status::NoKey,
            );
            // Deleting the HD seed leaves slot keys untouched.
            assert_eq!(ok(app, &[Op::PublicKey as u8, 0]), slot_pk);
        })
    }

    #[test]
    fn entropy_returns_requested_length() {
        with_app(|app, button| {
            let e16 = ok(app, &[Op::Entropy as u8, 16]);
            let e32 = ok(app, &[Op::Entropy as u8, 32]);
            assert_eq!(e16.len(), 16);
            assert_eq!(e32.len(), 32);
            assert_eq!(button.asked(), 2);
        })
    }

    #[test]
    fn apdu_contactless_hd_signing() {
        with_app(|app, button| {
            let seed = [0x42u8; 64];
            ok(app, &seed_import_req(&seed));
            let pk: [u8; 32] = ok(app, &hd_pubkey_req(0, 0, 0)).try_into().unwrap();
            let asked_before = button.asked();
            button.release();

            let data = b"nfc hd signing";
            let mut init = Vec::new();
            init.extend_from_slice(&0u32.to_be_bytes());
            init.push(0u8);
            init.extend_from_slice(&0u32.to_be_bytes());
            init.extend_from_slice(&(data.len() as u32).to_be_bytes());
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::HdSignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignUpdate as u8,
                0,
                0,
                data,
            )
            .unwrap();
            let sig: [u8; 64] = apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignFinish as u8,
                0,
                0,
                &[],
            )
            .unwrap()
            .try_into()
            .unwrap();
            assert!(crypto::verify_digest(&pk, &sha256(data), &sig));
            assert_eq!(button.asked(), asked_before);
        })
    }
}

mod negative {
    use super::*;

    #[test]
    fn empty_request() {
        with_app(|app, _| fails(app, &[], Status::InvalidLength))
    }

    #[test]
    fn unknown_ops() {
        with_app(|app, _| {
            for op in (0x07..=0x0f).chain(0x16..=0x1f).chain(0x23..=0xff) {
                fails(app, &[op], Status::InvalidOp);
                fails(app, &[op, 0], Status::InvalidOp);
            }
        })
    }

    #[test]
    fn other_vendor_commands_are_not_ours() {
        with_app(|app, _| {
            let mut response = Bytes::<64>::new();
            let result = CtaphidApp::call(
                app,
                Command::Vendor(VendorCommand::H72),
                &[0],
                &mut response,
            );
            assert_eq!(result, Err(CtaphidError::InvalidCommand));
            assert!(response.is_empty());
        })
    }

    #[test]
    fn info_takes_no_arguments() {
        with_app(|app, _| fails(app, &[Op::Info as u8, 0], Status::InvalidLength))
    }

    #[test]
    fn slot_arguments_are_checked() {
        with_app(|app, button| {
            for op in [Op::Generate, Op::PublicKey, Op::Delete] {
                fails(app, &[op as u8], Status::InvalidLength);
                fails(app, &[op as u8, 0, 0], Status::InvalidLength);
                fails(app, &[op as u8, SLOT_COUNT], Status::InvalidSlot);
                fails(app, &[op as u8, 0xff], Status::InvalidSlot);
            }
            assert_eq!(
                button.asked(),
                0,
                "a malformed request never asks for a touch"
            );
        })
    }

    #[test]
    fn generate_does_not_overwrite() {
        with_app(|app, button| {
            let public = generate(app, 0);
            fails(app, &[Op::Generate as u8, 0], Status::KeyExists);
            assert_eq!(button.asked(), 1, "refused before the touch");
            assert_eq!(ok(app, &[Op::PublicKey as u8, 0]), public);
        })
    }

    #[test]
    fn generate_needs_a_touch() {
        with_app(|app, button| {
            button.release();
            fails(app, &[Op::Generate as u8, 0], Status::UserPresenceRequired);
            assert_eq!(info(app)[2], 0, "no key was made");
        })
    }

    #[test]
    fn empty_slots_have_no_key() {
        with_app(|app, button| {
            generate(app, 0);
            fails(app, &[Op::PublicKey as u8, 1], Status::NoKey);
            fails(app, &[Op::Delete as u8, 1], Status::NoKey);
            fails(app, &sign_init(1, 4), Status::NoKey);
            assert_eq!(button.asked(), 1);
        })
    }

    #[test]
    fn delete_needs_a_touch() {
        with_app(|app, button| {
            let public = generate(app, 0);
            button.release();
            fails(app, &[Op::Delete as u8, 0], Status::UserPresenceRequired);
            assert_eq!(ok(app, &[Op::PublicKey as u8, 0]), public);
        })
    }

    #[test]
    fn sign_init_arguments_are_checked() {
        with_app(|app, _| {
            generate(app, 0);
            fails(app, &[Op::SignInit as u8], Status::InvalidLength);
            fails(
                app,
                &[Op::SignInit as u8, 0, 0, 0, 0],
                Status::InvalidLength,
            );
            fails(
                app,
                &[Op::SignInit as u8, 0, 0, 0, 0, 1, 0],
                Status::InvalidLength,
            );
            fails(app, &sign_init(SLOT_COUNT, 4), Status::InvalidSlot);
            fails(app, &sign_init(0, 0), Status::InvalidLength);
            fails(app, &sign_init(0, MAX_DATA_LEN + 1), Status::DataTooLarge);
            fails(app, &sign_init(0, u32::MAX), Status::DataTooLarge);
        })
    }

    #[test]
    fn update_and_finish_need_a_session() {
        with_app(|app, button| {
            generate(app, 0);
            fails(app, &update(b"data"), Status::NoSession);
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
            assert_eq!(button.asked(), 1);
        })
    }

    #[test]
    fn more_data_than_announced() {
        with_app(|app, _| {
            generate(app, 0);
            ok(app, &sign_init(0, 4));
            fails(app, &update(b"12345"), Status::DataTooLarge);
            // The session is gone, not truncated.
            fails(app, &[Op::SignFinish as u8], Status::NoSession);

            ok(app, &sign_init(0, 4));
            ok(app, &update(b"1234"));
            fails(app, &update(b"5"), Status::DataTooLarge);
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
        })
    }

    #[test]
    fn less_data_than_announced() {
        with_app(|app, button| {
            generate(app, 0);
            ok(app, &sign_init(0, 4));
            ok(app, &update(b"123"));
            fails(app, &[Op::SignFinish as u8], Status::InvalidLength);
            assert_eq!(button.asked(), 1, "refused before the touch");
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
        })
    }

    #[test]
    fn empty_update() {
        with_app(|app, _| {
            generate(app, 0);
            ok(app, &sign_init(0, 4));
            fails(app, &update(b""), Status::InvalidLength);
            fails(app, &update(b"1234"), Status::NoSession);
        })
    }

    #[test]
    fn finish_takes_no_arguments() {
        with_app(|app, button| {
            generate(app, 0);
            ok(app, &sign_init(0, 4));
            ok(app, &update(b"1234"));
            fails(app, &[Op::SignFinish as u8, 0], Status::InvalidLength);
            assert_eq!(button.asked(), 1);
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
        })
    }

    #[test]
    fn signing_needs_a_touch() {
        with_app(|app, button| {
            generate(app, 0);
            ok(app, &sign_init(0, 4));
            ok(app, &update(b"1234"));
            button.release();
            fails(app, &[Op::SignFinish as u8], Status::UserPresenceRequired);
            // A later touch does not release the refused signature.
            button.press();
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
        })
    }

    #[test]
    fn signing_with_a_deleted_key() {
        with_app(|app, _| {
            generate(app, 0);
            ok(app, &[Op::Delete as u8, 0]);
            fails(app, &sign_init(0, 4), Status::NoKey);
        })
    }

    #[test]
    fn tampered_signatures_and_keys_do_not_verify() {
        with_app(|app, _| {
            let public = generate(app, 0);
            let other = generate(app, 1);
            let data = b"pay 10 NIGHT";
            let digest = sha256(data);
            let signature = sign(app, 0, data);
            assert!(crypto::verify_digest(&public, &digest, &signature));

            assert!(!crypto::verify_digest(&other, &digest, &signature));
            assert!(!crypto::verify_digest(
                &public,
                &sha256(b"pay 99 NIGHT"),
                &signature
            ));
            for bit in 0..signature.len() * 8 {
                let mut tampered = signature;
                tampered[bit / 8] ^= 1 << (bit % 8);
                assert!(
                    !crypto::verify_digest(&public, &digest, &tampered),
                    "bit {bit}"
                );
            }
        })
    }

    #[test]
    fn invalid_secrets_are_rejected() {
        let zero = [0u8; 32];
        // The group order n, and the largest 256-bit value.
        let order =
            hex_literal::hex!("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        for secret in [zero, order, [0xff; 32]] {
            assert!(crypto::keypair(&secret).is_err());
            assert!(crypto::public_key(&secret).is_err());
            assert!(crypto::sign_digest(&secret, &[0; 32], &[0; 32]).is_err());
        }
    }

    /// BIP-340 test vector 5: the public key is not on the curve.
    #[test]
    fn public_key_not_on_the_curve() {
        let public =
            hex_literal::hex!("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34");
        assert!(!crypto::verify_digest(&public, &[0; 32], &[0; 64]));
    }

    #[test]
    fn apdu_contact_needs_touch() {
        with_app(|app, button| {
            generate(app, 0);
            button.release();
            let mut init = vec![0u8];
            init.extend_from_slice(&4u32.to_be_bytes());
            apdu_call(
                app,
                Interface::Contact,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            apdu_call(
                app,
                Interface::Contact,
                APDU_CLA,
                Op::SignUpdate as u8,
                0,
                0,
                b"1234",
            )
            .unwrap();
            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contact,
                    APDU_CLA,
                    Op::SignFinish as u8,
                    0,
                    0,
                    &[]
                ),
                Err(IsoStatus::SecurityStatusNotSatisfied)
            );
        })
    }

    #[test]
    fn apdu_rejects_wrong_cla_and_p1_p2() {
        with_app(|app, _| {
            generate(app, 0);
            let mut init = vec![0u8];
            init.extend_from_slice(&4u32.to_be_bytes());
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            assert_eq!(
                apdu_call(app, Interface::Contactless, 0x00, Op::Info as u8, 0, 0, &[]),
                Err(IsoStatus::ClassNotSupported)
            );
            // Wrong CLA ended the signing session.
            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::SignUpdate as u8,
                    0,
                    0,
                    b"1234"
                ),
                Err(IsoStatus::ConditionsOfUseNotSatisfied)
            );
            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::Info as u8,
                    1,
                    0,
                    &[]
                ),
                Err(IsoStatus::IncorrectP1OrP2Parameter)
            );
            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::Info as u8,
                    0,
                    1,
                    &[]
                ),
                Err(IsoStatus::IncorrectP1OrP2Parameter)
            );
        })
    }

    #[test]
    fn apdu_deselect_ends_signing_session() {
        with_app(|app, _| {
            generate(app, 0);
            let mut init = vec![0u8];
            init.extend_from_slice(&4u32.to_be_bytes());
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignInit as u8,
                0,
                0,
                &init,
            )
            .unwrap();
            apdu_call(
                app,
                Interface::Contactless,
                APDU_CLA,
                Op::SignUpdate as u8,
                0,
                0,
                b"1234",
            )
            .unwrap();
            app.deselect();
            assert_eq!(
                apdu_call(
                    app,
                    Interface::Contactless,
                    APDU_CLA,
                    Op::SignFinish as u8,
                    0,
                    0,
                    &[]
                ),
                Err(IsoStatus::ConditionsOfUseNotSatisfied)
            );
        })
    }

    #[test]
    fn seed_and_hd_negative_cases() {
        with_app(|app, button| {
            // No seed yet.
            fails(app, &[Op::SeedDelete as u8], Status::NoKey);
            fails(app, &hd_pubkey_req(0, 0, 0), Status::NoKey);
            fails(app, &hd_sign_init_req(0, 0, 0, 4), Status::NoKey);

            // Wrong lengths never ask for a touch.
            fails(app, &seed_import_req(&[0; 32]), Status::InvalidLength);
            fails(app, &seed_import_req(&[0; 65]), Status::InvalidLength);
            fails(app, &[Op::SeedInfo as u8, 0], Status::InvalidLength);
            fails(app, &[Op::SeedDelete as u8, 0], Status::InvalidLength);
            fails(app, &[Op::HdPublicKey as u8, 0], Status::InvalidLength);
            fails(app, &[Op::HdSignInit as u8, 0], Status::InvalidLength);
            fails(app, &[Op::Entropy as u8], Status::InvalidLength);
            fails(app, &[Op::Entropy as u8, 24], Status::InvalidLength);
            assert_eq!(button.asked(), 0);

            // SeedImport and Entropy require touch.
            button.release();
            fails(
                app,
                &seed_import_req(&[0x11; 64]),
                Status::UserPresenceRequired,
            );
            fails(app, &[Op::Entropy as u8, 32], Status::UserPresenceRequired);
            assert_eq!(ok(app, &[Op::SeedInfo as u8])[0], 0);

            // Import succeeds with touch, refuses overwrite before touch.
            button.press();
            ok(app, &seed_import_req(&[0x11; 64]));
            let asked = button.asked();
            fails(app, &seed_import_req(&[0x22; 64]), Status::KeyExists);
            assert_eq!(button.asked(), asked);

            // Disallowed roles (Dust=2, Zswap=3, Ecdsa=4) and out-of-bounds indices.
            for role in [2u8, 3, 4, 255] {
                fails(app, &hd_pubkey_req(0, role, 0), Status::InvalidPath);
                fails(app, &hd_sign_init_req(0, role, 0, 4), Status::InvalidPath);
            }
            fails(
                app,
                &hd_pubkey_req(bip32::HARDENED_BIT, 0, 0),
                Status::InvalidPath,
            );
            fails(
                app,
                &hd_pubkey_req(0, 0, bip32::HARDENED_BIT),
                Status::InvalidPath,
            );
            fails(app, &hd_sign_init_req(0, 0, 0, 0), Status::InvalidLength);
            fails(
                app,
                &hd_sign_init_req(0, 0, 0, MAX_DATA_LEN + 1),
                Status::DataTooLarge,
            );

            // SeedDelete requires touch.
            button.release();
            fails(app, &[Op::SeedDelete as u8], Status::UserPresenceRequired);
            assert_eq!(ok(app, &[Op::SeedInfo as u8])[0], 1);
        })
    }

    #[test]
    fn pin_protects_signing_and_locks_after_retries() {
        with_app(|app, _| {
            let pk = generate(app, 0);
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [0, 1, 5]);

            // Set PIN "1234".
            let mut set_req = vec![Op::PinSet as u8];
            set_req.extend_from_slice(b"1234");
            ok(app, &set_req);
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [1, 1, 5]);

            // Deselect clears volatile PIN verification (simulating a new NFC tap).
            app.deselect();
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [1, 0, 5]);

            // Read-only PublicKey still works; SignInit is refused until PIN verified.
            assert_eq!(ok(app, &[Op::PublicKey as u8, 0]), pk);
            fails(app, &sign_init(0, 4), Status::PinRequired);

            // Wrong PIN decrements retries.
            let mut bad = vec![Op::PinVerify as u8];
            bad.extend_from_slice(b"9999");
            fails(app, &bad, Status::PinInvalid);
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [1, 0, 4]);

            // Right PIN resets retries and allows signing.
            let mut good = vec![Op::PinVerify as u8];
            good.extend_from_slice(b"1234");
            ok(app, &good);
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [1, 1, 5]);
            let sig = sign(app, 0, b"pin protected");
            assert!(crypto::verify_digest(&pk, &sha256(b"pin protected"), &sig));

            // 5 consecutive wrong PINs lock the PIN.
            for _ in 0..4 {
                fails(app, &bad, Status::PinInvalid);
            }
            fails(app, &bad, Status::PinLocked);
            assert_eq!(ok(app, &[Op::PinStatus as u8]), [1, 0, 0]);
            // Even the correct PIN is rejected once locked.
            fails(app, &good, Status::PinLocked);
        })
    }
}

mod regression {
    use super::*;
    use hex_literal::hex;

    /// The numbers on the wire are an interface with host software.
    #[test]
    fn wire_constants() {
        assert_eq!(COMMAND as u8, 0x73);
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(SLOT_COUNT, 4);
        assert_eq!(MAX_DATA_LEN, 1 << 20);
        let ops = [
            (0x00u8, Op::Info),
            (0x01, Op::Generate),
            (0x02, Op::PublicKey),
            (0x03, Op::SignInit),
            (0x04, Op::SignUpdate),
            (0x05, Op::SignFinish),
            (0x06, Op::Delete),
            (0x10, Op::SeedImport),
            (0x11, Op::SeedDelete),
            (0x12, Op::SeedInfo),
            (0x13, Op::HdPublicKey),
            (0x14, Op::HdSignInit),
            (0x15, Op::Entropy),
            (0x20, Op::PinStatus),
            (0x21, Op::PinVerify),
            (0x22, Op::PinSet),
        ];
        for (number, op) in ops {
            assert_eq!(op as u8, number);
            assert_eq!(Op::try_from(number), Ok(op));
        }
        let statuses = [
            Status::Ok,
            Status::InvalidOp,
            Status::InvalidLength,
            Status::InvalidSlot,
            Status::KeyExists,
            Status::NoKey,
            Status::UserPresenceRequired,
            Status::NoSession,
            Status::DataTooLarge,
            Status::Internal,
            Status::InvalidPath,
            Status::PinRequired,
            Status::PinInvalid,
            Status::PinLocked,
        ];
        for (number, status) in statuses.into_iter().enumerate() {
            assert_eq!(status as usize, number);
            assert_eq!(Status::try_from(number as u8), Ok(status));
        }
        assert_eq!(Status::try_from(0x0e), Err(0x0e));
    }

    #[test]
    fn info_reply_bytes() {
        with_app(|app, _| {
            generate(app, 1);
            assert_eq!(info(app), hex!("01 04 02 00100000"));
        })
    }

    #[test]
    fn reply_sizes() {
        with_app(|app, _| {
            assert_eq!(generate(app, 0).len(), 32);
            assert_eq!(ok(app, &[Op::PublicKey as u8, 0]).len(), 32);
            assert!(ok(app, &sign_init(0, 1)).is_empty());
            assert!(ok(app, &update(b"x")).is_empty());
            assert_eq!(ok(app, &[Op::SignFinish as u8]).len(), 64);
            assert!(ok(app, &[Op::Delete as u8, 0]).is_empty());
        })
    }

    /// Midnight verifies BIP-340 over `sha256(data)`.  Signing the data itself, or hashing
    /// twice, gives a signature the ledger rejects.
    #[test]
    fn the_signed_message_is_sha256_of_data_exactly_once() {
        with_app(|app, _| {
            let public = generate(app, 0);
            // 32 bytes, so that it could be mistaken for a digest.
            let data = [0x11u8; 32];
            let signature = sign(app, 0, &data);
            assert!(crypto::verify_digest(&public, &sha256(&data), &signature));
            assert!(!crypto::verify_digest(&public, &data, &signature));
            assert!(!crypto::verify_digest(
                &public,
                &sha256(&sha256(&data)),
                &signature
            ));
        })
    }

    /// The x-only key of secret 3 has an odd y; BIP-340 signs with the negated secret.
    #[test]
    fn odd_y_secret_is_normalised() {
        let secret = hex!("0000000000000000000000000000000000000000000000000000000000000003");
        let (stored, public) = crypto::keypair(&secret).unwrap();
        assert_eq!(crypto::public_key(&stored), Ok(public));
        let signature = crypto::sign_digest(&stored, &[7; 32], &[9; 32]).unwrap();
        assert_eq!(
            crypto::sign_digest(&secret, &[7; 32], &[9; 32]),
            Ok(signature)
        );
        assert!(crypto::verify_digest(&public, &[7; 32], &signature));
    }

    /// Fresh auxiliary randomness per signature: the same data signs differently each time.
    #[test]
    fn signatures_are_randomised() {
        with_app(|app, _| {
            let public = generate(app, 0);
            let first = sign(app, 0, b"data");
            let second = sign(app, 0, b"data");
            assert_ne!(first, second);
            for signature in [first, second] {
                assert!(crypto::verify_digest(&public, &sha256(b"data"), &signature));
            }
        })
    }

    /// Any command other than SignUpdate and SignFinish ends a signing session, so data from
    /// two requests can never be mixed into one signature.
    #[test]
    fn other_commands_end_the_session() {
        with_app(|app, button| {
            generate(app, 0);
            let interruptions: [Vec<u8>; 6] = [
                vec![Op::Info as u8],
                vec![Op::PublicKey as u8, 0],
                vec![Op::Generate as u8, 0],
                vec![Op::Delete as u8, 3],
                vec![0xff],
                vec![],
            ];
            for interruption in interruptions {
                ok(app, &sign_init(0, 4));
                ok(app, &update(b"12"));
                call(app, &interruption);
                fails(app, &update(b"34"), Status::NoSession);
                fails(app, &[Op::SignFinish as u8], Status::NoSession);
            }
            assert_eq!(button.asked(), 1);
        })
    }

    /// A second SignInit starts over; nothing of the first session is signed.
    #[test]
    fn sign_init_restarts_the_session() {
        with_app(|app, _| {
            let public = generate(app, 0);
            ok(app, &sign_init(0, 8));
            ok(app, &update(b"evil"));
            ok(app, &sign_init(0, 4));
            ok(app, &update(b"good"));
            let signature: [u8; 64] = ok(app, &[Op::SignFinish as u8]).try_into().unwrap();
            assert!(crypto::verify_digest(&public, &sha256(b"good"), &signature));
        })
    }

    /// One touch releases one signature.
    #[test]
    fn a_session_signs_once() {
        with_app(|app, _| {
            generate(app, 0);
            sign(app, 0, b"data");
            fails(app, &[Op::SignFinish as u8], Status::NoSession);
            fails(app, &update(b"data"), Status::NoSession);
        })
    }

    /// Keys live in flash; a signing session does not survive a power cycle.
    #[test]
    fn keys_survive_a_power_cycle_and_sessions_do_not() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir =
            TempDir(std::env::temp_dir().join(format!("midnight-app-test-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = || StoreConfig {
            internal: StorageConfig::filesystem(dir.0.join("internal")),
            external: StorageConfig::ram(),
            volatile: StorageConfig::ram(),
        };

        let public = with_store(store(), |app, _| {
            let public = generate(app, 2);
            ok(app, &sign_init(2, 4));
            ok(app, &update(b"12"));
            public
        });
        with_store(store(), |app, _| {
            assert_eq!(info(app)[2], 0b0100);
            assert_eq!(ok(app, &[Op::PublicKey as u8, 2]), public);
            fails(app, &update(b"34"), Status::NoSession);
            let signature = sign(app, 2, b"after reboot");
            assert!(crypto::verify_digest(
                &public,
                &sha256(b"after reboot"),
                &signature
            ));
        });
    }

    /// An earlier reply must not leak into a later one through the shared buffer.
    #[test]
    fn replies_do_not_carry_old_bytes() {
        with_app(|app, _| {
            generate(app, 0);
            let mut response = Bytes::<7609>::new();
            response.extend_from_slice(&[0xee; 100]).unwrap();
            CtaphidApp::call(
                app,
                Command::Vendor(COMMAND),
                &[Op::PublicKey as u8, 1],
                &mut response,
            )
            .unwrap();
            assert_eq!(&response[..], &[Status::NoKey as u8]);
        })
    }

    #[test]
    fn apdu_wire_constants() {
        assert_eq!(AID, b"\xf0MIDNIGHT");
        assert_eq!(APDU_CLA, 0x80);
        with_app(|app, _| {
            assert_eq!(app.aid().as_bytes(), AID);
        })
    }

    #[test]
    fn seed_survives_a_power_cycle() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDir(
            std::env::temp_dir().join(format!("midnight-app-seed-test-{}", std::process::id())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = || StoreConfig {
            internal: StorageConfig::filesystem(dir.0.join("internal")),
            external: StorageConfig::ram(),
            volatile: StorageConfig::ram(),
        };

        let seed = [0x77u8; 64];
        let (fp, pk) = with_store(store(), |app, _| {
            let fp = ok(app, &seed_import_req(&seed));
            let pk: [u8; 32] = ok(app, &hd_pubkey_req(0, 0, 0)).try_into().unwrap();
            (fp, pk)
        });
        with_store(store(), |app, _| {
            let mut expected_info = vec![1u8];
            expected_info.extend_from_slice(&fp);
            assert_eq!(ok(app, &[Op::SeedInfo as u8]), expected_info);
            assert_eq!(ok(app, &hd_pubkey_req(0, 0, 0)), pk);
            let sig = hd_sign(app, 0, 0, 0, b"after reboot");
            assert!(crypto::verify_digest(&pk, &sha256(b"after reboot"), &sig));
        });
    }
}
