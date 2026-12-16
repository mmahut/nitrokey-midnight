//! Tests of the host client: `positive`, `negative` and `regression`, as in the app's tests.
//!
//! `FakeHid` is the device side of CTAPHID, written apart from the client's framing.  In the
//! end-to-end tests it hands requests to the real Midnight app on Trussed's virtual platform.

#![allow(clippy::type_complexity)]

use std::{
    collections::VecDeque,
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

use ctaphid_app::{App as _, Command};
use heapless_bytes::Bytes;
use midnight_app::protocol::{Op, Status};
use nitrokey_midnight_cli::{
    address_bytes, bip39,
    ctaphid::{frames, Channel, HidIo, MAX_MESSAGE_LEN, PACKET_LEN},
    derive_host_wallet_seeds, hex, hidraw, verify, Device, Error, SeedInfo, Transport, CHUNK_LEN,
    COMMAND,
};
use sha2::{Digest as _, Sha256};
use trussed::{
    platform::{Platform as _, UserInterface},
    virt::{self, StoreConfig},
};
use trussed_core::types::consent::Level;

type Packet = [u8; PACKET_LEN];
const CID: [u8; 4] = [0x0a, 0x0b, 0x0c, 0x0d];
const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn packet(channel: [u8; 4], rest: &[u8]) -> Packet {
    let mut packet = [0u8; PACKET_LEN];
    packet[..4].copy_from_slice(&channel);
    packet[4..4 + rest.len()].copy_from_slice(rest);
    packet
}

/// Reply packets for a message, built by hand rather than with the client's `frames`.
fn reply_packets(channel: [u8; 4], command: u8, data: &[u8]) -> Vec<Packet> {
    let mut head = vec![0x80 | command, (data.len() >> 8) as u8, data.len() as u8];
    let first = data.len().min(57);
    head.extend_from_slice(&data[..first]);
    let mut packets = vec![packet(channel, &head)];
    for (sequence, chunk) in data[first..].chunks(59).enumerate() {
        let mut rest = vec![sequence as u8];
        rest.extend_from_slice(chunk);
        packets.push(packet(channel, &rest));
    }
    packets
}

fn init_reply(nonce: [u8; 8], channel: [u8; 4]) -> Vec<Packet> {
    let mut data = nonce.to_vec();
    data.extend_from_slice(&channel);
    data.extend_from_slice(&[2, 1, 0, 0, 0]);
    reply_packets([0xff; 4], 0x06, &data)
}

/// The device side of CTAPHID.  `handler` turns a complete request into reply packets.
struct FakeHid<F> {
    handler: F,
    partial: Option<(u8, usize, Vec<u8>)>,
    outbox: VecDeque<Packet>,
    written: usize,
}

impl<F: FnMut(u8, &[u8]) -> Vec<Packet>> FakeHid<F> {
    fn new(handler: F) -> Self {
        Self {
            handler,
            partial: None,
            outbox: VecDeque::new(),
            written: 0,
        }
    }
}

impl<F: FnMut(u8, &[u8]) -> Vec<Packet>> HidIo for FakeHid<F> {
    fn write_packet(&mut self, packet: &Packet) -> io::Result<()> {
        self.written += 1;
        if packet[4] & 0x80 != 0 {
            let command = packet[4] & 0x7f;
            let len = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
            if command == 0x06 {
                assert_eq!(packet[..4], [0xff; 4], "INIT goes to the broadcast channel");
                let nonce = packet[7..15].try_into().unwrap();
                self.outbox.extend(init_reply(nonce, CID));
                return Ok(());
            }
            assert_eq!(packet[..4], CID);
            self.partial = Some((command, len, packet[7..7 + len.min(57)].to_vec()));
        } else {
            assert_eq!(packet[..4], CID);
            let (_, len, data) = self.partial.as_mut().expect("continuation after a start");
            let take = (*len - data.len()).min(59);
            data.extend_from_slice(&packet[5..5 + take]);
        }
        if let Some((command, len, data)) = &self.partial {
            if data.len() == *len {
                let reply = (self.handler)(*command, data);
                self.outbox.extend(reply);
                self.partial = None;
            }
        }
        Ok(())
    }

    fn read_packet(&mut self) -> io::Result<Packet> {
        self.outbox
            .pop_front()
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the device says nothing"))
    }
}

/// A device that answers every request with the same packets.
fn canned(packets: Vec<Packet>) -> Channel<FakeHid<impl FnMut(u8, &[u8]) -> Vec<Packet>>> {
    Channel::open(FakeHid::new(move |_, _| packets.clone()), NONCE).unwrap()
}

/// A transport that plays back replies and records requests.
#[derive(Default)]
struct Script {
    replies: VecDeque<Vec<u8>>,
    requests: Vec<Vec<u8>>,
}

impl Script {
    fn new(replies: &[&[u8]]) -> Self {
        Self {
            replies: replies.iter().map(|reply| reply.to_vec()).collect(),
            requests: Vec::new(),
        }
    }
}

impl Transport for &mut Script {
    fn call(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>, Error> {
        assert_eq!(command, COMMAND);
        self.requests.push(request.to_vec());
        Ok(self.replies.pop_front().expect("a scripted reply"))
    }
}

#[derive(Clone, Default)]
struct Button {
    pressed: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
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

/// Runs `f` with a client whose CTAPHID packets reach the real app.
fn with_device<R>(
    f: impl FnOnce(
        &mut Device<Channel<FakeHid<&mut dyn FnMut(u8, &[u8]) -> Vec<Packet>>>>,
        &Button,
    ) -> R,
) -> R {
    let button = Button::default();
    button.pressed.store(true, Ordering::SeqCst);
    virt::with_platform(StoreConfig::ram(), |mut platform| {
        platform
            .user_interface()
            .set_inner(Box::new(button.clone()));
        platform.run_client("midnight", |client| {
            let options = midnight_app::Options {
                user_presence_timeout_ms: 20,
            };
            let mut app = midnight_app::App::new(client, options);
            let mut handler = |command: u8, request: &[u8]| {
                let Ok(command) = Command::try_from(command) else {
                    return reply_packets(CID, 0x3f, &[0x01]);
                };
                // The firmware's CTAPHID buffer.
                assert!(request.len() <= 3072);
                let mut response = Bytes::<3072>::new();
                match app.call(command, request, &mut response) {
                    Ok(()) => reply_packets(CID, u8::from(command), &response),
                    Err(_) => reply_packets(CID, 0x3f, &[0x01]),
                }
            };
            let handler: &mut dyn FnMut(u8, &[u8]) -> Vec<Packet> = &mut handler;
            let channel = Channel::open(FakeHid::new(handler), NONCE).unwrap();
            f(&mut Device::new(channel), &button)
        })
    })
}

fn status(error: Error) -> Status {
    match error {
        Error::Status(status) => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

mod positive {
    use super::*;

    #[test]
    fn end_to_end_key_lifecycle() {
        with_device(|device, _| {
            let info = device.info().unwrap();
            assert_eq!(
                (info.protocol_version, info.slot_count, info.used_slots),
                (1, 4, 0)
            );
            assert_eq!(info.max_data_len, 1 << 20);

            let public = device.generate(2).unwrap();
            assert_eq!(device.public_key(2).unwrap(), public);
            assert!(device.info().unwrap().slot_used(2));
            assert!(!device.info().unwrap().slot_used(0));

            device.delete(2).unwrap();
            assert_eq!(device.info().unwrap().used_slots, 0);
        })
    }

    #[test]
    fn end_to_end_signatures_verify() {
        with_device(|device, _| {
            let public = device.generate(0).unwrap();
            for len in [1, 57, 58, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN + 17] {
                let data: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
                let signature = device.sign(0, &data).unwrap();
                assert!(verify(&public, &data, &signature), "{len} bytes");
            }
        })
    }

    #[test]
    fn keepalive_packets_are_skipped() {
        let mut packets = vec![
            packet(CID, &[0x80 | 0x3b, 0, 1, 1]), // processing
            packet(CID, &[0x80 | 0x3b, 0, 1, 2]), // touch needed
            packet(CID, &[0x80 | 0x3b, 0, 1, 2]),
        ];
        packets.extend(reply_packets(CID, COMMAND, &[0]));
        let mut channel = canned(packets);
        assert_eq!(channel.call(COMMAND, &[0]).unwrap(), [0]);
    }

    #[test]
    fn packets_of_other_channels_are_skipped() {
        let reply: Vec<u8> = (0..150).collect();
        let ours = reply_packets(CID, COMMAND, &reply);
        let other = packet([9, 9, 9, 9], &[0x80 | COMMAND, 0, 1, 0xee]);
        let mut packets = vec![other];
        for ours in ours {
            packets.push(ours);
            packets.push(other);
        }
        assert_eq!(canned(packets).call(COMMAND, &[0]).unwrap(), reply);
    }

    #[test]
    fn init_replies_to_other_clients_are_skipped() {
        struct TwoInits {
            packets: VecDeque<Packet>,
            written: usize,
        }
        impl HidIo for TwoInits {
            fn write_packet(&mut self, _: &Packet) -> io::Result<()> {
                self.written += 1;
                Ok(())
            }
            fn read_packet(&mut self) -> io::Result<Packet> {
                Ok(self.packets.pop_front().unwrap())
            }
        }
        let mut packets = init_reply([9; 8], [6, 6, 6, 6]);
        packets.extend(init_reply(NONCE, CID));
        let hid = Channel::open(
            TwoInits {
                packets: packets.into(),
                written: 0,
            },
            NONCE,
        )
        .unwrap()
        .into_inner();
        assert_eq!(hid.written, 1, "INIT is sent once");
        assert!(hid.packets.is_empty());
    }

    #[test]
    fn address_is_sha256_of_the_verifying_key() {
        let public = [0x42; 32];
        assert_eq!(address_bytes(&public)[..], Sha256::digest(public)[..]);
    }

    #[test]
    fn hex_round_trip() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(hex::decode(&hex::encode(&bytes)), Some(bytes));
        assert_eq!(hex::decode("00FFab"), Some(vec![0x00, 0xff, 0xab]));
        assert_eq!(hex::encode(&[]), "");
    }

    #[test]
    fn nitrokey_firmware_is_recognised() {
        let uevent =
            "DRIVER=hid-generic\nHID_ID=0003:000020A0:000042B2\nHID_NAME=Nitrokey Nitrokey 3\n";
        assert!(hidraw::is_nitrokey3(uevent));
        assert!(hidraw::is_nitrokey3("HID_ID=0003:000020a0:000042b2"));
    }

    #[test]
    fn end_to_end_bip39_seed_and_hd_signing() {
        with_device(|device, _| {
            assert_eq!(
                device.seed_info().unwrap(),
                SeedInfo {
                    present: false,
                    fingerprint: [0; 4],
                }
            );

            // Standard 24-word test mnemonic (matches Lace + @midnight-ntwrk/wallet-sdk-hd).
            let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
            let seed = bip39::mnemonic_to_seed(mnemonic, "").unwrap();
            let fp = device.seed_import(&seed).unwrap();
            assert_eq!(
                device.seed_info().unwrap(),
                SeedInfo {
                    present: true,
                    fingerprint: fp,
                }
            );

            let pk = device.hd_public_key(0, 0, 0).unwrap();
            assert_eq!(
                hex::encode(&pk),
                "1a106adf788d757917bcb7efab1eb2170c357dd12091f05114e85c1bcfad67ca"
            );
            assert_eq!(
                hex::encode(&address_bytes(&pk)),
                "2d8c83c0c382c91f67fbde88dd1d7c27823192505a8753e7a14a92d5b4e2aa02"
            );

            let exported = derive_host_wallet_seeds(&seed, 0, 0).unwrap();
            assert_eq!(
                hex::encode(&exported.dust),
                "eb8d1f8ec996205145c8409d790edea11b2da93e67924db6e0664f6de1a96f15"
            );
            assert_eq!(
                hex::encode(&exported.shielded),
                "b7637860b12f892ee07c67ad441c7935e37ac2153cefa39ae79083284f6d9180"
            );

            let data = b"midnight preview hd transfer";
            let sig = device.hd_sign(0, 0, 0, data).unwrap();
            assert!(verify(&pk, data, &sig));

            // Hardware entropy produces a valid BIP-39 mnemonic.
            let entropy = device.entropy(32).unwrap();
            let generated = bip39::entropy_to_mnemonic(&entropy).unwrap();
            assert_eq!(generated.split_whitespace().count(), 24);
            assert!(bip39::validate_and_normalize(&generated).is_ok());

            device.seed_delete().unwrap();
            assert!(!device.seed_info().unwrap().present);
        })
    }
}

mod negative {
    use super::*;

    #[test]
    fn app_refusals_reach_the_caller() {
        with_device(|device, button| {
            assert_eq!(status(device.public_key(0).unwrap_err()), Status::NoKey);
            assert_eq!(status(device.sign(0, b"data").unwrap_err()), Status::NoKey);
            assert_eq!(status(device.delete(0).unwrap_err()), Status::NoKey);
            assert_eq!(status(device.generate(4).unwrap_err()), Status::InvalidSlot);
            device.generate(0).unwrap();
            assert_eq!(status(device.generate(0).unwrap_err()), Status::KeyExists);
            assert_eq!(
                status(device.sign(0, b"").unwrap_err()),
                Status::InvalidLength
            );
            let too_large = vec![0; (1 << 20) + 1];
            assert_eq!(
                status(device.sign(0, &too_large).unwrap_err()),
                Status::DataTooLarge
            );

            button.pressed.store(false, Ordering::SeqCst);
            assert_eq!(
                status(device.sign(0, b"data").unwrap_err()),
                Status::UserPresenceRequired
            );
            assert_eq!(
                status(device.delete(0).unwrap_err()),
                Status::UserPresenceRequired
            );
            assert_eq!(
                status(device.generate(1).unwrap_err()),
                Status::UserPresenceRequired
            );
        })
    }

    #[test]
    fn firmware_without_the_app() {
        let mut device = Device::new(canned(reply_packets(CID, 0x3f, &[0x01])));
        let error = device.info().unwrap_err();
        assert!(matches!(error, Error::Ctaphid(0x01)), "{error:?}");
        assert!(error.to_string().contains("no Midnight app"));
    }

    #[test]
    fn malformed_app_replies() {
        let cases: [(&[u8], &str); 5] = [
            (&[], "empty reply"),
            (&[0x7f], "unknown status"),
            (&[Status::NoKey as u8, 1], "error reply with a payload"),
            (&[0, 1, 4, 0], "reply of the wrong length"),
            (&[0, 1, 4, 0, 0, 0x10, 0, 0, 0], "reply of the wrong length"),
        ];
        for (reply, expected) in cases {
            let mut script = Script::new(&[reply]);
            match Device::new(&mut script).info() {
                Err(Error::Protocol(what)) => assert_eq!(what, expected),
                other => panic!("{reply:02x?}: {other:?}"),
            }
        }
        for len in [0, 31, 33, 64] {
            let mut reply = vec![0];
            reply.extend(vec![7; len]);
            let mut script = Script::new(&[&reply]);
            let result = Device::new(&mut script).public_key(0);
            assert!(matches!(result, Err(Error::Protocol(_))), "{len}");
        }
    }

    /// A device that returns a signature of something else, or by another key, is caught.
    #[test]
    fn a_lying_device_is_caught() {
        let (public, other_public, signature) = with_device(|device, _| {
            let public = device.generate(0).unwrap();
            let other_public = device.generate(1).unwrap();
            (
                public,
                other_public,
                device.sign(0, b"what the device signed").unwrap(),
            )
        });
        let key_reply = |key: &[u8; 32]| [&[0][..], key].concat();
        let signature_reply = [&[0][..], &signature].concat();

        for (key, data) in [
            (&public, &b"what the host asked for"[..]),
            (&other_public, &b"what the device signed"[..]),
        ] {
            let mut script = Script::new(&[&key_reply(key), &[0], &[0], &signature_reply]);
            let result = Device::new(&mut script).sign(0, data);
            assert!(matches!(result, Err(Error::BadSignature)), "{result:?}");
        }
        // The honest exchange passes the same check.
        let mut script = Script::new(&[&key_reply(&public), &[0], &[0], &signature_reply]);
        let result = Device::new(&mut script).sign(0, b"what the device signed");
        assert_eq!(result.unwrap(), signature);
    }

    #[test]
    fn ctaphid_violations() {
        let cases: [(Vec<Packet>, &str); 6] = [
            (
                vec![packet(CID, &[0x00, 1, 2, 3])],
                "continuation packet without a start",
            ),
            (
                reply_packets(CID, COMMAND ^ 1, &[0]),
                "reply to another command",
            ),
            (
                vec![
                    packet(CID, &[0x80 | COMMAND, 0, 100, 0]),
                    packet(CID, &[0x01]),
                ],
                "continuation packet out of order",
            ),
            (
                vec![packet(CID, &[0x80 | COMMAND, 0xff, 0xff])],
                "reply longer than CTAPHID allows",
            ),
            (
                vec![packet(CID, &[0x80 | 0x3b, 0, 0])],
                "empty keepalive packet",
            ),
            (
                vec![packet(CID, &[0x80 | 0x3f, 0, 0])],
                "empty error packet",
            ),
        ];
        for (packets, expected) in cases {
            match canned(packets).call(COMMAND, &[0]) {
                Err(Error::Protocol(what)) => assert_eq!(what, expected),
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[test]
    fn ctaphid_errors_and_silence() {
        for code in [0x01, 0x03, 0x06, 0x7f] {
            let result = canned(reply_packets(CID, 0x3f, &[code])).call(COMMAND, &[0]);
            assert!(matches!(result, Err(Error::Ctaphid(c)) if c == code));
        }
        // A reply that stops half way, and no reply at all.
        let truncated = reply_packets(CID, COMMAND, &[0; 200])[..2].to_vec();
        for packets in [truncated, vec![]] {
            let result = canned(packets).call(COMMAND, &[0]);
            assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut));
        }
    }

    #[test]
    fn short_init_reply() {
        struct Short;
        impl HidIo for Short {
            fn write_packet(&mut self, _: &Packet) -> io::Result<()> {
                Ok(())
            }
            fn read_packet(&mut self) -> io::Result<Packet> {
                Ok(packet([0xff; 4], &[0x86, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]))
            }
        }
        assert!(matches!(
            Channel::open(Short, NONCE),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn endless_foreign_init_replies_give_up() {
        struct Foreign;
        impl HidIo for Foreign {
            fn write_packet(&mut self, _: &Packet) -> io::Result<()> {
                Ok(())
            }
            fn read_packet(&mut self) -> io::Result<Packet> {
                Ok(init_reply([9; 8], [6, 6, 6, 6])[0])
            }
        }
        assert!(matches!(
            Channel::open(Foreign, NONCE),
            Err(Error::Protocol("no matching CTAPHID_INIT reply"))
        ));
    }

    #[test]
    fn oversized_requests_are_not_sent() {
        let mut channel = canned(reply_packets(CID, COMMAND, &[0]));
        let result = channel.call(COMMAND, &vec![0; MAX_MESSAGE_LEN + 1]);
        assert!(matches!(result, Err(Error::RequestTooLarge(_))));
        assert_eq!(
            channel.into_inner().written,
            1,
            "only the INIT packet was written"
        );
        assert!(frames(CID, COMMAND, &vec![0; MAX_MESSAGE_LEN + 1]).is_err());
    }

    #[test]
    fn invalid_hex() {
        for text in ["0", "0g", "zz", "0x00", "é0", " 00"] {
            assert_eq!(hex::decode(text), None, "{text:?}");
        }
    }

    #[test]
    fn other_usb_devices_are_not_ours() {
        for uevent in [
            "HID_ID=0003:00001FC9:00000021", // LPC55 ROM bootloader
            "HID_ID=0003:000020A0:000042DD", // Nitrokey 3 bootloader
            "HID_NAME=0003:000020A0:000042B2",
            "",
        ] {
            assert!(!hidraw::is_nitrokey3(uevent), "{uevent:?}");
        }
    }

    #[test]
    fn verify_rejects_changes() {
        with_device(|device, _| {
            let public = device.generate(0).unwrap();
            let signature = device.sign(0, b"data").unwrap();
            assert!(verify(&public, b"data", &signature));
            assert!(!verify(&public, b"Data", &signature));
            assert!(!verify(&[0x42; 32], b"data", &signature));
            let mut tampered = signature;
            tampered[63] ^= 1;
            assert!(!verify(&public, b"data", &tampered));
        })
    }
}

mod regression {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn interface_constants() {
        assert_eq!(COMMAND, 0x73);
        assert_eq!(MAX_MESSAGE_LEN, 7609);
        // op + chunk must fit the firmware's CTAPHID buffer (boards::init::CTAPHID_MESSAGE_SIZE).
        const { assert!(CHUNK_LEN < 3072) };
    }

    /// The packets of a 60-byte request, byte for byte.
    #[test]
    fn frame_bytes() {
        let data: Vec<u8> = (1..=60).collect();
        let packets = frames(CID, COMMAND, &data).unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(
            packets[0],
            hex!(
                "0a0b0c0d f3 003c
                  0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
                  2122232425262728292a2b2c2d2e2f30313233343536373839"
            )
        );
        let mut second = [0u8; 64];
        second[..8].copy_from_slice(&hex!("0a0b0c0d 00 3a3b3c"));
        assert_eq!(packets[1], second);
    }

    #[test]
    fn frame_counts_at_the_boundaries() {
        for (len, count) in [
            (0, 1),
            (57, 1),
            (58, 2),
            (57 + 59, 2),
            (57 + 59 + 1, 3),
            (7609, 129),
        ] {
            let packets = frames(CID, COMMAND, &vec![0xaa; len]).unwrap();
            assert_eq!(packets.len(), count, "{len} bytes");
            for (i, packet) in packets.iter().enumerate().skip(1) {
                assert_eq!(packet[4], (i - 1) as u8);
            }
        }
    }

    /// The exact requests of one signature: the key is read first, the length announced,
    /// the data sent unhashed in chunks, and nothing follows SignFinish.
    #[test]
    fn requests_of_a_signature() {
        let (public, signature, data) = with_device(|device, _| {
            let data = vec![0x5a; 2 * CHUNK_LEN + 3];
            let public = device.generate(1).unwrap();
            (public, device.sign(1, &data).unwrap(), data)
        });
        let key_reply = [&[0][..], &public].concat();
        let signature_reply = [&[0][..], &signature].concat();
        let mut script = Script::new(&[&key_reply, &[0], &[0], &[0], &[0], &signature_reply]);
        Device::new(&mut script).sign(1, &data).unwrap();

        let chunk =
            |range: std::ops::Range<usize>| [&[Op::SignUpdate as u8][..], &data[range]].concat();
        assert_eq!(
            script.requests,
            [
                vec![Op::PublicKey as u8, 1],
                vec![Op::SignInit as u8, 1, 0, 0, 0x10, 0x03],
                chunk(0..CHUNK_LEN),
                chunk(CHUNK_LEN..2 * CHUNK_LEN),
                chunk(2 * CHUNK_LEN..2 * CHUNK_LEN + 3),
                vec![Op::SignFinish as u8],
            ]
        );
    }

    /// The device hashes; the host must not send a digest in place of the data.
    #[test]
    fn data_is_hashed_once() {
        with_device(|device, _| {
            let public = device.generate(0).unwrap();
            let data = [0x11u8; 32];
            let signature = device.sign(0, &data).unwrap();
            let digest: [u8; 32] = Sha256::digest(data).into();
            assert!(midnight_app::crypto::verify_digest(
                &public, &digest, &signature
            ));
            assert!(!midnight_app::crypto::verify_digest(
                &public, &data, &signature
            ));
        })
    }

    /// A failed signature leaves the device ready for the next one.
    #[test]
    fn the_device_recovers_after_a_refused_signature() {
        with_device(|device, button| {
            let public = device.generate(0).unwrap();
            button.pressed.store(false, Ordering::SeqCst);
            assert!(device.sign(0, b"first").is_err());
            button.pressed.store(true, Ordering::SeqCst);
            let signature = device.sign(0, b"second").unwrap();
            assert!(verify(&public, b"second", &signature));
            assert!(!verify(&public, b"first", &signature));
        })
    }

    #[test]
    fn one_touch_per_signature_whatever_the_size() {
        with_device(|device, button| {
            device.generate(0).unwrap();
            let before = button.asked.load(Ordering::SeqCst);
            device.sign(0, &vec![1; 5 * CHUNK_LEN]).unwrap();
            assert_eq!(button.asked.load(Ordering::SeqCst), before + 1);
        })
    }

    #[test]
    fn requests_of_an_hd_signature() {
        let seed = [0x33u8; 64];
        let (public, signature, data) = with_device(|device, _| {
            let data = vec![0x5a; CHUNK_LEN + 5];
            device.seed_import(&seed).unwrap();
            let public = device.hd_public_key(0, 0, 2).unwrap();
            (public, device.hd_sign(0, 0, 2, &data).unwrap(), data)
        });
        let key_reply = [&[0][..], &public].concat();
        let signature_reply = [&[0][..], &signature].concat();
        let mut script = Script::new(&[&key_reply, &[0], &[0], &[0], &signature_reply]);
        Device::new(&mut script).hd_sign(0, 0, 2, &data).unwrap();

        let chunk =
            |range: std::ops::Range<usize>| [&[Op::SignUpdate as u8][..], &data[range]].concat();
        assert_eq!(
            script.requests,
            [
                vec![Op::HdPublicKey as u8, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                vec![
                    Op::HdSignInit as u8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    2,
                    0,
                    0,
                    0x08,
                    0x05
                ],
                chunk(0..CHUNK_LEN),
                chunk(CHUNK_LEN..CHUNK_LEN + 5),
                vec![Op::SignFinish as u8],
            ]
        );
    }
}
