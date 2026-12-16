//! CTAPHID framing (FIDO CTAP 2.1, section 11.2) over 64-byte HID reports.

use std::io;

use crate::{Error, Transport};

pub const PACKET_LEN: usize = 64;
const INIT_DATA: usize = PACKET_LEN - 7;
const CONT_DATA: usize = PACKET_LEN - 5;
/// Largest message the framing can carry: one initialisation and 128 continuation packets.
pub const MAX_MESSAGE_LEN: usize = INIT_DATA + 128 * CONT_DATA;

const BROADCAST: [u8; 4] = [0xff; 4];
const TYPE_INIT: u8 = 0x80;
const CMD_INIT: u8 = 0x06;
const CMD_KEEPALIVE: u8 = 0x3b;
const CMD_ERROR: u8 = 0x3f;
/// Maximum foreign CTAPHID_INIT replies skipped before giving up.
const MAX_INIT_REPLIES: usize = 16;

/// One HID device: 64-byte reports in both directions.
pub trait HidIo {
    fn write_packet(&mut self, packet: &[u8; PACKET_LEN]) -> io::Result<()>;
    fn read_packet(&mut self) -> io::Result<[u8; PACKET_LEN]>;
}

/// Splits a message into packets.
pub fn frames(channel: [u8; 4], command: u8, data: &[u8]) -> Result<Vec<[u8; PACKET_LEN]>, Error> {
    if data.len() > MAX_MESSAGE_LEN {
        return Err(Error::RequestTooLarge(data.len()));
    }
    let mut packet = [0u8; PACKET_LEN];
    packet[..4].copy_from_slice(&channel);
    packet[4] = TYPE_INIT | command;
    packet[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let (first, rest) = data.split_at(data.len().min(INIT_DATA));
    packet[7..7 + first.len()].copy_from_slice(first);
    let mut packets = vec![packet];
    for (sequence, chunk) in rest.chunks(CONT_DATA).enumerate() {
        let mut packet = [0u8; PACKET_LEN];
        packet[..4].copy_from_slice(&channel);
        packet[4] = sequence as u8;
        packet[5..5 + chunk.len()].copy_from_slice(chunk);
        packets.push(packet);
    }
    Ok(packets)
}

/// A CTAPHID channel on a HID device.
pub struct Channel<H> {
    hid: H,
    channel: [u8; 4],
}

impl<H: HidIo> Channel<H> {
    /// Allocates a channel with CTAPHID_INIT.  The nonce only has to differ between clients
    /// that talk to the device at the same time.
    pub fn open(hid: H, nonce: [u8; 8]) -> Result<Self, Error> {
        let mut this = Self {
            hid,
            channel: BROADCAST,
        };
        this.send(CMD_INIT, &nonce)?;
        for _ in 0..MAX_INIT_REPLIES {
            let reply = this.receive(CMD_INIT)?;
            if reply.len() < 17 {
                return Err(Error::Protocol("short CTAPHID_INIT reply"));
            }
            // Replies to other clients' INIT arrive on the broadcast channel too.
            if reply[..8] == nonce {
                this.channel.copy_from_slice(&reply[8..12]);
                return Ok(this);
            }
        }
        Err(Error::Protocol("no matching CTAPHID_INIT reply"))
    }

    pub fn into_inner(self) -> H {
        self.hid
    }

    fn send(&mut self, command: u8, request: &[u8]) -> Result<(), Error> {
        for packet in frames(self.channel, command, request)? {
            self.hid.write_packet(&packet)?;
        }
        Ok(())
    }

    fn receive(&mut self, command: u8) -> Result<Vec<u8>, Error> {
        loop {
            let packet = self.hid.read_packet()?;
            if packet[..4] != self.channel {
                continue;
            }
            if packet[4] & TYPE_INIT == 0 {
                return Err(Error::Protocol("continuation packet without a start"));
            }
            let reply_command = packet[4] & !TYPE_INIT;
            let len = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
            match reply_command {
                CMD_KEEPALIVE => {
                    if len < 1 {
                        return Err(Error::Protocol("empty keepalive packet"));
                    }
                    continue;
                }
                CMD_ERROR => {
                    if len < 1 {
                        return Err(Error::Protocol("empty error packet"));
                    }
                    return Err(Error::Ctaphid(packet[7]));
                }
                other if other != command => {
                    return Err(Error::Protocol("reply to another command"));
                }
                _ => {}
            }
            if len > MAX_MESSAGE_LEN {
                return Err(Error::Protocol("reply longer than CTAPHID allows"));
            }

            let mut reply = Vec::with_capacity(len);
            reply.extend_from_slice(&packet[7..7 + len.min(INIT_DATA)]);
            let mut sequence = 0u8;
            while reply.len() < len {
                let packet = self.hid.read_packet()?;
                if packet[..4] != self.channel {
                    continue;
                }
                if packet[4] != sequence {
                    return Err(Error::Protocol("continuation packet out of order"));
                }
                sequence += 1;
                let take = (len - reply.len()).min(CONT_DATA);
                reply.extend_from_slice(&packet[5..5 + take]);
            }
            return Ok(reply);
        }
    }

    fn exchange(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.send(command, request)?;
        self.receive(command)
    }
}

impl<H: HidIo> Transport for Channel<H> {
    fn call(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.exchange(command, request)
    }
}
