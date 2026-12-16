//! Linux hidraw access to the Nitrokey 3.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

use crate::ctaphid::{HidIo, PACKET_LEN};

/// USB IDs of a Nitrokey 3 running firmware, as hidraw reports them in `HID_ID`.
const HID_ID_SUFFIX: &str = ":000020A0:000042B2";

pub struct Hidraw(File);

impl Hidraw {
    pub fn open(path: &Path) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(Self)
    }
}

impl HidIo for Hidraw {
    fn write_packet(&mut self, packet: &[u8; PACKET_LEN]) -> io::Result<()> {
        // hidraw wants the report number first; the device has unnumbered reports.
        let mut report = [0u8; PACKET_LEN + 1];
        report[1..].copy_from_slice(packet);
        self.0.write_all(&report)
    }

    fn read_packet(&mut self) -> io::Result<[u8; PACKET_LEN]> {
        let mut packet = [0u8; PACKET_LEN];
        let len = loop {
            match self.0.read(&mut packet) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if len != PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short HID report",
            ));
        }
        Ok(packet)
    }
}

/// Whether a hidraw `uevent` file describes a Nitrokey 3 in firmware mode.
pub fn is_nitrokey3(uevent: &str) -> bool {
    uevent
        .lines()
        .filter_map(|line| line.strip_prefix("HID_ID="))
        .any(|id| id.to_ascii_uppercase().ends_with(HID_ID_SUFFIX))
}

/// The hidraw nodes of all connected Nitrokey 3 devices.
pub fn find() -> io::Result<Vec<PathBuf>> {
    let mut devices = Vec::new();
    for entry in fs::read_dir("/sys/class/hidraw")? {
        let entry = entry?;
        let Ok(uevent) = fs::read_to_string(entry.path().join("device/uevent")) else {
            continue;
        };
        if is_nitrokey3(&uevent) {
            devices.push(Path::new("/dev").join(entry.file_name()));
        }
    }
    devices.sort();
    Ok(devices)
}
