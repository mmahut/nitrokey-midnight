use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use midnight_app::bip32;
use nitrokey_midnight_cli::{
    address_bytes, bip39, ctaphid::Channel, derive_host_wallet_seeds, hex, hidraw, verify, Device,
};
use zeroize::Zeroize;

const USAGE: &str = "\
midnight-nk3: Midnight signing with a Nitrokey 3

usage: midnight-nk3 [--device /dev/hidrawN] <command>

slot commands (on-device keys, no seed phrase):
  list                       hidraw nodes of connected Nitrokey 3 devices
  info                       protocol version and key slots
  generate <slot>            make a key in an empty slot (touch)
  pubkey <slot>              verifying key and address bytes, in hex
  sign <slot> <file|->       sign the file's bytes: BIP-340 over sha256(data) (touch)
  verify <pubkey> <sig> <file|->
                             check a signature without a device
  delete <slot>              delete the key of a slot for good (touch)

HD seed commands (optional BIP-39 / Lace-compatible m/44'/2400'/account'/role/index):
  seed info                  whether an HD seed is stored and its fingerprint
  seed generate [--words 24|12] [--passphrase] [--export-wallet-seeds <file>] [--account N] [--index N]
                             generate a BIP-39 phrase from device TRNG and import it (touch)
  seed restore [--passphrase] [--export-wallet-seeds <file>] [--account N] [--index N]
                             restore a BIP-39 phrase onto the device (touch)
  seed delete                delete the stored HD seed for good (touch)
  hd pubkey [--account N] [--role 0|1] [--index N]
                             derived verifying key and address bytes, in hex
  hd sign [--account N] [--role 0|1] [--index N] <file|->
                             sign with the derived HD key (touch)

PIN commands (enforced on-chip over USB and NFC; set NK3_PIN env var for signing):
  pin status                 whether a PIN is set and retries remaining
  pin set [--clear]          set, change, or clear the on-device PIN (touch)
  pin verify                 verify the PIN
";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read_data(source: &str) -> Result<Vec<u8>> {
    if source == "-" {
        let mut data = Vec::new();
        io::stdin().read_to_end(&mut data)?;
        Ok(data)
    } else {
        Ok(fs::read(source)?)
    }
}

fn open(device: Option<PathBuf>) -> Result<Device<Channel<hidraw::Hidraw>>> {
    let path = match device {
        Some(path) => path,
        None => {
            let mut found = hidraw::find()?;
            match found.len() {
                0 => {
                    return Err(
                        "no Nitrokey 3 found (is it plugged in and running firmware?)".into(),
                    )
                }
                1 => found.remove(0),
                _ => {
                    return Err("several Nitrokey 3 devices found; choose one with --device".into())
                }
            }
        }
    };
    let hid = hidraw::Hidraw::open(&path).map_err(|error| {
        format!(
            "cannot open {}: {error} (see docs/midnight.md, udev)",
            path.display()
        )
    })?;
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
    let nonce = (nanos ^ u64::from(std::process::id()).rotate_left(32)).to_be_bytes();
    let mut dev = Device::new(Channel::open(hid, nonce)?);
    if let Ok(mut pin) = env::var("NK3_PIN") {
        if !pin.is_empty() {
            let res = dev.pin_verify(pin.as_bytes());
            pin.zeroize();
            res?;
        }
    }
    Ok(dev)
}

/// The firmware does not announce the wait for a touch over CTAPHID, so say it up front.
fn touch_hint() {
    eprintln!("Touch the device within 30 seconds to confirm.");
}

fn slot(arg: &str) -> Result<u8> {
    arg.parse()
        .map_err(|_| format!("not a slot number: {arg}").into())
}

fn fixed<const N: usize>(what: &str, text: &str) -> Result<[u8; N]> {
    hex::decode(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("{what} must be {N} bytes of hex").into())
}

struct EchoGuard {
    fd: libc::c_int,
    saved: libc::termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

fn stdin_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

/// Reads a secret line from `reader`, disabling terminal echo when stdin is a TTY.
fn read_secret_line(prompt: &str, reader: &mut impl io::BufRead) -> Result<String> {
    let tty = stdin_is_tty();
    let _guard = if tty {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) } == 0 {
            let saved = term;
            term.c_lflag &= !libc::ECHO;
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term);
            }
            Some(EchoGuard {
                fd: libc::STDIN_FILENO,
                saved,
            })
        } else {
            None
        }
    } else {
        None
    };

    let mut line = String::new();
    reader.read_line(&mut line)?;
    if tty {
        eprintln!();
    }
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(line)
}

fn read_passphrase(reader: &mut impl io::BufRead) -> Result<String> {
    let first = read_secret_line("BIP-39 passphrase (optional, hidden): ", reader)?;
    if stdin_is_tty() {
        let mut confirm = read_secret_line("Confirm passphrase: ", reader)?;
        let matches = first == confirm;
        confirm.zeroize();
        if !matches {
            let mut first = first;
            first.zeroize();
            return Err("passphrases do not match".into());
        }
    }
    Ok(first)
}

fn write_wallet_seeds(
    path: &Path,
    seed: &[u8; bip32::SEED_LEN],
    account: u32,
    index: u32,
) -> Result<()> {
    let derived = derive_host_wallet_seeds(seed, account, index)
        .map_err(|_| "failed to derive DUST/shielded seeds from master seed")?;
    let mut json = format!(
        "{{\n  \"account\": {account},\n  \"index\": {index},\n  \"dust\": \"{}\",\n  \"shielded\": \"{}\"\n}}\n",
        hex::encode(&derived.dust),
        hex::encode(&derived.shielded),
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let write_res = file.write_all(json.as_bytes());
    json.zeroize();
    write_res?;
    eprintln!(
        "Exported derived DUST and shielded seeds (not the master seed or NIGHT key) to {}",
        path.display()
    );
    Ok(())
}

struct SeedCmdOpts {
    words: u8,
    passphrase: bool,
    export_wallet_seeds: Option<PathBuf>,
    account: u32,
    index: u32,
}

fn parse_seed_opts(args: &[&str], allow_words: bool) -> Result<SeedCmdOpts> {
    let mut opts = SeedCmdOpts {
        words: 24,
        passphrase: false,
        export_wallet_seeds: None,
        account: 0,
        index: 0,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--words" if allow_words => {
                i += 1;
                let raw = *args.get(i).ok_or("--words needs 12 or 24")?;
                opts.words = match raw {
                    "12" => 12,
                    "24" => 24,
                    _ => return Err("--words must be 12 or 24".into()),
                };
            }
            "--passphrase" => opts.passphrase = true,
            "--export-wallet-seeds" => {
                i += 1;
                let raw = *args.get(i).ok_or("--export-wallet-seeds needs a path")?;
                opts.export_wallet_seeds = Some(PathBuf::from(raw));
            }
            "--account" => {
                i += 1;
                let raw = *args.get(i).ok_or("--account needs an integer")?;
                opts.account = raw
                    .parse()
                    .map_err(|_| format!("invalid --account: {raw}"))?;
            }
            "--index" => {
                i += 1;
                let raw = *args.get(i).ok_or("--index needs an integer")?;
                opts.index = raw.parse().map_err(|_| format!("invalid --index: {raw}"))?;
            }
            other => return Err(format!("unknown option: {other}").into()),
        }
        i += 1;
    }
    Ok(opts)
}

struct HdPathOpts {
    account: u32,
    role: u8,
    index: u32,
    rest: Vec<String>,
}

fn parse_hd_opts(args: &[&str]) -> Result<HdPathOpts> {
    let mut opts = HdPathOpts {
        account: 0,
        role: bip32::ROLE_NIGHT_EXTERNAL,
        index: 0,
        rest: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--account" => {
                i += 1;
                let raw = *args.get(i).ok_or("--account needs an integer")?;
                opts.account = raw
                    .parse()
                    .map_err(|_| format!("invalid --account: {raw}"))?;
            }
            "--role" => {
                i += 1;
                let raw = *args.get(i).ok_or("--role needs 0 or 1")?;
                opts.role = raw.parse().map_err(|_| format!("invalid --role: {raw}"))?;
            }
            "--index" => {
                i += 1;
                let raw = *args.get(i).ok_or("--index needs an integer")?;
                opts.index = raw.parse().map_err(|_| format!("invalid --index: {raw}"))?;
            }
            other => opts.rest.push(other.to_string()),
        }
        i += 1;
    }
    Ok(opts)
}

fn run() -> Result<ExitCode> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    let (device, args) = match args.as_slice() {
        ["--device"] => return Err("--device needs a path".into()),
        ["--device", path, rest @ ..] => (Some(PathBuf::from(path)), rest),
        rest => (None, rest),
    };

    match args {
        ["-h"] | ["--help"] => {
            print!("{USAGE}");
            return Ok(ExitCode::SUCCESS);
        }
        ["list"] => {
            for path in hidraw::find()? {
                println!("{}", path.display());
            }
        }
        ["info"] => {
            let mut dev = open(device)?;
            let info = dev.info()?;
            println!("protocol version: {}", info.protocol_version);
            println!("largest data:     {} bytes", info.max_data_len);
            for slot in 0..info.slot_count {
                let state = if info.slot_used(slot) { "key" } else { "empty" };
                println!("slot {slot}:           {state}");
            }
            if let Ok(seed) = dev.seed_info() {
                if seed.present {
                    println!(
                        "hd seed:          present ({})",
                        hex::encode(&seed.fingerprint)
                    );
                } else {
                    println!("hd seed:          none");
                }
            }
        }
        ["generate", s] | ["pubkey", s] => {
            let slot = slot(s)?;
            let mut device = open(device)?;
            let public = if args[0] == "generate" {
                touch_hint();
                device.generate(slot)?
            } else {
                device.public_key(slot)?
            };
            println!("verifying key: {}", hex::encode(&public));
            println!("address bytes: {}", hex::encode(&address_bytes(&public)));
        }
        ["sign", s, source] => {
            let slot = slot(s)?;
            let data = read_data(source)?;
            let mut device = open(device)?;
            touch_hint();
            let signature = device.sign(slot, &data)?;
            println!("{}", hex::encode(&signature));
        }
        ["verify", public, signature, source] => {
            let public = fixed::<32>("the verifying key", public)?;
            let signature = fixed::<64>("the signature", signature)?;
            if verify(&public, &read_data(source)?, &signature) {
                println!("valid");
            } else {
                println!("INVALID");
                return Ok(ExitCode::from(1));
            }
        }
        ["delete", s] => {
            let slot = slot(s)?;
            let mut device = open(device)?;
            touch_hint();
            device.delete(slot)?;
            println!("deleted");
        }
        ["seed", "info"] => {
            let seed = open(device)?.seed_info()?;
            if seed.present {
                println!("hd seed:     present");
                println!("fingerprint: {}", hex::encode(&seed.fingerprint));
            } else {
                println!("hd seed:     none");
            }
        }
        ["seed", "delete"] => {
            let mut device = open(device)?;
            touch_hint();
            device.seed_delete()?;
            println!("deleted");
        }
        ["seed", "generate", rest @ ..] => {
            let opts = parse_seed_opts(rest, true)?;
            let entropy_len: u8 = if opts.words == 12 { 16 } else { 32 };
            let mut dev = open(device)?;
            eprintln!("Step 1/2: requesting hardware entropy from Nitrokey.");
            touch_hint();
            let mut entropy = dev.entropy(entropy_len)?;
            let mut mnemonic = bip39::entropy_to_mnemonic(&entropy)?;
            entropy.zeroize();

            eprintln!(
                "\nWrite down this BIP-39 recovery phrase and keep it offline (Lace-compatible):\n"
            );
            println!("{mnemonic}");
            eprintln!();

            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut passphrase = if opts.passphrase {
                read_passphrase(&mut reader)?
            } else {
                String::new()
            };

            let mut seed = bip39::mnemonic_to_seed(&mnemonic, &passphrase)?;
            mnemonic.zeroize();
            passphrase.zeroize();

            eprintln!("Step 2/2: importing derived master seed onto Nitrokey.");
            touch_hint();
            let import_res = dev.seed_import(&seed);
            let export_res = match (&import_res, &opts.export_wallet_seeds) {
                (Ok(_), Some(path)) => {
                    Some(write_wallet_seeds(path, &seed, opts.account, opts.index))
                }
                _ => None,
            };
            seed.zeroize();
            let fp = import_res?;
            if let Some(res) = export_res {
                res?;
            }
            let public = dev.hd_public_key(opts.account, bip32::ROLE_NIGHT_EXTERNAL, opts.index)?;
            println!("fingerprint:   {}", hex::encode(&fp));
            println!(
                "path:          m/44'/2400'/{}'/0/{}",
                opts.account, opts.index
            );
            println!("verifying key: {}", hex::encode(&public));
            println!("address bytes: {}", hex::encode(&address_bytes(&public)));
        }
        ["seed", "restore", rest @ ..] => {
            let opts = parse_seed_opts(rest, false)?;
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut mnemonic =
                read_secret_line("Enter BIP-39 recovery phrase (hidden): ", &mut reader)?;
            let mut passphrase = if opts.passphrase {
                read_passphrase(&mut reader)?
            } else {
                String::new()
            };
            let mut seed = bip39::mnemonic_to_seed(&mnemonic, &passphrase)?;
            mnemonic.zeroize();
            passphrase.zeroize();

            let mut dev = open(device)?;
            touch_hint();
            let import_res = dev.seed_import(&seed);
            let export_res = match (&import_res, &opts.export_wallet_seeds) {
                (Ok(_), Some(path)) => {
                    Some(write_wallet_seeds(path, &seed, opts.account, opts.index))
                }
                _ => None,
            };
            seed.zeroize();
            let fp = import_res?;
            if let Some(res) = export_res {
                res?;
            }
            let public = dev.hd_public_key(opts.account, bip32::ROLE_NIGHT_EXTERNAL, opts.index)?;
            println!("fingerprint:   {}", hex::encode(&fp));
            println!(
                "path:          m/44'/2400'/{}'/0/{}",
                opts.account, opts.index
            );
            println!("verifying key: {}", hex::encode(&public));
            println!("address bytes: {}", hex::encode(&address_bytes(&public)));
        }
        ["hd", "pubkey", rest @ ..] => {
            let opts = parse_hd_opts(rest)?;
            if !opts.rest.is_empty() {
                return Err(format!("unexpected argument: {}", opts.rest[0]).into());
            }
            let mut dev = open(device)?;
            let public = dev.hd_public_key(opts.account, opts.role, opts.index)?;
            println!(
                "path:          m/44'/2400'/{}'/{}/{}",
                opts.account, opts.role, opts.index
            );
            println!("verifying key: {}", hex::encode(&public));
            println!("address bytes: {}", hex::encode(&address_bytes(&public)));
        }
        ["hd", "sign", rest @ ..] => {
            let opts = parse_hd_opts(rest)?;
            if opts.rest.len() != 1 {
                return Err("hd sign requires <file|->".into());
            }
            let data = read_data(&opts.rest[0])?;
            let mut dev = open(device)?;
            touch_hint();
            let signature = dev.hd_sign(opts.account, opts.role, opts.index, &data)?;
            println!("{}", hex::encode(&signature));
        }
        ["pin", "status"] => {
            let st = open(device)?.pin_status()?;
            println!("pin set:           {}", if st.set { "yes" } else { "no" });
            println!(
                "verified:          {}",
                if st.verified { "yes" } else { "no" }
            );
            println!("retries remaining: {}", st.retries_remaining);
        }
        ["pin", "verify"] => {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut pin = read_secret_line("Enter PIN: ", &mut reader)?;
            let mut dev = open(device)?;
            let res = dev.pin_verify(pin.as_bytes());
            pin.zeroize();
            res?;
            println!("verified");
        }
        ["pin", "set"] => {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut dev = open(device)?;
            let mut new_pin = read_secret_line("New PIN (4-64 chars): ", &mut reader)?;
            touch_hint();
            let res = dev.pin_set(new_pin.as_bytes());
            new_pin.zeroize();
            res?;
            println!("pin set");
        }
        ["pin", "set", "--clear"] => {
            let mut dev = open(device)?;
            touch_hint();
            dev.pin_set(&[])?;
            println!("pin cleared");
        }
        _ => {
            eprint!("{USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}
