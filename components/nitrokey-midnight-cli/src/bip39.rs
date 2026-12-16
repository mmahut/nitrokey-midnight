//! Host-side BIP-39 English mnemonic generation, validation, and seed derivation.
//!
//! Produces the standard 64-byte PBKDF2-HMAC-SHA512 seed matching Lace and
//! `@midnight-ntwrk/wallet-sdk-hd`.

use std::fmt;

use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256, Sha512};
use zeroize::Zeroize;

use crate::bip39_words::ENGLISH;

type HmacSha512 = Hmac<Sha512>;

const PBKDF2_ROUNDS: u32 = 2048;

#[derive(Debug, PartialEq, Eq)]
pub enum Bip39Error {
    InvalidEntropyLength(usize),
    InvalidWordCount(usize),
    UnknownWord(usize),
    InvalidChecksum,
}

impl fmt::Display for Bip39Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntropyLength(n) => {
                write!(
                    f,
                    "entropy must be 16, 20, 24, 28, or 32 bytes (got {n} bytes)"
                )
            }
            Self::InvalidWordCount(n) => {
                write!(
                    f,
                    "mnemonic must have 12, 15, 18, 21, or 24 words (got {n})"
                )
            }
            Self::UnknownWord(pos) => {
                write!(f, "word #{} is not in the BIP-39 English wordlist", pos + 1)
            }
            Self::InvalidChecksum => write!(f, "invalid BIP-39 mnemonic checksum"),
        }
    }
}

impl std::error::Error for Bip39Error {}

/// Encodes 16, 20, 24, 28, or 32 bytes of entropy into a 12–24 word BIP-39 English mnemonic.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, Bip39Error> {
    if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
        return Err(Bip39Error::InvalidEntropyLength(entropy.len()));
    }
    let checksum_bits = entropy.len() / 4; // 4..=8 bits
    let hash = Sha256::digest(entropy);
    let total_bits = entropy.len() * 8 + checksum_bits;
    let word_count = total_bits / 11;

    let mut words = Vec::with_capacity(word_count);
    let mut acc: u32 = 0;
    let mut acc_bits: usize = 0;

    for &byte in entropy {
        acc = (acc << 8) | u32::from(byte);
        acc_bits += 8;
        while acc_bits >= 11 {
            acc_bits -= 11;
            let idx = ((acc >> acc_bits) & 0x7ff) as usize;
            words.push(ENGLISH[idx]);
        }
    }
    // Append the top `checksum_bits` of sha256(entropy).
    let checksum = u32::from(hash[0] >> (8 - checksum_bits));
    acc = (acc << checksum_bits) | checksum;
    acc_bits += checksum_bits;
    debug_assert_eq!(acc_bits, 11);
    let idx = (acc & 0x7ff) as usize;
    words.push(ENGLISH[idx]);

    Ok(words.join(" "))
}

/// Validates a BIP-39 English mnemonic and returns its canonical single-space-separated form.
pub fn validate_and_normalize(mnemonic: &str) -> Result<String, Bip39Error> {
    let words: Vec<String> = mnemonic
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        return Err(Bip39Error::InvalidWordCount(words.len()));
    }

    let mut indices = Vec::with_capacity(words.len());
    for (pos, word) in words.iter().enumerate() {
        let idx = ENGLISH
            .binary_search(&word.as_str())
            .map_err(|_| Bip39Error::UnknownWord(pos))?;
        indices.push(idx as u16);
    }

    // Unpack 11-bit indices into entropy bytes + trailing checksum bits.
    let total_bits = words.len() * 11;
    let checksum_bits = total_bits / 33;
    let entropy_len = (total_bits - checksum_bits) / 8;

    let mut entropy = Vec::with_capacity(entropy_len);
    let mut acc: u32 = 0;
    let mut acc_bits: usize = 0;
    for idx in indices {
        acc = (acc << 11) | u32::from(idx);
        acc_bits += 11;
        while acc_bits >= 8 && entropy.len() < entropy_len {
            acc_bits -= 8;
            entropy.push(((acc >> acc_bits) & 0xff) as u8);
        }
    }
    debug_assert_eq!(acc_bits, checksum_bits);
    let actual_checksum = (acc & ((1 << checksum_bits) - 1)) as u8;
    let expected_checksum = Sha256::digest(&entropy)[0] >> (8 - checksum_bits);
    entropy.zeroize();

    if actual_checksum != expected_checksum {
        return Err(Bip39Error::InvalidChecksum);
    }
    Ok(words.join(" "))
}

/// Derives the 64-byte BIP-39 master seed via PBKDF2-HMAC-SHA512 (2048 rounds).
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<[u8; 64], Bip39Error> {
    let mut normalized = validate_and_normalize(mnemonic)?;
    let mut salt = Vec::with_capacity(8 + passphrase.len());
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase.as_bytes());

    let seed = pbkdf2_hmac_sha512(normalized.as_bytes(), &salt, PBKDF2_ROUNDS);
    normalized.zeroize();
    salt.zeroize();
    Ok(seed)
}

/// PBKDF2-HMAC-SHA512 producing a single 64-byte block (INT(1)).
fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(password).expect("HMAC accepts any key size");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 64] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..rounds {
        let mut mac = HmacSha512::new_from_slice(password).expect("HMAC accepts any key size");
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn bip39_vectors_match_lace_and_sdk() {
        let m12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(entropy_to_mnemonic(&[0u8; 16]).unwrap(), m12);
        assert_eq!(
            mnemonic_to_seed(m12, "").unwrap(),
            hex!(
                "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
            )
        );
        assert_eq!(
            mnemonic_to_seed(m12, "TREZOR").unwrap(),
            hex!(
                "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
                "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
            )
        );

        let m24 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        assert_eq!(entropy_to_mnemonic(&[0u8; 32]).unwrap(), m24);
        assert_eq!(
            mnemonic_to_seed(m24, "").unwrap(),
            hex!(
                "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
                "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
            )
        );
    }

    #[test]
    fn normalizes_whitespace_and_case() {
        let messy = "  ABANDON\tabandon\nabandon abandon abandon abandon abandon abandon abandon abandon abandon   ABOUT ";
        assert_eq!(
            mnemonic_to_seed(messy, "").unwrap(),
            mnemonic_to_seed(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                ""
            )
            .unwrap()
        );
    }

    #[test]
    fn rejects_invalid_mnemonics() {
        assert_eq!(
            validate_and_normalize("abandon abandon"),
            Err(Bip39Error::InvalidWordCount(2))
        );
        assert_eq!(
            validate_and_normalize("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"),
            Err(Bip39Error::UnknownWord(11))
        );
        assert_eq!(
            validate_and_normalize("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"),
            Err(Bip39Error::InvalidChecksum)
        );
        assert_eq!(
            entropy_to_mnemonic(&[0u8; 15]),
            Err(Bip39Error::InvalidEntropyLength(15))
        );
    }
}
