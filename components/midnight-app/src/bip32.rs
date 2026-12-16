//! Minimal `no_std` BIP-32 secp256k1 hierarchical key derivation for Midnight.
//!
//! Midnight derives keys along `m / 44' / 2400' / account' / role / index`, matching
//! `@midnight-ntwrk/wallet-sdk-hd` and Lace.

use hmac::{Hmac, Mac as _};
use k256::{
    elliptic_curve::{sec1::ToEncodedPoint as _, PrimeField as _},
    NonZeroScalar, ProjectivePoint, Scalar,
};
use sha2::{Digest as _, Sha256, Sha512};
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;

pub const SEED_LEN: usize = 64;
pub const EXTENDED_KEY_LEN: usize = 64;
pub const FINGERPRINT_LEN: usize = 4;

pub const HARDENED_BIT: u32 = 0x8000_0000;
pub const PURPOSE: u32 = 44;
pub const COIN_TYPE: u32 = 2400;

/// Midnight BIP-32 roles (`@midnight-ntwrk/wallet-sdk-hd` `Roles`).
pub const ROLE_NIGHT_EXTERNAL: u8 = 0;
pub const ROLE_NIGHT_INTERNAL: u8 = 1;
pub const ROLE_DUST: u8 = 2;
pub const ROLE_ZSWAP: u8 = 3;
pub const ROLE_ECDSA_UNSHIELDED: u8 = 4;

#[derive(Debug, PartialEq, Eq)]
pub struct Bip32Error;

/// A BIP-32 extended private key `(k, chain_code)`.
///
/// Wiped on drop so intermediate derivation keys do not linger on the stack.
pub struct ExtendedKey {
    secret: [u8; 32],
    chain_code: [u8; 32],
}

impl Drop for ExtendedKey {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.chain_code.zeroize();
    }
}

impl ExtendedKey {
    /// Derives the master extended key from a BIP-39 seed (`16..=64` bytes; BIP-39 uses 64).
    pub fn from_seed(seed: &[u8]) -> Result<Self, Bip32Error> {
        if !(16..=64).contains(&seed.len()) {
            return Err(Bip32Error);
        }
        let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").map_err(|_| Bip32Error)?;
        mac.update(seed);
        let mut out = mac.finalize().into_bytes();

        let mut secret = [0u8; 32];
        let mut chain_code = [0u8; 32];
        secret.copy_from_slice(&out[..32]);
        chain_code.copy_from_slice(&out[32..]);
        out.zeroize();

        let parsed = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(secret.into()));
        if parsed.is_none() {
            secret.zeroize();
            chain_code.zeroize();
            return Err(Bip32Error);
        }
        Ok(Self { secret, chain_code })
    }

    /// Reconstructs an extended key from its 64-byte stored representation `secret || chain_code`.
    pub fn from_bytes(bytes: &[u8; EXTENDED_KEY_LEN]) -> Result<Self, Bip32Error> {
        let mut secret = [0u8; 32];
        let mut chain_code = [0u8; 32];
        secret.copy_from_slice(&bytes[..32]);
        chain_code.copy_from_slice(&bytes[32..]);
        let parsed = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(secret.into()));
        if parsed.is_none() {
            secret.zeroize();
            chain_code.zeroize();
            return Err(Bip32Error);
        }
        Ok(Self { secret, chain_code })
    }

    /// Serializes as `secret(32) || chain_code(32)` for storage.
    pub fn to_bytes(&self) -> [u8; EXTENDED_KEY_LEN] {
        let mut out = [0u8; EXTENDED_KEY_LEN];
        out[..32].copy_from_slice(&self.secret);
        out[32..].copy_from_slice(&self.chain_code);
        out
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// 33-byte SEC1 compressed public key.
    pub fn compressed_public_key(&self) -> Result<[u8; 33], Bip32Error> {
        let scalar = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(self.secret.into()))
            .ok_or(Bip32Error)?;
        let point = ProjectivePoint::GENERATOR * scalar.as_ref();
        let encoded = point.to_affine().to_encoded_point(true);
        encoded.as_bytes().try_into().map_err(|_| Bip32Error)
    }

    /// 4-byte key fingerprint: `sha256(compressed_pubkey)[0..4]`.
    pub fn fingerprint(&self) -> Result<[u8; FINGERPRINT_LEN], Bip32Error> {
        let pubkey = self.compressed_public_key()?;
        let digest = Sha256::digest(pubkey);
        Ok([digest[0], digest[1], digest[2], digest[3]])
    }

    /// Derives one BIP-32 child key (hardened when `index >= HARDENED_BIT`).
    pub fn derive_child(&self, index: u32) -> Result<Self, Bip32Error> {
        let parent_scalar =
            Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(self.secret.into()))
                .ok_or(Bip32Error)?;

        let mut mac = HmacSha512::new_from_slice(&self.chain_code).map_err(|_| Bip32Error)?;
        if index & HARDENED_BIT != 0 {
            mac.update(&[0x00]);
            mac.update(&self.secret);
        } else {
            let point = ProjectivePoint::GENERATOR * parent_scalar.as_ref();
            let encoded = point.to_affine().to_encoded_point(true);
            mac.update(encoded.as_bytes());
        }
        mac.update(&index.to_be_bytes());
        let mut out = mac.finalize().into_bytes();

        let mut il = [0u8; 32];
        let mut chain_code = [0u8; 32];
        il.copy_from_slice(&out[..32]);
        chain_code.copy_from_slice(&out[32..]);
        out.zeroize();

        let tweak = Option::<Scalar>::from(Scalar::from_repr(il.into()));
        il.zeroize();
        let Some(tweak) = tweak else {
            chain_code.zeroize();
            return Err(Bip32Error);
        };

        let child = *parent_scalar.as_ref() + tweak;
        if bool::from(child.is_zero()) {
            chain_code.zeroize();
            return Err(Bip32Error);
        }

        let secret: [u8; 32] = child.to_bytes().into();
        Ok(Self { secret, chain_code })
    }

    /// Derives Midnight's canonical path `m / 44' / 2400' / account' / role / index`.
    pub fn derive_midnight(&self, account: u32, role: u8, index: u32) -> Result<Self, Bip32Error> {
        if account >= HARDENED_BIT || index >= HARDENED_BIT {
            return Err(Bip32Error);
        }
        self.derive_child(PURPOSE | HARDENED_BIT)?
            .derive_child(COIN_TYPE | HARDENED_BIT)?
            .derive_child(account | HARDENED_BIT)?
            .derive_child(u32::from(role))?
            .derive_child(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use hex_literal::hex;

    /// Official BIP-32 Test Vector 1 (m, m/0', m/0'/1, m/0'/1/2', m/0'/1/2'/2, m/0'/1/2'/2/1000000000).
    #[test]
    fn bip32_test_vector_1() {
        let seed = hex!("000102030405060708090a0b0c0d0e0f");
        let m = ExtendedKey::from_seed(&seed).unwrap();
        assert_eq!(
            m.secret(),
            &hex!("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
        );
        assert_eq!(
            m.chain_code(),
            &hex!("873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508")
        );

        let m_0h = m.derive_child(HARDENED_BIT).unwrap();
        assert_eq!(
            m_0h.secret(),
            &hex!("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea")
        );
        assert_eq!(
            m_0h.chain_code(),
            &hex!("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141")
        );

        let m_0h_1 = m_0h.derive_child(1).unwrap();
        assert_eq!(
            m_0h_1.secret(),
            &hex!("3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368")
        );
        assert_eq!(
            m_0h_1.chain_code(),
            &hex!("2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19")
        );

        let m_0h_1_2h = m_0h_1.derive_child(2 | HARDENED_BIT).unwrap();
        assert_eq!(
            m_0h_1_2h.secret(),
            &hex!("cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca")
        );
        assert_eq!(
            m_0h_1_2h.chain_code(),
            &hex!("04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f")
        );

        let m_0h_1_2h_2 = m_0h_1_2h.derive_child(2).unwrap();
        assert_eq!(
            m_0h_1_2h_2.secret(),
            &hex!("0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4")
        );

        let leaf = m_0h_1_2h_2.derive_child(1_000_000_000).unwrap();
        assert_eq!(
            leaf.secret(),
            &hex!("471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8")
        );
    }

    /// Official BIP-32 Test Vector 2.
    #[test]
    fn bip32_test_vector_2() {
        let seed = hex!(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
            "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
        );
        let m = ExtendedKey::from_seed(&seed).unwrap();
        assert_eq!(
            m.secret(),
            &hex!("4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e")
        );
        let m_0 = m.derive_child(0).unwrap();
        assert_eq!(
            m_0.secret(),
            &hex!("abe74a98f6c7eabee0428f53798f0ab8aa1bd37873999041703c742f15ac7e1e")
        );
        let m_0_maxh = m_0.derive_child(2_147_483_647 | HARDENED_BIT).unwrap();
        assert_eq!(
            m_0_maxh.secret(),
            &hex!("877c779ad9687164e9c2f4f0f4ff0340814392330693ce95a58fe18fd52e6e93")
        );
    }

    /// Cross-checked against `@midnight-ntwrk/wallet-sdk-hd` + `@midnightntwrk/ledger-v9`.
    #[test]
    fn midnight_sdk_vectors() {
        // 24-word "abandon ... art" (no passphrase)
        let seed_24 = hex!(
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
            "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
        );
        let root = ExtendedKey::from_seed(&seed_24).unwrap();
        let night = root.derive_midnight(0, ROLE_NIGHT_EXTERNAL, 0).unwrap();
        let dust = root.derive_midnight(0, ROLE_DUST, 0).unwrap();
        let zswap = root.derive_midnight(0, ROLE_ZSWAP, 0).unwrap();
        assert_eq!(
            night.secret(),
            &hex!("af7a998947b1b1fd12d99cb40ee98a739e6a2518d8965690781d85ea0e3a5e13")
        );
        assert_eq!(
            dust.secret(),
            &hex!("eb8d1f8ec996205145c8409d790edea11b2da93e67924db6e0664f6de1a96f15")
        );
        assert_eq!(
            zswap.secret(),
            &hex!("b7637860b12f892ee07c67ad441c7935e37ac2153cefa39ae79083284f6d9180")
        );
        assert_eq!(
            crypto::public_key(night.secret()).unwrap(),
            hex!("1a106adf788d757917bcb7efab1eb2170c357dd12091f05114e85c1bcfad67ca")
        );

        // 12-word "abandon ... about" with passphrase "TREZOR"
        let seed_12_pass = hex!(
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
        let root = ExtendedKey::from_seed(&seed_12_pass).unwrap();
        let night = root.derive_midnight(0, ROLE_NIGHT_EXTERNAL, 0).unwrap();
        assert_eq!(
            night.secret(),
            &hex!("f3dab8376e017faef0554e70599d1a17114617bf3ebe154e755e763b7367eaac")
        );
        assert_eq!(
            crypto::public_key(night.secret()).unwrap(),
            hex!("0177ef58ab3ca7897682c4fa36d90e4d76c72bd4523ccbcc6bd83fbfba9ae058")
        );
    }

    #[test]
    fn rejects_invalid_seed_lengths_and_bounds() {
        assert_eq!(ExtendedKey::from_seed(&[0; 15]).err(), Some(Bip32Error));
        assert_eq!(ExtendedKey::from_seed(&[0; 65]).err(), Some(Bip32Error));
        let root = ExtendedKey::from_seed(&[1; 64]).unwrap();
        assert_eq!(
            root.derive_midnight(HARDENED_BIT, ROLE_NIGHT_EXTERNAL, 0)
                .err(),
            Some(Bip32Error)
        );
        assert_eq!(
            root.derive_midnight(0, ROLE_NIGHT_EXTERNAL, HARDENED_BIT)
                .err(),
            Some(Bip32Error)
        );
    }
}
