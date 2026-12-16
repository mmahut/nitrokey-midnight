//! Midnight's unshielded signature: BIP-340 Schnorr over secp256k1 on `sha256(data)`.

use k256::schnorr::{Signature, SigningKey, VerifyingKey};

pub const SECRET_LEN: usize = 32;
pub const PUBLIC_LEN: usize = 32;
pub const DIGEST_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub struct CryptoError;

/// Turns 32 candidate bytes into a secret key.
///
/// Returns the stored form of the secret and its x-only public key.  Fails for zero and for
/// values not below the group order, so the caller draws again.
pub fn keypair(
    candidate: &[u8; SECRET_LEN],
) -> Result<([u8; SECRET_LEN], [u8; PUBLIC_LEN]), CryptoError> {
    let key = SigningKey::from_bytes(candidate).map_err(|_| CryptoError)?;
    Ok((key.to_bytes().into(), key.verifying_key().to_bytes().into()))
}

pub fn public_key(secret: &[u8; SECRET_LEN]) -> Result<[u8; PUBLIC_LEN], CryptoError> {
    let key = SigningKey::from_bytes(secret).map_err(|_| CryptoError)?;
    Ok(key.verifying_key().to_bytes().into())
}

/// BIP-340 signature over a 32-byte digest, verified before it is returned.
pub fn sign_digest(
    secret: &[u8; SECRET_LEN],
    digest: &[u8; DIGEST_LEN],
    aux_rand: &[u8; 32],
) -> Result<[u8; SIGNATURE_LEN], CryptoError> {
    let key = SigningKey::from_bytes(secret).map_err(|_| CryptoError)?;
    let signature = key.sign_raw(digest, aux_rand).map_err(|_| CryptoError)?;
    // A faulted computation must not leave the device.
    key.verifying_key()
        .verify_raw(digest, &signature)
        .map_err(|_| CryptoError)?;
    Ok(signature.to_bytes())
}

pub fn verify_digest(
    public: &[u8; PUBLIC_LEN],
    digest: &[u8; DIGEST_LEN],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(&signature[..]) else {
        return false;
    };
    key.verify_raw(digest, &signature).is_ok()
}
