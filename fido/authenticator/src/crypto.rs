// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Primitives for credentials and the PIN/UV auth protocols (CTAP 2.1 §6.5.6, §6.5.7).

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

pub(crate) fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        h.update(part);
    }
    h.finalize().into_bytes().into()
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Constant-time MAC check. Protocol 1 compares the left 16 bytes, protocol 2 all 32.
pub(crate) fn verify_mac(protocol: u8, key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let mut h = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        h.update(part);
    }
    match (protocol, tag.len()) {
        (1, 16) => h.verify_truncated_left(tag).is_ok(),
        (2, 32) => h.verify_slice(tag).is_ok(),
        _ => false,
    }
}

/// Constant-time equality for equal-length secrets.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// HKDF-SHA-256 with a 32-byte zero salt and a single output block (RFC 5869).
fn hkdf32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = Zeroizing::new(mac(&[0u8; 32], &[ikm]));
    mac(prk.as_ref(), &[info, &[1]])
}

fn cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new_from_slice(key).expect("AES-256 key is 32 bytes");
    let mut chain = *iv;
    for block in data.chunks_exact_mut(16) {
        for (b, c) in block.iter_mut().zip(chain.iter()) {
            *b ^= c;
        }
        let block: &mut [u8; 16] = block.try_into().unwrap();
        cipher.encrypt_block(block.into());
        chain.copy_from_slice(block);
    }
}

fn cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new_from_slice(key).expect("AES-256 key is 32 bytes");
    let mut chain = *iv;
    for block in data.chunks_exact_mut(16) {
        let mut next = [0u8; 16];
        next.copy_from_slice(block);
        let block: &mut [u8; 16] = block.try_into().unwrap();
        cipher.decrypt_block(block.into());
        for (b, c) in block.iter_mut().zip(chain.iter()) {
            *b ^= c;
        }
        chain = next;
    }
}

/// A PIN/UV auth protocol shared secret. Protocol 1 uses the first 32 bytes for
/// both HMAC and AES; protocol 2 splits them into an HMAC key and an AES key.
pub(crate) struct Shared {
    pub protocol: u8,
    bytes: [u8; 64],
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Shared {
    pub const fn empty() -> Self {
        Self {
            protocol: 0,
            bytes: [0; 64],
        }
    }

    pub fn copy_from(&mut self, other: &Shared) {
        self.protocol = other.protocol;
        self.bytes = other.bytes;
    }

    pub fn clear(&mut self) {
        self.protocol = 0;
        self.bytes.zeroize();
    }

    fn hmac_key(&self) -> &[u8] {
        &self.bytes[..32]
    }

    fn aes_key(&self) -> &[u8] {
        if self.protocol == 1 {
            &self.bytes[..32]
        } else {
            &self.bytes[32..]
        }
    }

    pub fn verify(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        verify_mac(self.protocol, self.hmac_key(), parts, tag)
    }

    /// Bytes that `encrypt` adds to a plaintext.
    pub fn overhead(&self) -> usize {
        if self.protocol == 2 {
            16
        } else {
            0
        }
    }

    /// Encrypts `plain` (a multiple of 16 bytes) into `out`; returns its length.
    /// `iv` is only used by protocol 2 and must be fresh randomness.
    pub fn encrypt(&self, plain: &[u8], iv: &[u8; 16], out: &mut [u8]) -> Option<usize> {
        let start = self.overhead();
        let len = start + plain.len();
        if !plain.len().is_multiple_of(16) || out.len() < len {
            return None;
        }
        let used_iv = if self.protocol == 2 {
            out[..16].copy_from_slice(iv);
            *iv
        } else {
            [0u8; 16]
        };
        out[start..len].copy_from_slice(plain);
        cbc_encrypt(self.aes_key(), &used_iv, &mut out[start..len]);
        Some(len)
    }

    /// Decrypts `ct` into `out`; returns the plaintext length.
    pub fn decrypt(&self, ct: &[u8], out: &mut [u8]) -> Option<usize> {
        let (iv, body) = if self.protocol == 2 {
            if ct.len() < 16 {
                return None;
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&ct[..16]);
            (iv, &ct[16..])
        } else {
            ([0u8; 16], ct)
        };
        if !body.len().is_multiple_of(16) || body.len() > out.len() {
            return None;
        }
        out[..body.len()].copy_from_slice(body);
        cbc_decrypt(self.aes_key(), &iv, &mut out[..body.len()]);
        Some(body.len())
    }
}

/// Public coordinates of a P-256 secret scalar, or None if the bytes are not a valid scalar.
pub(crate) fn public_key(secret: &[u8; 32]) -> Option<[u8; 64]> {
    let sk = SecretKey::from_slice(secret).ok()?;
    let point = sk.public_key().to_encoded_point(false);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(point.x()?);
    out[32..].copy_from_slice(point.y()?);
    Some(out)
}

/// ECDH with the platform key followed by the protocol's KDF. None if the
/// peer point is not on the curve or the protocol is unknown.
pub(crate) fn decapsulate(
    secret: &[u8; 32],
    peer_x: &[u8; 32],
    peer_y: &[u8; 32],
    protocol: u8,
) -> Option<Shared> {
    if protocol != 1 && protocol != 2 {
        return None;
    }
    let mut encoded = [0u8; 65];
    encoded[0] = 4;
    encoded[1..33].copy_from_slice(peer_x);
    encoded[33..].copy_from_slice(peer_y);
    let peer = PublicKey::from_sec1_bytes(&encoded).ok()?;
    let sk = SecretKey::from_slice(secret).ok()?;
    let point = (peer.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    let z = Zeroizing::new(<[u8; 32]>::from(point.x()));
    let mut shared = Shared::empty();
    shared.protocol = protocol;
    if protocol == 1 {
        shared.bytes[..32].copy_from_slice(&sha256(z.as_ref()));
    } else {
        shared.bytes[..32].copy_from_slice(&hkdf32(z.as_ref(), b"CTAP2 HMAC key"));
        shared.bytes[32..].copy_from_slice(&hkdf32(z.as_ref(), b"CTAP2 AES key"));
    }
    Some(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc5869_style_vector() {
        // Independent value: HKDF-SHA256(salt=0^32, ikm=0x0b*22, info="", L=32)
        // equals HMAC(HMAC(0^32, ikm), 0x01).
        let prk = mac(&[0u8; 32], &[&[0x0b; 22]]);
        assert_eq!(hkdf32(&[0x0b; 22], b""), mac(&prk, &[&[1]]));
    }

    #[test]
    fn cbc_round_trip_and_chaining() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let mut data = [0x41u8; 48];
        cbc_encrypt(&key, &iv, &mut data);
        assert_ne!(data[..16], data[16..32]);
        cbc_decrypt(&key, &iv, &mut data);
        assert_eq!(data, [0x41; 48]);
    }

    #[test]
    fn mac_truncation_rules() {
        let tag = mac(&[1; 32], &[b"m"]);
        assert!(verify_mac(1, &[1; 32], &[b"m"], &tag[..16]));
        assert!(!verify_mac(1, &[1; 32], &[b"m"], &tag));
        assert!(verify_mac(2, &[1; 32], &[b"m"], &tag));
        assert!(!verify_mac(2, &[1; 32], &[b"m"], &tag[..16]));
        assert!(!verify_mac(3, &[1; 32], &[b"m"], &tag));
    }
}
