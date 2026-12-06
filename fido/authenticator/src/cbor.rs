// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Small CBOR helpers mapping decode/encode failures to CTAP status codes.

use crate::status::{INVALID_CBOR, INVALID_PARAMETER};
use minicbor::{encode::write::Cursor, Decoder, Encoder};

pub(crate) type Enc<'a> = Encoder<Cursor<&'a mut [u8]>>;
pub(crate) type EncodeError = minicbor::encode::Error<minicbor::encode::write::EndOfSlice>;

/// Runs encoder calls; their only failure is a full output buffer.
pub(crate) fn encoded(f: impl FnOnce() -> Result<(), EncodeError>) -> Result<(), u8> {
    f().map_err(|_| crate::status::OTHER)
}

pub(crate) fn map(d: &mut Decoder<'_>) -> Result<u64, u8> {
    d.map().map_err(|_| INVALID_CBOR)?.ok_or(INVALID_CBOR)
}
pub(crate) fn array(d: &mut Decoder<'_>) -> Result<u64, u8> {
    d.array().map_err(|_| INVALID_CBOR)?.ok_or(INVALID_CBOR)
}
pub(crate) fn skip(d: &mut Decoder<'_>) -> Result<(), u8> {
    d.skip().map_err(|_| INVALID_CBOR)
}
pub(crate) fn bytes<'a>(d: &mut Decoder<'a>) -> Result<&'a [u8], u8> {
    d.bytes().map_err(|_| INVALID_CBOR)
}
pub(crate) fn text<'a>(d: &mut Decoder<'a>) -> Result<&'a str, u8> {
    d.str().map_err(|_| INVALID_CBOR)
}
pub(crate) fn uint(d: &mut Decoder<'_>) -> Result<u32, u8> {
    d.u32().map_err(|_| INVALID_CBOR)
}
pub(crate) fn int(d: &mut Decoder<'_>) -> Result<i32, u8> {
    d.i32().map_err(|_| INVALID_CBOR)
}
pub(crate) fn boolean(d: &mut Decoder<'_>) -> Result<bool, u8> {
    d.bool().map_err(|_| INVALID_CBOR)
}
/// Skips one item and returns its encoded bytes.
pub(crate) fn raw<'a>(data: &'a [u8], d: &mut Decoder<'a>) -> Result<&'a [u8], u8> {
    let start = d.position();
    skip(d)?;
    Ok(&data[start..d.position()])
}

/// Tracks top-level integer keys so a repeated key is rejected.
pub(crate) struct Seen(u64);
impl Seen {
    pub fn new() -> Self {
        Self(0)
    }
    pub fn key(&mut self, d: &mut Decoder<'_>) -> Result<u32, u8> {
        let key = uint(d)?;
        if key < 64 {
            if self.0 & (1 << key) != 0 {
                return Err(INVALID_CBOR);
            }
            self.0 |= 1 << key;
        }
        Ok(key)
    }
}

/// Requires the decoder to have consumed the whole input.
pub(crate) fn end(d: &Decoder<'_>, data: &[u8]) -> Result<(), u8> {
    if d.position() == data.len() {
        Ok(())
    } else {
        Err(INVALID_CBOR)
    }
}

/// Parses a P-256 COSE_Key (kty 2, crv 1) and returns its coordinates.
pub(crate) fn cose_key(d: &mut Decoder<'_>) -> Result<([u8; 32], [u8; 32]), u8> {
    let mut x = None;
    let mut y = None;
    let mut kty = 0;
    let mut crv = 0;
    for _ in 0..map(d)? {
        match int(d)? {
            1 => kty = int(d)?,
            -1 => crv = int(d)?,
            -2 => x = Some(bytes(d)?),
            -3 => y = Some(bytes(d)?),
            _ => skip(d)?,
        }
    }
    match (x, y) {
        (Some(x), Some(y)) if kty == 2 && crv == 1 && x.len() == 32 && y.len() == 32 => {
            Ok((x.try_into().unwrap(), y.try_into().unwrap()))
        }
        _ => Err(INVALID_PARAMETER),
    }
}

/// COSE_Key for a P-256 public key; `alg` is -7 (ES256) or -25 (key agreement).
pub(crate) fn put_cose(e: &mut Enc<'_>, public: &[u8; 64], alg: i8) -> Result<(), u8> {
    w!(e.map(5)
        .and_then(|e| e.i8(1)?.i8(2)?.i8(3)?.i8(alg)?.i8(-1)?.i8(1)?.i8(-2))
        .and_then(|e| e.bytes(&public[..32])?.i8(-3)?.bytes(&public[32..])))?;
    Ok(())
}

/// PublicKeyCredentialDescriptor {"id", "type": "public-key"}.
pub(crate) fn put_descriptor(e: &mut Enc<'_>, id: &[u8]) -> Result<(), u8> {
    w!(e.map(2)
        .and_then(|e| e.str("id")?.bytes(id)?.str("type")?.str("public-key")))?;
    Ok(())
}
