// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! The AAGUIDs this firmware can present in GetInfo and in a new
//! credential's attested data. WebAuthn has the maker choose them and
//! recommends random ones; these are random version 4 UUIDs, made once.
//!
//! There is one per way of holding credential keys, never one per board: an
//! AAGUID names how the keys are kept, and every unit of a model shares it,
//! so it says nothing about the unit.
//!
//! An AAGUID is the key's own claim, not a proof. Attestation is "none", so
//! anyone can build firmware that presents any of these values; a site or an
//! allow-list that reads one learns only what the key says about itself.
//! Only attestation could make the claim checkable.
//!
//! The AAGUID is no input to anything secret: credential IDs, credential keys
//! and the roots are derived without it, so a credential made under one
//! AAGUID still works after the firmware presents another.

/// No model: development builds (where a serial command can count as a
/// press) and any model number this firmware does not know.
pub static NONE: [u8; 16] = [0; 16];

/// "HID-HOP": credential keys derived from a root kept in the main chip's
/// flash. 5af7c73c-9ae0-4ab3-a45e-fab21227ba3b
pub static HIDHOP: [u8; 16] = [
    0x5a, 0xf7, 0xc7, 0x3c, 0x9a, 0xe0, 0x4a, 0xb3, 0xa4, 0x5e, 0xfa, 0xb2, 0x12, 0x27, 0xba, 0x3b,
];

/// "HID-HOP Pro": credential keys held in the secure element.
/// 58fb4719-3aba-4706-8607-d037befaf30f
///
/// Reserved. No build presents it until one keeps its credential keys in the
/// element and that has been seen working on hardware; even then it is a
/// claim, like the others. A constant, not a static, so that nothing puts it
/// in an image before a build uses it.
pub const HIDHOP_PRO: [u8; 16] = [
    0x58, 0xfb, 0x47, 0x19, 0x3a, 0xba, 0x47, 0x06, 0x86, 0x07, 0xd0, 0x37, 0xbe, 0xfa, 0xf3, 0x0f,
];

/// Model numbers the firmware gives the authenticator.
pub const MODEL_NONE: u8 = 0;
/// Keys derived from a root in the main chip's flash.
pub const MODEL_FLASH_KEYS: u8 = 1;

/// The AAGUID for a model number. One this firmware does not know is no
/// model: it never falls back to a model's value.
pub fn for_model(model: u8) -> &'static [u8; 16] {
    match model {
        MODEL_FLASH_KEYS => &HIDHOP,
        _ => &NONE,
    }
}
