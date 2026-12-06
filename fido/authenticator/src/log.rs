// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! The sign-in log, as the authenticator sees it.
//!
//! The design is docs/AUDIT-LOG-TOUCHLESS.md. Two kinds of entry:
//!
//! - An **act** is something the owner did: a press of the button or an
//!   approval on the paired phone. Its record is written before what it
//!   describes takes effect (before a signature, before a passkey is stored
//!   or deleted, before the PIN changes), and the request fails with nothing
//!   changed if the record cannot be written.
//! - A **request without an act** (a silent sign-in, a check that finds no
//!   passkey, a PIN token request, an error) goes to the log's burst before
//!   it writes, signs or answers anything. The log keeps every site signed
//!   for without a press, and may hold such a request for a moment or refuse
//!   it: every flash write a host can cause without an act is bounded.
//!
//! The numbers below are the record format's (the firmware's store,
//! inc/fido_log_store.h, uses the same values).

/// Record ops.
pub const OP_REGISTER: u8 = 1;
pub const OP_SIGN_IN: u8 = 2;
pub const OP_SESSION: u8 = 3;
/// A PIN/UV token granted by an approval on the phone.
pub const OP_PHONE_TOKEN: u8 = 5;
pub const OP_DELETE: u8 = 6;
pub const OP_RENAME: u8 = 7;
pub const OP_PIN_SET: u8 = 8;
pub const OP_PIN_CHANGE: u8 = 9;
pub const OP_RESET: u8 = 10;
/// Key slots, from the phone: a slot created, erased, made active.
pub const OP_SLOT_CREATE: u8 = 11;
pub const OP_SLOT_ERASE: u8 = 12;
pub const OP_SLOT_SELECT: u8 = 13;

/// What authorised an act.
pub const AUTH_NONE: u8 = 0;
pub const AUTH_PRESS: u8 = 1;
pub const AUTH_PHONE: u8 = 2;
pub const AUTH_PIN_TOKEN: u8 = 3;
pub const AUTH_PHONE_TOKEN: u8 = 4;

/// Bits of an act's `flags` (the evidence) and of `signed` (the user-present
/// and user-verified bits actually signed).
pub const SIGNED_UP: u8 = 0x01;
pub const SIGNED_UV: u8 = 0x02;
/// Evidence flag of a slot record (op 11): a contribution from the phone was
/// mixed into the new root.
pub const FLAG_CONTRIBUTION: u8 = 0x04;
/// Evidence flag of a slot record (op 12): a cleanup at power-up, not a
/// request.
pub const FLAG_BOOT: u8 = 0x08;

/// The site field of a key slot record (ops 11-13): layout version 1, the
/// slot table after the op, and for op 12 the passkeys and root deleted.
pub fn slot_site(occupied: u8, active: u8, passkeys: u16, root: bool) -> [u8; 32] {
    let mut site = [0u8; 32];
    site[0] = 1;
    site[1] = occupied;
    site[2] = active;
    site[3..5].copy_from_slice(&passkeys.to_le_bytes());
    site[5] = u8::from(root);
    site
}

/// How a signing session ended.
pub const SESSION_CLOSED: u8 = 2;
pub const SESSION_EXPIRED: u8 = 3;

/// Kinds of request without an act.
pub const KIND_REGISTER: u8 = 0;
pub const KIND_SIGN_IN: u8 = 1;
pub const KIND_NO_CREDS: u8 = 2;
pub const KIND_SILENT: u8 = 3;
pub const KIND_SILENT_TOKEN: u8 = 4;
pub const KIND_MORE: u8 = 5;
pub const KIND_PIN_TOKEN: u8 = 6;
pub const KIND_WRONG_PIN: u8 = 7;
pub const KIND_PIN_BLOCKED: u8 = 8;
pub const KIND_LISTED: u8 = 9;
pub const KIND_TIMED_OUT: u8 = 10;
pub const KIND_CANCELLED: u8 = 11;
pub const KIND_PIN_REQUEST: u8 = 16;

/// A record of an act. Carries no key material, nonce or signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogAct {
    /// `OP_*`.
    pub op: u8,
    /// CTAP status the act is expected to end with (0 for success).
    pub result: u8,
    /// Key slot (0-7), or 0xff if none applies.
    pub slot: u8,
    /// Evidence: `SIGNED_UP` for a press, `SIGNED_UV` for a phone approval.
    pub flags: u8,
    /// `AUTH_*`.
    pub auth: u8,
    /// `SIGNED_*` bits about to be signed; 0 if nothing is signed.
    pub signed: u8,
    /// SHA-256 of the relying party ID (or of a session's origin); zero if none.
    pub rp_id_hash: [u8; 32],
}

/// What the log answered for an act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Logged {
    /// The record's sequence number.
    pub seq: u32,
    /// The ring came round to the open signing session's record, which was
    /// closed there: the session has ended.
    pub session_ended: bool,
}

/// A request without an act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRequest {
    /// `KIND_*`.
    pub kind: u8,
    /// The CTAP status the request is answered with.
    pub result: u8,
    /// SHA-256 of the relying party ID, if the request named one.
    pub rp_id_hash: Option<[u8; 32]>,
    /// Authorised by a PIN/UV token.
    pub token: bool,
    /// `SIGNED_*` bits about to be signed (silent signatures).
    pub signed: u8,
    /// Already over (timed out or cancelled): the log cannot hold it.
    pub ended: bool,
}

/// What the log decided about a request without an act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogDecision {
    /// Go on: everything the log needs is on flash.
    Go,
    /// Hold the request for this many milliseconds (at most 2,000), then
    /// run it again.
    Wait(u16),
    /// Answer CTAP2_ERR_OPERATION_DENIED.
    Refused,
    /// The log could not be written: the request fails.
    Failed,
}
