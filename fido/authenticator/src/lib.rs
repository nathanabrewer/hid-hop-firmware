// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! CTAP 2.1 authenticator core: no transport, no allocation, no key export.
//!
//! The platform supplies entropy, time since power-up, physical presence
//! (`touched`), an optional built-in user verification result (`uv`, e.g. an
//! approval on a paired phone) and a [`Store`] for persistent state.
//!
//! Private keys are never stored. Every credential key is re-derived from a
//! 32-byte slot root and the credential ID, which carries a nonce, policy bits
//! and a MAC. Discoverable credentials add a store record with the user entity.
//!
//! A request that needs evidence the caller has not supplied returns one of
//! the "park" statuses ([`NEED_TOUCH`], [`NEED_UV`], [`NEED_UV_AND_TOUCH`]) as
//! its whole response, without changing any state. The transport then waits
//! for the evidence and calls again with the same request. [`NEED_WAIT`]
//! (followed by a little-endian u16 of milliseconds) asks the transport to
//! hold the request that long and then call again.
//!
//! Every act of the owner (a press or a phone approval) is recorded in the
//! sign-in log before it takes effect, and every request without an act goes
//! to the log before it writes, signs or answers ([`log`]).
#![no_std]
#![forbid(unsafe_code)]

/// Runs a chain of minicbor encoder calls (which may use `?` internally).
/// Encoder errors only mean the output buffer is too small: CTAP1_ERR_OTHER.
macro_rules! w {
    ($chain:expr) => {
        crate::cbor::encoded(|| {
            $chain?;
            Ok(())
        })
    };
}

pub mod aaguid;
mod assertion;
mod boot;
mod cbor;
mod crypto;
pub mod log;
mod manage;
mod pin;
mod session;
mod slot_ops;
pub mod slots;

/// Continuous-signing constants, and the challenge layout, that the firmware,
/// the tests and other implementations of the protocol need.
pub mod session_consts {
    pub use crate::session::{challenge, handle, HANDLE_LEN, PAGE_SECRET_LEN, PRESIG_POOL};
}
mod store;

use cbor::Enc;
use minicbor::{encode::write::Cursor, Encoder};
use p256::ecdsa::SigningKey;
use zeroize::{Zeroize, Zeroizing};

pub use store::{MemoryStore, Store, StoreError, CAPACITY, PIN_KEY, RECORD_KEY, RECORD_LEN};

/// Why a signing session ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// CLOSE with the session's handle, or a key slot change.
    Closed,
    /// PREPARE while it was open.
    Replaced,
    /// A button press with no request waiting.
    Button,
    /// It reached its time limit.
    Expired,
    /// Its transport went away (see `close_session_on_disconnect`).
    Transport,
    /// A message without its handle: someone other than its opener holds
    /// the port.
    WrongHandle,
    /// The random generator repeated an r.
    Random,
}

pub const SLOTS: usize = 8;
pub const HANDLE_LEN: usize = 50;
pub const MAX_MESSAGE: usize = 1024;
/// Park: physical presence (a button press) is needed.
pub const NEED_TOUCH: u8 = 0x2f;
/// Park: built-in user verification is needed (vendor status, never sent to a host).
pub const NEED_UV: u8 = 0xf2;
/// Park: both built-in user verification and a button press are needed.
pub const NEED_UV_AND_TOUCH: u8 = 0xf3;
/// Park: hold the request for the milliseconds that follow (u16, LE), then
/// call again (vendor status, never sent to a host).
pub const NEED_WAIT: u8 = 0xf4;
/// authenticatorReset is accepted only this long after power-up.
pub const RESET_WINDOW_MS: u32 = 10_000;
pub const PIN_RETRIES: u8 = 8;
pub const UV_RETRIES: u8 = 8;
pub const MIN_PIN_LENGTH: u8 = 4;
pub const FIRMWARE_VERSION: u32 = 0x0002_0100;
pub const MAX_CREDENTIALS_IN_LIST: u8 = 8;
const TOKEN_INITIAL_MS: u32 = 30_000;
const TOKEN_MAX_MS: u32 = 600_000;
const NEXT_ASSERTION_MS: u32 = 30_000;
const PERM_MC: u8 = 0x01;
const PERM_GA: u8 = 0x02;
const PERM_CM: u8 = 0x04;
const KNOWN_PERMISSIONS: u8 = 0x3f;
/// be, lbw and acfg: features this authenticator does not have.
const UNSUPPORTED_PERMISSIONS: u8 = 0x38;

/// CTAP status codes used by this authenticator.
pub mod status {
    pub const OK: u8 = 0x00;
    pub const INVALID_COMMAND: u8 = 0x01;
    pub const INVALID_PARAMETER: u8 = 0x02;
    pub const INVALID_LENGTH: u8 = 0x03;
    pub const INVALID_CBOR: u8 = 0x12;
    pub const MISSING_PARAMETER: u8 = 0x14;
    pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub const OPERATION_DENIED: u8 = 0x27;
    pub const KEY_STORE_FULL: u8 = 0x28;
    pub const UNSUPPORTED_OPTION: u8 = 0x2b;
    pub const INVALID_OPTION: u8 = 0x2c;
    pub const NO_CREDENTIALS: u8 = 0x2e;
    pub const NOT_ALLOWED: u8 = 0x30;
    pub const PIN_INVALID: u8 = 0x31;
    pub const PIN_BLOCKED: u8 = 0x32;
    pub const PIN_AUTH_INVALID: u8 = 0x33;
    pub const PIN_AUTH_BLOCKED: u8 = 0x34;
    pub const PIN_NOT_SET: u8 = 0x35;
    pub const PUAT_REQUIRED: u8 = 0x36;
    pub const PIN_POLICY_VIOLATION: u8 = 0x37;
    pub const UV_BLOCKED: u8 = 0x3c;
    pub const INVALID_SUBCOMMAND: u8 = 0x3e;
    pub const UV_INVALID: u8 = 0x3f;
    pub const UNAUTHORIZED_PERMISSION: u8 = 0x40;
    pub const OTHER: u8 = 0x7f;
}
use status::*;

/// Services the firmware provides to the authenticator.
pub trait Platform {
    /// Fills `out` from the device CSPRNG; false on failure.
    fn random(&mut self, out: &mut [u8]) -> bool;
    /// Milliseconds since power-up.
    fn now_ms(&self) -> u32;
    /// True while built-in user verification (a paired phone) can be asked.
    fn uv_available(&self) -> bool;
    /// The AAGUID this build presents (`aaguid`): in GetInfo and in every
    /// new credential's attested data, from this one source.
    fn aaguid(&self) -> [u8; 16];
    /// Reads the key slot table (`slots::TABLE_LEN` bytes) into `out`.
    fn load_slots(&mut self, out: &mut [u8; slots::TABLE_LEN]) -> Stored;
    /// Replaces the key slot table in one write that is either complete or
    /// not made at all. False: it was not written.
    fn save_slots(&mut self, table: &[u8; slots::TABLE_LEN]) -> bool;
    /// Reads the root of `slot` into `out`, straight into the
    /// authenticator's own memory (no copy is kept by the platform).
    fn load_root(&mut self, slot: u8, out: &mut [u8; 32]) -> Stored;
    /// Persists a new root for `slot` in one write that is either complete
    /// or not made at all. False: it was not written.
    fn save_root(&mut self, slot: u8, root: &[u8; 32]) -> bool;
    /// Deletes the root of `slot`; true if it is gone (or was never there).
    fn erase_root(&mut self, slot: u8) -> bool;
    /// Records an act before it takes effect. None: the record could not be
    /// written, and the request fails with nothing changed.
    fn log_act(&mut self, act: &LogAct) -> Option<Logged>;
    /// The same for the record that opens a signing session.
    fn log_session_open(&mut self, act: &LogAct) -> Option<Logged>;
    /// Before each signature of the open signing session. False: do not sign.
    fn log_session_sign(&mut self) -> bool;
    /// The open signing session ended (`log::SESSION_*`).
    fn log_session_close(&mut self, state: u8);
    /// Before each further assertion of a sign-in that was an act. False:
    /// do not sign.
    fn log_more(&mut self, seq: u32) -> bool;
    /// What an act's record described failed after it was written: the
    /// record shows `result` instead (best effort).
    fn log_set_result(&mut self, seq: u32, result: u8);
    /// A request without an act, before it writes, signs or answers.
    fn log_request(&mut self, request: &LogRequest) -> LogDecision;
    /// What a PIN token request led to (`log::KIND_PIN_TOKEN`,
    /// `KIND_WRONG_PIN`, `KIND_PIN_BLOCKED`), after `log_request` let it go.
    /// False: it could not be written, and the request fails (no token).
    fn log_outcome(&mut self, kind: u8, result: u8) -> bool;
}

pub use log::{LogAct, LogDecision, LogRequest, Logged};
pub use slot_ops::{SlotOp, SlotResult};
pub use slots::Stored;

/// Park statuses are intermediate; a request keeps re-entering `process()`
/// until it reaches a final response, so only final responses are audited.
fn is_park_status(status: u8) -> bool {
    matches!(status, NEED_TOUCH | NEED_UV | NEED_UV_AND_TOUCH | NEED_WAIT)
}

/// Internal dongle key generation, never a transport response. `random` must
/// come from a successful local CSPRNG call; a contribution cannot replace it.
/// Rejecting an all-zero sample is a sanity check, not an RNG health test.
pub fn generate_master_key(
    random: &[u8; 32],
    contribution: Option<&[u8; 32]>,
    slot: u8,
) -> Option<Zeroizing<[u8; 32]>> {
    if slot as usize >= SLOTS || random.iter().all(|b| *b == 0) {
        return None;
    }
    let context = [slot, u8::from(contribution.is_some())];
    let extra: &[u8] = contribution.map_or(&[], |bytes| bytes.as_slice());
    let result = Zeroizing::new(crypto::mac(
        random,
        &[b"HIDHOP/FIDO2/master/v1", &context, extra],
    ));
    if result.iter().all(|b| *b == 0) {
        None
    } else {
        Some(result)
    }
}

/// Credential ID byte 0: bits 0-1 credProtect level (1-3), bit 2 discoverable.
/// The original format (0x01) is level 1, non-discoverable, so IDs issued
/// before CTAP 2.1 support keep working.
const FLAG_RK: u8 = 0x04;

fn credential_key(root: &[u8; 32], rp: &[u8; 32], nonce: &[u8]) -> Result<SigningKey, u8> {
    // Rejection sampling avoids modulo bias; the retry is effectively never needed.
    for counter in 0u8..=255 {
        let scalar = Zeroizing::new(crypto::mac(
            root,
            &[b"HIDHOP/FIDO2/key/v1", rp, nonce, &[counter]],
        ));
        if let Ok(key) = SigningKey::from_slice(scalar.as_ref()) {
            return Ok(key);
        }
    }
    Err(OTHER)
}

/// A credential ID: policy flags, a zero byte, the nonce, and a MAC under
/// the active slot's root. Byte 1 once named the slot; it is always 0, so an
/// ID tells a site nothing about which slot made it (every ID issued before
/// key slots was slot 0's, with byte 1 = 0, and keeps verifying).
fn make_handle(root: &[u8; 32], flags: u8, rp: &[u8; 32], nonce: &[u8; 32]) -> [u8; HANDLE_LEN] {
    let mut id = [0u8; HANDLE_LEN];
    id[0] = flags;
    id[2..34].copy_from_slice(nonce);
    let tag = crypto::mac(root, &[b"HIDHOP/FIDO2/handle/v1", rp, &id[..34]]);
    id[34..].copy_from_slice(&tag[..16]);
    id
}

/// The policy byte of a credential ID issued under this root for this RP.
fn handle_flags(root: &[u8; 32], rp: &[u8; 32], id: &[u8]) -> Option<u8> {
    if id.len() != HANDLE_LEN || id[1] != 0 || id[0] & !0x07 != 0 || id[0] & 3 == 0 {
        return None;
    }
    let tag = crypto::mac(root, &[b"HIDHOP/FIDO2/handle/v1", rp, &id[..34]]);
    if crypto::same(&tag[..16], &id[34..]) {
        Some(id[0])
    } else {
        None
    }
}

/// Per-credential hmac-secret key, derived so nothing extra is stored.
fn cred_random(root: &[u8; 32], rp: &[u8; 32], id: &[u8], uv: bool) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(crypto::mac(
        root,
        &[
            b"HIDHOP/FIDO2/hmac-secret/v1",
            rp,
            &id[..34],
            &[u8::from(uv)],
        ],
    ))
}

fn public_of(key: &SigningKey) -> [u8; 64] {
    let point = key.verifying_key().to_encoded_point(false);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(point.x().unwrap());
    out[32..].copy_from_slice(point.y().unwrap());
    out
}

#[derive(Clone, Copy)]
struct Slot {
    used: bool,
    seq: u32,
    rp: [u8; 32],
}
const FREE: Slot = Slot {
    used: false,
    seq: 0,
    rp: [0; 32],
};

struct Pin {
    set: bool,
    hash: [u8; 16],
    retries: u8,
    min_len: u8,
}

impl Pin {
    const fn none() -> Self {
        Self {
            set: false,
            hash: [0; 16],
            retries: PIN_RETRIES,
            min_len: MIN_PIN_LENGTH,
        }
    }
}

struct Token {
    key: [u8; 32],
    in_use: bool,
    used: bool,
    uv: bool,
    permissions: u8,
    rp: Option<[u8; 32]>,
    started: u32,
    /// Granted by an approval on the phone (otherwise by the PIN).
    via_phone: bool,
}

impl Token {
    const fn none() -> Self {
        Self {
            key: [0; 32],
            in_use: false,
            used: false,
            uv: false,
            permissions: 0,
            rp: None,
            started: 0,
            via_phone: false,
        }
    }
    fn stop(&mut self) {
        let key = self.key;
        *self = Self::none();
        self.key = key;
    }
}

/// authenticatorGetNextAssertion state.
struct Next {
    count: u8,
    pos: u8,
    list: [u8; CAPACITY],
    client_hash: [u8; 32],
    rp_hash: [u8; 32],
    up: bool,
    uv: bool,
    started: u32,
    hmac: crypto::Shared,
    salts: [u8; 64],
    salt_len: u8,
    /// The sign-in's record, if it was an act; further assertions are
    /// counted on it. None: a sign-in without an act, whose further
    /// assertions go to the burst like any silent signature.
    seq: Option<u32>,
    /// A PIN/UV token authorised the sign-in.
    token: bool,
}

impl Next {
    const fn none() -> Self {
        Self {
            count: 0,
            pos: 0,
            list: [0; CAPACITY],
            client_hash: [0; 32],
            rp_hash: [0; 32],
            up: false,
            uv: false,
            started: 0,
            hmac: crypto::Shared::empty(),
            salts: [0; 64],
            salt_len: 0,
            seq: None,
            token: false,
        }
    }
    fn clear(&mut self) {
        self.count = 0;
        self.pos = 0;
        self.seq = None;
        self.token = false;
        self.hmac.clear();
        self.salts.zeroize();
        self.salt_len = 0;
    }
}

const LIST_NONE: u8 = 0;
const LIST_RPS: u8 = 1;
const LIST_CREDS: u8 = 2;

/// Credential-management enumeration state.
struct Listing {
    kind: u8,
    list: [u8; CAPACITY],
    count: u8,
    pos: u8,
}

/// All authenticator state. RAM-only fields reset at power-up; persistent
/// state lives in the [`Store`] and is cached here after the first read.
pub struct Authenticator {
    roots: [[u8; 32]; SLOTS],
    occupied: u8,
    active: u8,
    /// Slots whose erase is recorded and not finished (the table's
    /// `erasing`); kept so the next table write carries them on.
    erasing: u8,
    /// The slot table or a root could not be used at power-up, or a reset
    /// failed part way: FIDO2 makes and signs nothing until
    /// authenticatorReset or the next power-up (`occupied` is then 0).
    closed: bool,
    ready: bool,
    agreement: [u8; 32],
    agreement_public: [u8; 64],
    token: Token,
    pin_fails: u8,
    uv_retries: u8,
    pin: Pin,
    pin_loaded: bool,
    index: [Slot; CAPACITY],
    index_loaded: bool,
    next: Next,
    listing: Listing,
    reset_armed: bool,
    prompt: [u8; 64],
    prompt_len: u8,
    /// RP ID hash of the request being dispatched, captured by the make/get
    /// handlers so `process()` can log an error outcome. Zeroed at the
    /// start of each such request so a malformed one logs no site.
    audit_rp: [u8; 32],
    /// The current request was logged (as an act or a request without one).
    logged: bool,
    /// The log refused the current request, or could not record it.
    log_stopped: bool,
    /// Milliseconds a NEED_WAIT park asks for.
    wait_ms: u16,
    /// Last assertion signed with user presence (opens a signing session).
    last_up: session::LastUp,
    session: session::Session,
    /// Checks every draw for a session, across sessions, for as long as
    /// the stick runs (see `session::DrawCheck`).
    draws: session::DrawCheck,
    /// Set only while `process_phone` runs.
    phone_request: bool,
    /// The USB request parked for evidence or held by the log, for
    /// [`Authenticator::ended`].
    parked: Option<Parked>,
}

/// What `ended` needs of a parked request.
#[derive(Clone, Copy)]
struct Parked {
    command: u8,
    /// SHA-256 of the RP ID (registration and sign-in), else zero.
    rp: [u8; 32],
    uv: Option<bool>,
}

/// The transport's status for a request it cancelled.
const KEEPALIVE_CANCEL: u8 = 0x2d;

impl Default for Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl Authenticator {
    pub const fn new() -> Self {
        Self {
            roots: [[0; 32]; SLOTS],
            occupied: 0,
            active: 0,
            erasing: 0,
            closed: true,
            ready: false,
            agreement: [0; 32],
            agreement_public: [0; 64],
            token: Token::none(),
            pin_fails: 0,
            uv_retries: UV_RETRIES,
            pin: Pin::none(),
            pin_loaded: false,
            index: [FREE; CAPACITY],
            index_loaded: false,
            next: Next::none(),
            listing: Listing {
                kind: LIST_NONE,
                list: [0; CAPACITY],
                count: 0,
                pos: 0,
            },
            reset_armed: false,
            prompt: [0; 64],
            prompt_len: 0,
            last_up: session::LastUp::none(),
            session: session::Session::new(),
            draws: session::DrawCheck::new(),
            phone_request: false,
            audit_rp: [0; 32],
            logged: false,
            log_stopped: false,
            wait_ms: 0,
            parked: None,
        }
    }

    /// Installs key slots (copied), bypassing the store: for host tests of
    /// the credential logic only. The firmware loads its roots with
    /// [`Authenticator::boot`]. Fails if `active` is out of range.
    #[doc(hidden)]
    pub fn set_keys(&mut self, roots: &[[u8; 32]; SLOTS], occupied: u8, active: u8) -> bool {
        if active as usize >= SLOTS {
            return false;
        }
        self.roots = *roots;
        self.occupied = occupied;
        self.active = active;
        self.erasing = 0;
        self.closed = occupied & (1 << active) == 0;
        self.next.clear();
        self.listing.kind = LIST_NONE;
        true
    }

    /// The occupied slots and the active one; (0, 0xff) while closed.
    pub fn slots(&self) -> (u8, u8) {
        if self.closed {
            (0, 0xff)
        } else {
            (self.occupied, self.active)
        }
    }

    /// The key store could not be used: FIDO2 makes and signs nothing.
    pub fn storage_error(&self) -> bool {
        self.closed
    }

    /// RP ID of the request currently waiting for built-in user verification,
    /// for the approval prompt (truncated to 64 bytes; empty for token requests
    /// without an RP).
    pub fn uv_prompt(&self) -> &[u8] {
        &self.prompt[..self.prompt_len as usize]
    }

    /// Returns a CTAP status byte plus CBOR in `out`. Output never contains
    /// roots or private scalars. `touched` MUST be fresh physical presence
    /// bound to this exact request; `uv` is the built-in verification result
    /// for this request (None if not attempted).
    pub fn process<P: Platform, S: Store>(
        &mut self,
        platform: &mut P,
        store: &mut S,
        input: &[u8],
        touched: bool,
        uv: Option<bool>,
        out: &mut [u8],
    ) -> usize {
        if out.is_empty() {
            return 0;
        }
        out.fill(0);
        if input.is_empty() || input.len() > MAX_MESSAGE {
            out[0] = INVALID_LENGTH;
            return 1;
        }
        let command = input[0];
        let mut e = Encoder::new(Cursor::new(&mut out[1..]));
        let ev = Evidence { touched, uv };
        self.logged = false;
        self.log_stopped = false;
        self.wait_ms = 0;
        // A request the log stops does not count as the token's first use
        // (which would lift the token's 30-second limit for a first use).
        let token_used = self.token.used;
        let mut status;
        let mut n = match self.dispatch(platform, store, input, ev, &mut e) {
            Ok(()) => {
                status = OK;
                1 + e.writer().position()
            }
            Err(code) => {
                status = code;
                1
            }
        };
        // A registration or sign-in that ended in an error the handler did
        // not log: with a press or a phone answer it is an act (a record);
        // without, a request for the burst, which may also hold or refuse
        // it. Parked requests are logged on their last pass.
        if matches!(command, 0x01 | 0x02) && !is_park_status(status) && !self.logged {
            debug_assert!(
                status != OK,
                "a successful request is logged by its handler"
            );
            let rp = self.audit_rp;
            let named = rp != [0u8; 32];
            // The answer never depends on the request when the log cannot be
            // written: a site with a passkey and one without both get OTHER.
            if touched || uv.is_some() {
                let act = self.act(command, status, ev, false, 0, &rp);
                match platform.log_act(&act) {
                    Some(logged) if logged.session_ended => self.session.close(),
                    Some(_) => {}
                    None => {
                        self.log_stopped = true;
                        status = OTHER;
                    }
                }
            } else {
                let kind = match (command, status) {
                    (0x01, _) => log::KIND_REGISTER,
                    (_, NO_CREDENTIALS) => log::KIND_NO_CREDS,
                    _ => log::KIND_SIGN_IN,
                };
                let request = LogRequest {
                    kind,
                    result: status,
                    rp_id_hash: if named { Some(rp) } else { None },
                    token: false,
                    signed: 0,
                    ended: false,
                };
                match platform.log_request(&request) {
                    LogDecision::Go => {}
                    LogDecision::Failed => {
                        self.log_stopped = true;
                        status = OTHER;
                    }
                    LogDecision::Refused => {
                        self.log_stopped = true;
                        status = OPERATION_DENIED;
                    }
                    LogDecision::Wait(ms) => {
                        self.wait_ms = ms;
                        status = NEED_WAIT;
                    }
                }
            }
        }
        if self.log_stopped && self.token.in_use {
            self.token.used = token_used;
        }
        if !self.phone_request {
            self.parked = is_park_status(status).then_some(Parked {
                command,
                rp: if matches!(command, 0x01 | 0x02) {
                    self.audit_rp
                } else {
                    [0; 32]
                },
                uv,
            });
        }
        if status != OK {
            out.fill(0);
            out[0] = status;
            n = 1;
            if status == NEED_WAIT && out.len() >= 3 {
                out[1..3].copy_from_slice(&self.wait_ms.to_le_bytes());
                n = 3;
            }
        }
        n
    }

    /// The transport ended the parked request without a final answer: it
    /// timed out (USER_ACTION_TIMEOUT) or was cancelled (KEEPALIVE_CANCEL).
    /// Call before that answer is sent. A phone approval that never got its
    /// press was an act, so a registration or sign-in it approved is
    /// recorded with the timeout or cancel as its result; anything else
    /// counts in the burst (section 3.6 of the log's design). Best effort:
    /// the answer is the same either way.
    pub fn ended<P: Platform>(&mut self, platform: &mut P, status: u8) {
        let Some(parked) = self.parked.take() else {
            return;
        };
        if parked.uv == Some(true) && matches!(parked.command, 0x01 | 0x02) {
            let ev = Evidence {
                touched: false,
                uv: parked.uv,
            };
            let act = self.act(parked.command, status, ev, false, 0, &parked.rp);
            if let Some(logged) = platform.log_act(&act) {
                if logged.session_ended {
                    self.session.close();
                }
            }
            return;
        }
        let request = LogRequest {
            kind: if status == KEEPALIVE_CANCEL {
                log::KIND_CANCELLED
            } else {
                log::KIND_TIMED_OUT
            },
            result: status,
            rp_id_hash: (parked.rp != [0; 32]).then_some(parked.rp),
            token: false,
            signed: 0,
            ended: true,
        };
        let _ = platform.log_request(&request);
    }

    /// The record of an act in this request. `token`: a PIN/UV token
    /// authorised it (`self.token` says how the token was granted).
    fn act(
        &self,
        op: u8,
        result: u8,
        ev: Evidence,
        token: bool,
        signed: u8,
        rp: &[u8; 32],
    ) -> LogAct {
        let slot = if !self.closed
            && (self.active as usize) < SLOTS
            && self.occupied & (1u8 << self.active) != 0
        {
            self.active
        } else {
            0xff
        };
        let mut flags = 0u8;
        if ev.touched {
            flags |= log::SIGNED_UP;
        }
        if ev.uv == Some(true) {
            flags |= log::SIGNED_UV;
        }
        let auth = if ev.uv.is_some() {
            log::AUTH_PHONE
        } else if token && self.token.via_phone {
            log::AUTH_PHONE_TOKEN
        } else if token {
            log::AUTH_PIN_TOKEN
        } else if ev.touched {
            log::AUTH_PRESS
        } else {
            log::AUTH_NONE
        };
        LogAct {
            op,
            result,
            slot,
            flags,
            auth,
            signed,
            rp_id_hash: *rp,
        }
    }

    /// Writes the record of an act before it takes effect (rule 3 of the
    /// log's design). Err(OTHER) if it could not be written.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn log_act<P: Platform>(
        &mut self,
        p: &mut P,
        op: u8,
        ev: Evidence,
        token: bool,
        signed: u8,
        rp: &[u8; 32],
    ) -> Result<u32, u8> {
        self.logged = true;
        let act = self.act(op, OK, ev, token, signed, rp);
        let Some(logged) = p.log_act(&act) else {
            self.log_stopped = true;
            return Err(OTHER);
        };
        if logged.session_ended {
            self.session.close();
        }
        Ok(logged.seq)
    }

    /// A request without an act, before it writes, signs or answers.
    pub(crate) fn log_request<P: Platform>(
        &mut self,
        p: &mut P,
        kind: u8,
        rp: Option<&[u8; 32]>,
        token: bool,
        signed: u8,
    ) -> Result<(), u8> {
        self.logged = true;
        let request = LogRequest {
            kind,
            result: OK,
            rp_id_hash: rp.copied(),
            token,
            signed,
            ended: false,
        };
        match p.log_request(&request) {
            LogDecision::Go => Ok(()),
            LogDecision::Wait(ms) => {
                self.wait_ms = ms;
                Err(NEED_WAIT)
            }
            LogDecision::Refused => {
                self.log_stopped = true;
                Err(OPERATION_DENIED)
            }
            LogDecision::Failed => {
                self.log_stopped = true;
                Err(OTHER)
            }
        }
    }

    /// The paired phone's path into the authenticator, over the Bluetooth
    /// command link. It may only manage the PIN: read the retry counter, get
    /// the key-agreement key, set a first PIN, or change it (which needs the
    /// current PIN and counts wrong attempts like any client). It can never
    /// register, sign, obtain a PIN token, manage credentials or reset; those
    /// stay with the USB host and the physical button. No presence or UV
    /// evidence is ever applied to a phone request.
    pub fn process_phone<P: Platform, S: Store>(
        &mut self,
        platform: &mut P,
        store: &mut S,
        input: &[u8],
        touched: bool,
        out: &mut [u8],
    ) -> usize {
        if out.is_empty() {
            return 0;
        }
        let allowed = input.len() > 1
            && input[0] == 0x06
            && matches!(pin::subcommand(&input[1..]), Some(0x01..=0x04));
        if !allowed {
            out.fill(0);
            out[0] = OPERATION_DENIED;
            return 1;
        }
        // Run it without touching the USB host's multi-step state
        // (getNextAssertion, credential listing, armed reset): a phone request
        // landing between two USB requests must not break the USB sequence.
        // Setting or changing the PIN waits for a press on the stick, as it
        // does over USB: the phone's unlocked session alone is not an act.
        self.phone_request = true;
        let n = self.process(platform, store, input, touched, None, out);
        self.phone_request = false;
        n
    }

    /// Continuous request signing (see `session.rs` and
    /// docs/continuous-signing-design.md). `out` must hold at least 128 bytes.
    pub fn process_session<P: Platform>(
        &mut self,
        platform: &mut P,
        input: &[u8],
        out: &mut [u8],
    ) -> usize {
        if out.len() < 128 {
            return 0;
        }
        out.fill(0);
        self.session_tick(platform);
        let now = platform.now_ms();
        let Some((&op, body)) = input.split_first() else {
            out[0] = session::ERR_INVALID;
            return 1;
        };
        match op {
            0x01 => {
                // PREPARE needs no handle: whoever holds the port may start
                // over. It ends an open session first (wiping its key and
                // handle), and the new one opens only with a fresh sign-in
                // and a press.
                self.end_session(platform, SessionEnd::Replaced);
                let draws = &mut self.draws;
                let mut random =
                    |b: &mut [u8]| draws.draw(&mut |o: &mut [u8]| platform.random(o), b);
                self.session.prepare(&mut random, out)
            }
            0x02 => {
                let draws = &mut self.draws;
                let mut random =
                    |b: &mut [u8]| draws.draw(&mut |o: &mut [u8]| platform.random(o), b);
                let n = self
                    .session
                    .activate(body, &mut self.last_up, now, &mut random, out);
                if out[0] == session::OK {
                    // The open record goes on flash before the session can
                    // sign anything; without it the session is cleared. The
                    // record holds the origin, never the handle.
                    let act = LogAct {
                        op: log::OP_SESSION,
                        result: OK,
                        slot: 0xff,
                        flags: log::SIGNED_UP,
                        auth: log::AUTH_PRESS,
                        signed: 0,
                        rp_id_hash: crypto::sha256(self.session.origin()),
                    };
                    if platform.log_session_open(&act).is_none() {
                        self.session.close();
                        out.fill(0);
                        out[0] = session::ERR_LOG;
                        return 1;
                    }
                }
                n
            }
            0x03..=0x08 => match self.session.after_handle(body) {
                Ok(rest) => self.session_op(platform, op, rest, now, out),
                Err(refused) => {
                    // The same answer whether or not a session is open, so a
                    // later holder of the port learns nothing. A message
                    // without the handle while one is open comes from
                    // someone other than its opener: the session ends.
                    if refused == session::Refused::WrongHandle {
                        self.end_session(platform, SessionEnd::WrongHandle);
                    }
                    out[0] = session::ERR_NO_SESSION;
                    1
                }
            },
            _ => {
                out[0] = session::ERR_INVALID;
                1
            }
        }
    }

    /// BEGIN to SIGN for the open session, `body` after its handle.
    fn session_op<P: Platform>(
        &mut self,
        platform: &mut P,
        op: u8,
        body: &[u8],
        now: u32,
        out: &mut [u8],
    ) -> usize {
        match op {
            0x03 => self.session.begin(body, now, out),
            0x04 => self.session.data(body, now, out),
            0x05 | 0x08 => {
                // The log counts each signature before it is made, so a
                // request the session then refuses is counted too. It writes
                // the count to flash before signatures 1, 2, 4, 8, ..., at
                // least once a minute while they keep coming, and at the
                // close. A power cut loses only the counts since the last
                // write, so the record never shows half or fewer of the
                // signatures made.
                if self.session.is_active(now) && !platform.log_session_sign() {
                    out[0] = session::ERR_LOG;
                    return 1;
                }
                let draws = &mut self.draws;
                let mut random =
                    |b: &mut [u8]| draws.draw(&mut |o: &mut [u8]| platform.random(o), b);
                let n = if op == 0x05 {
                    self.session.finish(now, &mut random, out)
                } else {
                    self.session.sign(body, now, &mut random, out)
                };
                if self.session.generator_repeated() || self.draws.failed() {
                    // The reply already says "random" and holds no signature.
                    self.end_session(platform, SessionEnd::Random);
                }
                n
            }
            0x06 => {
                self.end_session(platform, SessionEnd::Closed);
                out[0] = session::OK;
                1
            }
            _ => self.session.info(now, out),
        }
    }

    /// Housekeeping, called often (the firmware does it every ~20 ms): closes
    /// an expired session and forgets a presence assertion older than the
    /// activation window. Uptime wraps every ~49.7 days, so doing this
    /// promptly is what keeps an old session or assertion from looking fresh
    /// again after a wrap.
    pub fn session_tick<P: Platform>(&mut self, platform: &mut P) {
        let now = platform.now_ms();
        if self.session.expired(now) {
            self.end_session(platform, SessionEnd::Expired);
        }
        if self.last_up.valid && now.wrapping_sub(self.last_up.at_ms) > session::ACTIVATE_WINDOW_MS
        {
            self.last_up = session::LastUp::none();
        }
    }

    /// The owner pressed the button with no request waiting: end any session.
    pub fn close_session_by_user<P: Platform>(&mut self, platform: &mut P) {
        self.end_session(platform, SessionEnd::Button);
    }

    /// The transport the session came over went away: the serial port's
    /// host dropped DTR or set a new line coding (reopened the port), or the
    /// USB bus was reset, disconnected or suspended. Whoever speaks next is
    /// not known to be the page that opened the session, so the session ends
    /// (its pool, key and handle wiped), and a pending presence record cannot
    /// open one for them either.
    pub fn close_session_on_disconnect<P: Platform>(&mut self, platform: &mut P) {
        self.end_session(platform, SessionEnd::Transport);
        self.last_up = session::LastUp::none();
    }

    /// Precompute one signature half for the open session (see
    /// `session::PRESIG_POOL`). Expensive; call only when idle. Returns true
    /// if it did work (call again later to keep filling).
    pub fn session_precompute<P: Platform>(&mut self, platform: &mut P) -> bool {
        let now = platform.now_ms();
        let draws = &mut self.draws;
        let mut random = |b: &mut [u8]| draws.draw(&mut |o: &mut [u8]| platform.random(o), b);
        let worked = self.session.precompute(&mut random, now);
        // A failed draw check leaves the session open with nothing drawn:
        // end it here (the pool, key and handle are wiped).
        if self.session.generator_repeated() || (self.draws.failed() && self.session.is_active(now))
        {
            self.end_session(platform, SessionEnd::Random);
        }
        worked
    }

    /// Signature halves ready in the pool (diagnostics/tests).
    pub fn session_pool_len(&self) -> usize {
        self.session.pool_len()
    }

    /// True while a signing session is open (for the LED).
    pub fn session_active(&self, now_ms: u32) -> bool {
        self.session.is_active(now_ms)
    }

    /// Ends the session, if one was prepared or open, updating its record
    /// (count and how it ended). Every way a session ends comes here or to
    /// `Session::close`, which wipes the key, the handle and the pool.
    fn end_session<P: Platform>(&mut self, platform: &mut P, why: SessionEnd) {
        let was_active = self.session.is_active(platform.now_ms());
        let had = !self.session.origin().is_empty();
        if had {
            // Only two states describe a session that ended while open:
            // expired, and closed for every other reason. The iPhone app
            // shows the states it knows (1 to 5) and nothing for any other
            // value, so a state of its own for a transport end, a wrong
            // handle or a repeated r would hide how the session ended until
            // the app learns it.
            let state = if was_active && why != SessionEnd::Expired {
                log::SESSION_CLOSED
            } else {
                log::SESSION_EXPIRED
            };
            platform.log_session_close(state);
        }
        self.session.close();
    }

    fn dispatch<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        input: &[u8],
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let command = input[0];
        let body = &input[1..];
        // Stateful commands only continue directly after their own command.
        // A phone request (PIN management only) is not part of the USB
        // host's sequence, so it leaves that state alone.
        if !self.phone_request {
            if command != 0x07 {
                self.reset_armed = false;
            }
            if command != 0x08 && command != 0x04 {
                self.next.clear();
            }
            if command != 0x0a && command != 0x41 && command != 0x04 {
                self.listing.kind = LIST_NONE;
            }
        }
        match command {
            0x01 => self.make_credential(p, s, body, ev, e),
            0x02 => self.get_assertion(p, s, body, ev, e),
            0x04 if body.is_empty() => self.info(p, s, e),
            0x04 => Err(INVALID_LENGTH),
            0x06 => self.client_pin(p, s, body, ev, e),
            0x07 => self.reset(p, s, body, ev),
            0x08 if body.is_empty() => self.next_assertion(p, s, e),
            0x08 => Err(INVALID_LENGTH),
            0x0a | 0x41 => self.credential_management(p, s, body, ev, e),
            0x0b if !body.is_empty() => Err(INVALID_LENGTH),
            0x0b if ev.touched => Ok(()),
            0x0b => Err(NEED_TOUCH),
            _ => Err(INVALID_COMMAND),
        }
    }

    fn root(&self) -> Result<&[u8; 32], u8> {
        if self.closed || self.active as usize >= SLOTS || self.occupied & (1 << self.active) == 0 {
            return Err(NO_CREDENTIALS);
        }
        Ok(&self.roots[self.active as usize])
    }

    fn set_prompt(&mut self, rp: &str) {
        let bytes = store::truncate(rp, self.prompt.len());
        self.prompt.fill(0);
        self.prompt[..bytes.len()].copy_from_slice(bytes);
        self.prompt_len = bytes.len() as u8;
    }

    /// Key agreement key and token for this power cycle, created on first use.
    fn ensure_ready<P: Platform>(&mut self, p: &mut P) -> Result<(), u8> {
        if !self.ready {
            self.regenerate(p)?;
            if !p.random(&mut self.token.key) {
                return Err(OTHER);
            }
            self.ready = true;
        }
        Ok(())
    }

    fn regenerate<P: Platform>(&mut self, p: &mut P) -> Result<(), u8> {
        for _ in 0..8 {
            if !p.random(&mut self.agreement) {
                self.agreement.zeroize();
                return Err(OTHER);
            }
            if let Some(public) = crypto::public_key(&self.agreement) {
                self.agreement_public = public;
                return Ok(());
            }
        }
        Err(OTHER)
    }

    fn load_pin<S: Store>(&mut self, s: &mut S) -> Result<(), u8> {
        if self.pin_loaded {
            return Ok(());
        }
        let mut buf = Zeroizing::new([0u8; store::PIN_LEN]);
        match s.read(PIN_KEY, buf.as_mut()) {
            Err(_) => return Err(OTHER),
            Ok(None) => self.pin = Pin::none(),
            Ok(Some(len)) if len == store::PIN_LEN && buf[0] == 1 => {
                self.pin.set = true;
                self.pin.retries = buf[1].min(PIN_RETRIES);
                self.pin.min_len = buf[2].max(MIN_PIN_LENGTH);
                self.pin.hash.copy_from_slice(&buf[4..20]);
            }
            // A corrupt PIN record must not read as "no PIN": treat it as blocked.
            Ok(Some(_)) => {
                self.pin = Pin::none();
                self.pin.set = true;
                self.pin.retries = 0;
            }
        }
        self.pin_loaded = true;
        Ok(())
    }

    fn save_pin<S: Store>(&mut self, s: &mut S) -> Result<(), u8> {
        self.write_pin(s, self.pin.retries)
    }

    /// The PIN record with `retries` as the stored counter.
    fn write_pin<S: Store>(&mut self, s: &mut S, retries: u8) -> Result<(), u8> {
        let mut buf = Zeroizing::new([0u8; store::PIN_LEN]);
        buf[0] = 1;
        buf[1] = retries;
        buf[2] = self.pin.min_len;
        buf[4..20].copy_from_slice(&self.pin.hash);
        s.write(PIN_KEY, buf.as_ref()).map_err(|_| OTHER)
    }

    fn load_index<S: Store>(&mut self, s: &mut S) -> Result<(), u8> {
        if self.index_loaded {
            return Ok(());
        }
        for i in 0..CAPACITY {
            self.index[i] = FREE;
            if let Some(r) = read_record(s, i)? {
                self.index[i] = Slot {
                    used: true,
                    seq: r.seq(),
                    rp: *r.rp_hash(),
                };
            }
        }
        self.index_loaded = true;
        Ok(())
    }

    fn resident_count(&self) -> usize {
        self.index.iter().filter(|slot| slot.used).count()
    }

    /// The stored record at `i` if it is a live credential of the active
    /// slot: its slot field names that slot and its handle verifies under
    /// that slot's root.
    fn live_record<S: Store>(&self, s: &mut S, i: usize) -> Result<Option<store::Record>, u8> {
        if !self.index[i].used {
            return Ok(None);
        }
        let root = match self.root() {
            Ok(root) => root,
            Err(_) => return Ok(None),
        };
        Ok(read_record(s, i)?.filter(|r| {
            r.key_slot() == self.active
                && handle_flags(root, r.rp_hash(), r.id()).is_some_and(|f| f & FLAG_RK != 0)
        }))
    }

    /// Index of the live record holding credential `id`.
    fn find_record<S: Store>(
        &self,
        s: &mut S,
        id: &[u8],
    ) -> Result<Option<(usize, store::Record)>, u8> {
        for i in 0..CAPACITY {
            if let Some(r) = self.live_record(s, i)? {
                if r.id()[..] == *id {
                    return Ok(Some((i, r)));
                }
            }
        }
        Ok(None)
    }

    fn info<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        self.load_pin(s)?;
        self.load_index(s)?;
        let uv = p.uv_available();
        // No remaining-discoverable-credentials count (0x14, optional in
        // CTAP 2.1): the passkey store is shared by every key slot, so any
        // figure would show a computer how much the other slots hold.
        w!(e.map(if uv { 13 } else { 12 }))?;
        w!(e.u8(1)
            .and_then(|e| e.array(2)?.str("FIDO_2_0")?.str("FIDO_2_1"))
            .and_then(|e| e.u8(2)?.array(2)?.str("credProtect")?.str("hmac-secret"))
            .and_then(|e| e.u8(3)?.bytes(&p.aaguid())))?;
        w!(e.u8(4)?.map(if uv { 8 } else { 7 }))?;
        w!(e.str("rk")?.bool(true)?.str("up")?.bool(true))?;
        if uv {
            w!(e.str("uv")?.bool(true))?;
        }
        w!(e.str("credMgmt")
            .and_then(|e| e.bool(true)?.str("clientPin")?.bool(self.pin.set))
            .and_then(|e| e.str("pinUvAuthToken")?.bool(true))
            .and_then(|e| e.str("makeCredUvNotRqd")?.bool(true))
            .and_then(|e| e.str("credentialMgmtPreview")?.bool(true)))?;
        w!(e.u8(5)
            .and_then(|e| e.u32(MAX_MESSAGE as u32)?.u8(6)?.array(2)?.u8(2)?.u8(1))
            .and_then(|e| e.u8(7)?.u8(MAX_CREDENTIALS_IN_LIST))
            .and_then(|e| e.u8(8)?.u8(HANDLE_LEN as u8))
            .and_then(|e| e.u8(9)?.array(1)?.str("usb"))
            .and_then(|e| e.u8(10)?.array(1)?.map(2)?.str("alg")?.i8(-7))
            .and_then(|e| e.str("type")?.str("public-key"))
            .and_then(|e| e.u8(13)?.u8(self.pin.min_len))
            .and_then(|e| e.u8(14)?.u32(FIRMWARE_VERSION)))?;
        if uv {
            w!(e.u8(0x11)?.u8(1))?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Evidence {
    touched: bool,
    uv: Option<bool>,
}

pub(crate) fn read_record<S: Store>(s: &mut S, i: usize) -> Result<Option<store::Record>, u8> {
    let mut r = store::Record::empty();
    match s.read(RECORD_KEY + i as u16, &mut r.bytes) {
        Err(_) => Err(OTHER),
        Ok(Some(len)) => Ok(r.checked(len)),
        Ok(None) => Ok(None),
    }
}

fn check_protocol(protocol: Option<u32>) -> Result<u8, u8> {
    match protocol {
        None => Err(MISSING_PARAMETER),
        Some(v @ (1 | 2)) => Ok(v as u8),
        Some(_) => Err(INVALID_PARAMETER),
    }
}
