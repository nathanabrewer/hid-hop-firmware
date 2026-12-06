// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Continuous request signing: a session key, opened by a FIDO2 sign-in.
//!
//! See docs/continuous-signing-design.md. A page asks the dongle for a fresh
//! P-256 session key (PREPARE), runs a WebAuthn assertion whose challenge
//! commits to that key, then hands the dongle the client data it just signed
//! (ACTIVATE). The dongle checks that this client data is exactly what it
//! signed, with user presence, moments ago, and that the challenge names this
//! session key and the server's time. Only then does it sign requests: for
//! each one it issues its own nonce (a counter) and `created` time (BEGIN),
//! and signs an RFC 9421 signature base only if it is well formed (see
//! `check_base`), its `@target-uri` is on the session's origin, and its
//! `@signature-params` carry those exact values (DATA, FINISH, SIGN). The
//! session key exists only in RAM.
//!
//! ACTIVATE gives the page and the stick a shared handle. The page sends a
//! secret of its own in the request and the stick answers with a random half
//! of its own; the handle is a hash of both (see `handle`). Every later
//! message for the session starts with it. Whatever holds the port after the
//! page (another program, another web page) sees at most the stick's half,
//! even if it reads ACTIVATE's answer, so it can do nothing with the session
//! but end it.
//!
//! Wire format v2 (request -> response), status byte first in every response:
//! - 0x01 PREPARE                        -> sid[8] pub[64]
//!   (sid is the first 8 bytes of SHA-256(pub), so a verifier can derive it;
//!   needs no handle, and ends any open session)
//! - 0x02 ACTIVATE nlen u8, server_nonce[nlen], ttl_s u32 LE,
//!   server_time_s u64 LE, page_secret[16], clientDataJSON
//!   -> expires_in_s u32 LE, stick_half[16], origin
//! - 0x03 BEGIN handle[16]               -> nonce u32 LE, created u64 LE, sid[8]
//! - 0x04 DATA handle[16], bytes (appends to the signature base)
//! - 0x05 FINISH handle[16]
//!   -> signature r||s [64], next nonce u32 LE, next created u64 LE
//! - 0x06 CLOSE handle[16]
//! - 0x07 INFO handle[16] -> active u8, expires_in_s u32 LE, signed u32 LE, origin
//! - 0x08 SIGN handle[16], base (the whole signature base)  -> as FINISH
//!
//! The challenge is SHA-256("hidhop-session-v2" || server_nonce || pub[64] ||
//! ttl_s u32 BE || server_time_s u64 BE) (see `challenge`). Every `created` is
//! server_time_s plus the stick's uptime since ACTIVATE. The handle is
//! SHA-256("hidhop-session-v2-handle" || page_secret || stick_half)[0..16].
//! A message for 0x03 to 0x08 without the session's handle gets 0x02 (no
//! session); if a session is open it also ends it.

use crate::crypto::sha256;
use p256::ecdsa::Signature;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::{Field, PrimeField};
use p256::{FieldBytes, ProjectivePoint, Scalar, SecretKey, U256};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Precomputed signature halves kept ready per session. ECDSA's expensive
/// step, R = k*G, doesn't depend on the message, so the dongle computes it
/// while idle and finishes a signature with a few field operations when a
/// request arrives. Each entry holds a fresh random k (as k^-1 and r); it is
/// used for exactly one signature, and the pool is emptied with the session.
/// Reusing a k would reveal the session key, hence the care.
pub const PRESIG_POOL: usize = 16;

/// One precomputed signature half. Deliberately neither `Copy` nor `Clone`,
/// so an entry is never duplicated implicitly: a second copy of a k takes
/// code that copies the scalars by name (as `take_presig` does once, to
/// leave nothing behind in the slot). Dropping one overwrites its two
/// scalars in place.
struct Presig {
    k_inv: Scalar,
    r: Scalar,
}

impl Drop for Presig {
    fn drop(&mut self) {
        self.k_inv.zeroize();
        self.r.zeroize();
    }
}

const NO_PRESIG: Option<Presig> = None;

pub const OK: u8 = 0x00;
pub const ERR_INVALID: u8 = 0x01;
pub const ERR_NO_SESSION: u8 = 0x02;
pub const ERR_NOT_AUTHORIZED: u8 = 0x03;
pub const ERR_EXPIRED: u8 = 0x04;
pub const ERR_PARAMS: u8 = 0x05;
pub const ERR_TOO_LONG: u8 = 0x06;
pub const ERR_CLOCK: u8 = 0x07;
pub const ERR_RANDOM: u8 = 0x08;
/// The sign-in log could not record the session or its count: nothing was
/// signed.
pub const ERR_LOG: u8 = 0x09;
/// The nonce and `created` waiting to be signed were issued more than
/// ISSUED_MAX_AGE_MS ago: nothing was signed; ask again with BEGIN.
pub const ERR_STALE: u8 = 0x0A;

/// Domain separation for the challenge a session-opening sign-in must carry.
pub const CHALLENGE_TAG: &[u8] = b"hidhop-session-v2";
/// Length of the session handle, of the page's secret in ACTIVATE and of
/// the stick's half in its answer.
pub const HANDLE_LEN: usize = 16;
pub const PAGE_SECRET_LEN: usize = 16;
/// Domain separation for the handle (see `handle`).
pub const HANDLE_TAG: &[u8] = b"hidhop-session-v2-handle";
/// Domain separation for the stick's half: a hash of a draw, never the draw
/// itself (see `activate`).
const STICK_HALF_TAG: &[u8] = b"hidhop-session-v2-stick";
/// How many of the last signatures' r values are remembered, besides the
/// pool, to catch a generator that repeats itself.
pub const RECENT_R: usize = 16;
/// The assertion must be at most this old when the session is activated.
pub const ACTIVATE_WINDOW_MS: u32 = 60_000;
/// Longest session the dongle allows, whatever the page asks for.
pub const MAX_TTL_S: u32 = 8 * 3600;
pub const MAX_BASE: usize = 1536;
pub const MAX_ORIGIN: usize = 96;
/// Issued values (nonce, `created`) are signed only this long after the
/// stick issued them, by its own uptime. FINISH pre-issues the next pair, so
/// without this a page could hold one for hours and get a signature whose
/// `created` is that old. It is also how far a signature's `created` can lag
/// the moment it was made, which bounds the error of a verifier's clock
/// check (docs/continuous-signing-design.md, section 4): kept short, at the
/// cost of a BEGIN round trip when a page has been quiet for longer.
pub const ISSUED_MAX_AGE_MS: u32 = 5_000;
/// Most components a signature base may cover.
pub const MAX_COMPONENTS: usize = 16;
/// The largest integer RFC 8941 allows (15 digits).
const SF_INT_MAX: u64 = 999_999_999_999_999;

/// The last assertion signed with user presence: what ACTIVATE checks against.
#[derive(Clone, Copy)]
pub(crate) struct LastUp {
    pub(crate) client_hash: [u8; 32],
    /// RP ID hash of the credential that signed it: the session's origin
    /// must belong to this RP.
    pub(crate) rp_hash: [u8; 32],
    pub(crate) at_ms: u32,
    pub(crate) valid: bool,
}

impl LastUp {
    pub(crate) const fn none() -> Self {
        Self {
            client_hash: [0; 32],
            rp_hash: [0; 32],
            at_ms: 0,
            valid: false,
        }
    }
}

/// A nonce and `created` the stick issued, and when (uptime).
#[derive(Clone, Copy)]
struct Issued {
    nonce: u32,
    created: u64,
    at_ms: u32,
}

/// Why a message for an open session was refused before it was read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// No session is open: nothing happens.
    NoSession,
    /// A session is open and the message does not start with its handle:
    /// whoever sent it is not the page that opened it. The owner ends it.
    WrongHandle,
}

/// How many draws the draw check remembers (see `DrawCheck`).
pub(crate) const DRAW_HISTORY: usize = 64;

/// A check on the generator where the session reads it. The owner (the
/// authenticator) passes every draw for a session key, the stick's half of
/// the handle and each k through it, and keeps it for as long as the stick
/// runs, across sessions. A draw whose bytes are all the same, or whose
/// first 16 bytes match any of the last DRAW_HISTORY draws, fails it; by
/// chance either happens with probability below 2^-57 per draw. A repeat
/// across sessions matters as much as one inside a session: a generator
/// cycling through a few values could make a second session's key or k out
/// of an earlier session's. After one failure nothing more is drawn for a
/// session until the stick restarts. It keeps an 8-byte hash of each draw's
/// first 16 bytes, not the bytes, so no copy of a key or a k stays here.
/// It is a tripwire for a broken generator or driver, not a statistical
/// test of the generator: that is the CryptoCell's CTR_DRBG behind
/// `sys_csrand_get`.
pub(crate) struct DrawCheck {
    prints: [[u8; 8]; DRAW_HISTORY],
    next: usize,
    filled: usize,
    failed: bool,
}

impl DrawCheck {
    pub(crate) const fn new() -> Self {
        Self {
            prints: [[0; 8]; DRAW_HISTORY],
            next: 0,
            filled: 0,
            failed: false,
        }
    }

    /// Fill `out` (at least 16 bytes) from `random`; false if the generator
    /// fails, or this check does (then `out` is cleared).
    pub(crate) fn draw(
        &mut self,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        out: &mut [u8],
    ) -> bool {
        if self.failed || out.len() < 16 || !random(out) {
            return false;
        }
        // Without early exits, so the time taken says nothing about the bytes.
        let stuck = out.iter().fold(0u8, |acc, b| acc | (b ^ out[0])) == 0;
        let mut print = [0u8; 8];
        print.copy_from_slice(&sha256(&out[..16])[..8]);
        let seen = self.prints[..self.filled]
            .iter()
            .fold(false, |acc, p| acc | crate::crypto::same(p, &print));
        self.prints[self.next] = print;
        self.next = (self.next + 1) % DRAW_HISTORY;
        self.filled = (self.filled + 1).min(DRAW_HISTORY);
        if stuck || seen {
            self.failed = true;
            out.zeroize();
            return false;
        }
        true
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
}

pub(crate) struct Session {
    key: [u8; 32],
    public: [u8; 64],
    sid: [u8; 8],
    /// Fixed at ACTIVATE from the page's secret and the stick's half (see
    /// `handle`), and required at the start of every later message.
    handle: [u8; HANDLE_LEN],
    prepared: bool,
    active: bool,
    expires_ms: u32,
    origin: [u8; MAX_ORIGIN],
    origin_len: usize,
    counter: u32,
    signed: u32,
    /// The session's clock: the server's Unix time `clock_unix_s`, which the
    /// sign-in's challenge commits to, at uptime `clock_at_ms` (ACTIVATE).
    /// Every `created` is this plus the stick's own uptime since, so the host
    /// cannot choose it; by waiting to ask for the signature it can only make
    /// it up to ISSUED_MAX_AGE_MS older than the signature.
    clock_unix_s: u64,
    clock_at_ms: u32,
    pending: Option<Issued>,
    base: [u8; MAX_BASE],
    base_len: usize,
    overflow: bool,
    pool: [Option<Presig>; PRESIG_POOL],
    /// The r values of the last RECENT_R signatures made, the oldest
    /// overwritten first (public: each is in its signature).
    recent_r: [Option<Scalar>; RECENT_R],
    recent_next: usize,
    /// The generator gave an r seen before, or the x of the session's own
    /// key: the owner ends the session.
    repeated: bool,
}

impl Session {
    pub(crate) const fn new() -> Self {
        Self {
            key: [0; 32],
            public: [0; 64],
            sid: [0; 8],
            handle: [0; HANDLE_LEN],
            prepared: false,
            active: false,
            expires_ms: 0,
            origin: [0; MAX_ORIGIN],
            origin_len: 0,
            counter: 0,
            signed: 0,
            clock_unix_s: 0,
            clock_at_ms: 0,
            pending: None,
            base: [0; MAX_BASE],
            base_len: 0,
            overflow: false,
            pool: [NO_PRESIG; PRESIG_POOL],
            recent_r: [None; RECENT_R],
            recent_next: 0,
            repeated: false,
        }
    }

    /// Every way a session ends comes here: the key, the handle, the base
    /// and the pool are overwritten before the session is reset.
    pub(crate) fn close(&mut self) {
        self.key.zeroize();
        self.handle.zeroize();
        self.base.zeroize();
        self.wipe_pool();
        *self = Self::new();
    }

    /// The body of a message for the open session (BEGIN to SIGN), after its
    /// handle. The handle is compared in constant time.
    pub(crate) fn after_handle<'a>(&self, body: &'a [u8]) -> Result<&'a [u8], Refused> {
        if !self.active {
            return Err(Refused::NoSession);
        }
        match body.split_at_checked(HANDLE_LEN) {
            Some((handle, rest)) if crate::crypto::same(handle, &self.handle) => Ok(rest),
            _ => Err(Refused::WrongHandle),
        }
    }

    /// True once the generator has repeated an r, or given the session
    /// key's own x as an r, in this session.
    pub(crate) fn generator_repeated(&self) -> bool {
        self.repeated
    }

    /// Empties the pool. Setting a slot to None drops its entry, and
    /// `Presig`'s Drop overwrites the scalars in place first.
    fn wipe_pool(&mut self) {
        for slot in self.pool.iter_mut() {
            *slot = None;
        }
    }

    /// True if `r` equals an r still in the pool or one of the last RECENT_R
    /// used, or the x of the session's own public key. Two equal r values
    /// mean the same k twice, which with two signatures gives away the
    /// session key; an r equal to the public key's x means k was the session
    /// key itself, which gives it away with one. Only a failing generator
    /// can cause either. Remembering the last RECENT_R also catches a
    /// generator cycling with a period of up to about RECENT_R draws among
    /// the k values, and the public key's x catches a cycle that began
    /// before the key was drawn and brings the key round as a k. The draw
    /// check (`DrawCheck`), run by the owner on every draw, catches repeats
    /// within the last DRAW_HISTORY draws, across sessions, before any is
    /// used.
    fn r_seen(&self, r: &Scalar) -> bool {
        let mut x = [0u8; 32];
        x.copy_from_slice(&self.public[..32]);
        let own_x = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(x));
        self.recent_r.iter().flatten().any(|seen| seen == r)
            || self.pool.iter().flatten().any(|p| p.r == *r)
            || *r == own_x
    }

    fn remember_r(&mut self, r: Scalar) {
        self.recent_r[self.recent_next] = Some(r);
        self.recent_next = (self.recent_next + 1) % RECENT_R;
    }

    /// The generator repeated itself: nothing it gave is trusted. The pool
    /// is emptied now; the owner sees `generator_repeated` and ends the
    /// session (wiping the key and handle), so nothing more is signed with a
    /// key from that generator.
    fn distrust_generator(&mut self) {
        self.wipe_pool();
        self.repeated = true;
    }

    /// Ready signature halves in the pool (for INFO and tests).
    pub(crate) fn pool_len(&self) -> usize {
        self.pool.iter().filter(|p| p.is_some()).count()
    }

    /// Add one precomputed signature half if a session is open and the pool
    /// isn't full. Returns true if it did work. Expensive (one scalar
    /// multiplication): the firmware calls it only when the worker is idle.
    pub(crate) fn precompute(
        &mut self,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        now: u32,
    ) -> bool {
        if !self.is_active(now) {
            return false;
        }
        let Some(slot) = self.pool.iter().position(|p| p.is_none()) else {
            return false;
        };
        match presign(random) {
            Some(p) if self.r_seen(&p.r) => {
                self.distrust_generator();
                false
            }
            Some(p) => {
                self.pool[slot] = Some(p);
                true
            }
            None => false,
        }
    }

    /// Take one precomputed half (each is used once), or compute one now.
    fn take_presig(&mut self, random: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Presig> {
        if let Some(slot) = self.pool.iter_mut().find(|p| p.is_some()) {
            // Moving the entry out with take() would leave its bytes in the
            // slot. So the two scalars are copied into a new entry (the only
            // copy), and setting the slot to None drops the old entry, which
            // overwrites it in place.
            let taken = slot.as_ref().map(|p| Presig {
                k_inv: p.k_inv,
                r: p.r,
            });
            *slot = None;
            return taken;
        }
        presign(random)
    }

    pub(crate) fn is_active(&self, now: u32) -> bool {
        self.active && remaining(self.expires_ms, now) > 0
    }

    /// True once an open session has run out. Uptime is a wrapping 32-bit
    /// counter, so the owner must observe this (and close) well within 2^31 ms
    /// of expiry; the firmware ticks every ~20 ms.
    pub(crate) fn expired(&self, now: u32) -> bool {
        self.active && remaining(self.expires_ms, now) == 0
    }

    pub(crate) fn origin(&self) -> &[u8] {
        &self.origin[..self.origin_len]
    }

    /// New session key; replaces any session (one at a time). The owner ends
    /// an open session first, which wipes its key and handle: nothing of the
    /// old session is reused or shown.
    pub(crate) fn prepare(
        &mut self,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        out: &mut [u8],
    ) -> usize {
        self.close();
        let mut scalar = [0u8; 32];
        for _ in 0..8 {
            if !random(&mut scalar) {
                break;
            }
            if let Some(public) = crate::crypto::public_key(&scalar) {
                // The id is derived from the key, so a verifier computes it
                // from the key the sign-in vouched for instead of taking the
                // page's word for it.
                self.sid.copy_from_slice(&sha256(&public)[..8]);
                self.key = scalar;
                self.public = public;
                self.prepared = true;
                scalar.zeroize();
                out[0] = OK;
                out[1..9].copy_from_slice(&self.sid);
                out[9..73].copy_from_slice(&self.public);
                return 73;
            }
        }
        scalar.zeroize();
        status(out, ERR_RANDOM)
    }

    /// ACTIVATE. The server's time comes from the page, but the challenge
    /// commits to it and the server checks the challenge against the time it
    /// stored, so a host that passes another time has a session no server
    /// trusts. It fixes the session's clock here, once.
    pub(crate) fn activate(
        &mut self,
        body: &[u8],
        last: &mut LastUp,
        now: u32,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        out: &mut [u8],
    ) -> usize {
        if !self.prepared || self.active {
            return status(out, ERR_NO_SESSION);
        }
        let Some((&nlen, rest)) = body.split_first() else {
            return status(out, ERR_INVALID);
        };
        let nlen = nlen as usize;
        if !(16..=64).contains(&nlen) || rest.len() < nlen + 12 + PAGE_SECRET_LEN {
            return status(out, ERR_INVALID);
        }
        let (server_nonce, rest) = rest.split_at(nlen);
        let (ttl, rest) = rest.split_at(4);
        let (server_time, rest) = rest.split_at(8);
        let (page_secret, client_data) = rest.split_at(PAGE_SECRET_LEN);
        // A secret of one repeated byte is a page that forgot to fill it
        // (zeros); refused before anything is spent.
        if page_secret
            .iter()
            .fold(0u8, |acc, b| acc | (b ^ page_secret[0]))
            == 0
        {
            return status(out, ERR_INVALID);
        }
        let ttl = u32::from_le_bytes([ttl[0], ttl[1], ttl[2], ttl[3]]);
        let mut t = [0u8; 8];
        t.copy_from_slice(server_time);
        let server_time = u64::from_le_bytes(t);
        // A time that no RFC 8941 integer can carry could never be signed.
        if !(1..=SF_INT_MAX).contains(&server_time) {
            return status(out, ERR_CLOCK);
        }

        // The client data must be what this dongle signed, with presence, just now.
        let fresh = last.valid && now.wrapping_sub(last.at_ms) <= ACTIVATE_WINDOW_MS;
        if !fresh || !crate::crypto::same(&sha256(client_data), &last.client_hash) {
            return status(out, ERR_NOT_AUTHORIZED);
        }
        let Some(cd) = ClientData::parse(client_data) else {
            return status(out, ERR_INVALID);
        };
        let mut decoded = [0u8; 32];
        let expected = challenge(server_nonce, &self.public, ttl, server_time);
        if cd.kind != b"webauthn.get"
            || base64url_decode(cd.challenge, &mut decoded) != Some(32)
            || !crate::crypto::same(&decoded, &expected)
            || cd.origin.is_empty()
            || cd.origin.len() > MAX_ORIGIN
            // Not from inside a cross-origin iframe.
            || cd.cross_origin
            || cd.top_origin
            // The origin must belong to the RP whose credential signed it, so
            // the session (and its log entry) can't claim another site.
            || !origin_belongs_to(cd.origin, &last.rp_hash)
        {
            return status(out, ERR_NOT_AUTHORIZED);
        }
        // One session per sign-in: the assertion is spent whatever follows.
        *last = LastUp::none();
        // The stick's half comes from the same generator as the session key.
        // If it fails, no session opens, and the prepared key goes too. The
        // half is a hash of the draw, not the draw: nothing the stick sends is
        // raw generator output, so a generator that came round to the same
        // output for a k would not have shown that k to the host.
        let mut draw = [0u8; 32];
        if !random(&mut draw) {
            self.close();
            return status(out, ERR_RANDOM);
        }
        let mut stick_half = [0u8; HANDLE_LEN];
        stick_half.copy_from_slice(
            &Sha256::new()
                .chain_update(STICK_HALF_TAG)
                .chain_update(draw)
                .finalize()[..HANDLE_LEN],
        );
        draw.zeroize();
        self.handle = handle(page_secret, &stick_half);
        let ttl = ttl.clamp(1, MAX_TTL_S);
        self.active = true;
        self.expires_ms = now.wrapping_add(ttl.saturating_mul(1000));
        self.origin[..cd.origin.len()].copy_from_slice(cd.origin);
        self.origin_len = cd.origin.len();
        self.clock_unix_s = server_time;
        self.clock_at_ms = now;
        out[0] = OK;
        out[1..5].copy_from_slice(&ttl.to_le_bytes());
        out[5..5 + HANDLE_LEN].copy_from_slice(&stick_half);
        let at = 5 + HANDLE_LEN;
        out[at..at + self.origin_len].copy_from_slice(self.origin());
        at + self.origin_len
    }

    /// BEGIN: `body` is what follows the handle, and must be empty (a page
    /// still sending a host time here is refused, not misread). `created` is
    /// the server's time fixed at ACTIVATE plus the stick's own uptime since;
    /// nothing the host sends moves it.
    pub(crate) fn begin(&mut self, body: &[u8], now: u32, out: &mut [u8]) -> usize {
        if let Some(code) = self.check_live(now) {
            return status(out, code);
        }
        if !body.is_empty() {
            return status(out, ERR_INVALID);
        }
        let issued = self.issue(now);
        self.base_len = 0;
        self.overflow = false;
        out[0] = OK;
        out[1..5].copy_from_slice(&issued.nonce.to_le_bytes());
        out[5..13].copy_from_slice(&issued.created.to_le_bytes());
        out[13..21].copy_from_slice(&self.sid);
        21
    }

    /// The next nonce and the session clock's time now, held for signing.
    /// Only called for an active session, whose clock ACTIVATE fixed.
    fn issue(&mut self, now: u32) -> Issued {
        let elapsed_s = (now.wrapping_sub(self.clock_at_ms) / 1000) as u64;
        self.counter = self.counter.wrapping_add(1).max(1);
        let issued = Issued {
            nonce: self.counter,
            created: self.clock_unix_s.saturating_add(elapsed_s).min(SF_INT_MAX),
            at_ms: now,
        };
        self.pending = Some(issued);
        issued
    }

    pub(crate) fn data(&mut self, body: &[u8], now: u32, out: &mut [u8]) -> usize {
        if let Some(code) = self.check_live(now) {
            return status(out, code);
        }
        if self.pending.is_none() {
            return status(out, ERR_NO_SESSION);
        }
        if self.base_len + body.len() > MAX_BASE {
            self.overflow = true;
            return status(out, ERR_TOO_LONG);
        }
        self.base[self.base_len..self.base_len + body.len()].copy_from_slice(body);
        self.base_len += body.len();
        status(out, OK)
    }

    /// FINISH. On success the reply also pre-issues the next nonce and
    /// `created`, so the page can send its next request in one message
    /// (SIGN) without a BEGIN round trip:
    /// status, signature r||s [64], next nonce u32 LE, next created u64 LE.
    pub(crate) fn finish(
        &mut self,
        now: u32,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        out: &mut [u8],
    ) -> usize {
        if let Some(code) = self.check_live(now) {
            return status(out, code);
        }
        let Some(issued) = self.pending.take() else {
            return status(out, ERR_NO_SESSION);
        };
        if self.overflow {
            return status(out, ERR_TOO_LONG);
        }
        let verdict = if now.wrapping_sub(issued.at_ms) > ISSUED_MAX_AGE_MS {
            Err(ERR_STALE)
        } else {
            check_base(
                &self.base[..self.base_len],
                issued.nonce,
                issued.created,
                &self.sid,
                self.origin(),
            )
        };
        if let Err(code) = verdict {
            self.base.zeroize();
            self.base_len = 0;
            return status(out, code);
        }
        let z = sha256(&self.base[..self.base_len]);
        let Some(signature) = self.sign_digest(&z, random) else {
            return status(out, ERR_RANDOM);
        };
        out[0] = OK;
        out[1..65].copy_from_slice(&signature.to_bytes());
        self.signed = self.signed.saturating_add(1);
        self.base.zeroize();
        self.base_len = 0;
        // Pre-issue the next request's values, good for ISSUED_MAX_AGE_MS.
        let next = self.issue(now);
        out[65..69].copy_from_slice(&next.nonce.to_le_bytes());
        out[69..77].copy_from_slice(&next.created.to_le_bytes());
        77
    }

    /// SIGN: the whole signature base in one message, for the values
    /// pre-issued by BEGIN or the previous FINISH. Same reply as FINISH.
    pub(crate) fn sign(
        &mut self,
        body: &[u8],
        now: u32,
        random: &mut dyn FnMut(&mut [u8]) -> bool,
        out: &mut [u8],
    ) -> usize {
        if let Some(code) = self.check_live(now) {
            return status(out, code);
        }
        if self.pending.is_none() {
            return status(out, ERR_NO_SESSION);
        }
        if body.len() > MAX_BASE {
            self.pending = None;
            return status(out, ERR_TOO_LONG);
        }
        self.base[..body.len()].copy_from_slice(body);
        self.base_len = body.len();
        self.overflow = false;
        self.finish(now, random, out)
    }

    /// ECDSA P-256 over a SHA-256 digest with a precomputed (k^-1, r):
    /// s = k^-1 (z + r d). Low-S normalised. None (ERR_RANDOM) if the
    /// generator fails or repeats an r; a repeat also marks the session for
    /// ending (`generator_repeated`).
    fn sign_digest(
        &mut self,
        z: &[u8; 32],
        random: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> Option<Signature> {
        let d = SecretKey::from_slice(&self.key).ok()?.to_nonzero_scalar();
        let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*z));
        for _ in 0..4 {
            let p = self.take_presig(random)?;
            if self.r_seen(&p.r) {
                // The same r as one still pooled or recently used means the
                // same k: refuse, and trust nothing the generator gave.
                drop(p);
                self.distrust_generator();
                return None;
            }
            let s = p.k_inv * (z + p.r * *d);
            let r = p.r;
            drop(p); // overwrites this entry's k^-1 and r
            if bool::from(s.is_zero()) {
                continue; // negligible; try another k
            }
            let sig = Signature::from_scalars(r.to_bytes(), s.to_bytes()).ok()?;
            self.remember_r(r);
            return Some(sig.normalize_s().unwrap_or(sig));
        }
        None
    }

    pub(crate) fn info(&self, now: u32, out: &mut [u8]) -> usize {
        let live = self.is_active(now);
        let left = if live {
            remaining(self.expires_ms, now) / 1000
        } else {
            0
        };
        out[0] = OK;
        out[1] = live as u8;
        out[2..6].copy_from_slice(&left.to_le_bytes());
        out[6..10].copy_from_slice(&self.signed.to_le_bytes());
        let n = if live { self.origin_len } else { 0 };
        out[10..10 + n].copy_from_slice(&self.origin[..n]);
        10 + n
    }

    fn check_live(&mut self, now: u32) -> Option<u8> {
        if !self.active {
            return Some(ERR_NO_SESSION);
        }
        if remaining(self.expires_ms, now) == 0 {
            return Some(ERR_EXPIRED);
        }
        None
    }
}

/// The challenge a session-opening sign-in must carry:
/// SHA-256(CHALLENGE_TAG || server_nonce || session public key (x || y) ||
/// ttl_s as u32 big-endian || server_time_s as u64 big-endian). The frames
/// carry both integers little-endian; the challenge has them big-endian.
pub fn challenge(
    server_nonce: &[u8],
    public: &[u8; 64],
    ttl_s: u32,
    server_time_s: u64,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(CHALLENGE_TAG)
        .chain_update(server_nonce)
        .chain_update(public)
        .chain_update(ttl_s.to_be_bytes())
        .chain_update(server_time_s.to_be_bytes())
        .finalize()
        .into()
}

/// The session handle: SHA-256(HANDLE_TAG || page_secret || stick_half),
/// first 16 bytes. The page's secret goes only from the page to the stick,
/// so a later holder of the port that reads ACTIVATE's answer has the
/// stick's half and still not the handle.
pub fn handle(page_secret: &[u8], stick_half: &[u8; HANDLE_LEN]) -> [u8; HANDLE_LEN] {
    let mut h = [0u8; HANDLE_LEN];
    h.copy_from_slice(
        &Sha256::new()
            .chain_update(HANDLE_TAG)
            .chain_update(page_secret)
            .chain_update(stick_half)
            .finalize()[..HANDLE_LEN],
    );
    h
}

/// One precomputed signature half from a fresh random k: (k^-1, r) with
/// r = x(k*G) mod n. None if the RNG fails.
fn presign(random: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Presig> {
    for _ in 0..8 {
        let mut bytes = FieldBytes::default();
        if !random(&mut bytes) {
            return None;
        }
        let k = Scalar::from_repr(bytes);
        bytes.zeroize();
        let Some(k) = Option::<Scalar>::from(k) else {
            continue;
        };
        if bool::from(k.is_zero()) {
            continue;
        }
        let point = (ProjectivePoint::GENERATOR * k).to_affine();
        let r = <Scalar as Reduce<U256>>::reduce_bytes(&point.x());
        let k_inv = Option::<Scalar>::from(k.invert());
        // Clears this one copy of k. Scalar is Copy, so the multiplication
        // and the inversion made copies of their own that stay on the stack
        // until overwritten; the session key sits in the same RAM, so this
        // is tidiness, not a guarantee that k is gone.
        let mut k = k;
        k.zeroize();
        if let Some(k_inv) = k_inv {
            if !bool::from(r.is_zero()) {
                return Some(Presig { k_inv, r });
            }
        }
    }
    None
}

fn status(out: &mut [u8], code: u8) -> usize {
    out[0] = code;
    1
}

/// Milliseconds until `deadline`, 0 if passed (wrapping uptime arithmetic).
fn remaining(deadline: u32, now: u32) -> u32 {
    let d = deadline.wrapping_sub(now);
    if d as i32 > 0 {
        d
    } else {
        0
    }
}

/// What the stick signs: an RFC 9421 signature base, parsed strictly.
/// Anything not described here is refused.
///
/// - Lines are separated by `\n`. Every line but the last is a component
///   line, `"<name>": <value>`, the value printable ASCII. The last line is
///   `"@signature-params": (<list>)<parameters>` and nothing follows it.
/// - The list is an RFC 8941 inner list of plain strings (no parameters on
///   them). It names the component lines, in their order, each exactly once,
///   so nothing is signed that the list does not declare and nothing is
///   declared that is not signed. It must include "@method" and
///   "@target-uri" (so it is never empty).
/// - The "@target-uri" is an absolute http(s) URI on the session's origin
///   (scheme, host and port, default ports filled in), with no `#` anywhere
///   in it. A base that fails
///   only this is refused with ERR_NOT_AUTHORIZED: the session signs only
///   requests to the site that opened it.
/// - The parameters: exactly one each of `created` (the issued time),
///   `nonce` (the issued counter), `keyid` (this session) and
///   `alg="ecdsa-p256-sha256"`; at most one `expires`, later than `created`,
///   and at most one `tag` made of token characters; no other name, and no
///   name twice. Text that only looks like a parameter (inside a string)
///   doesn't count.
///
/// Everything else is ERR_PARAMS.
fn check_base(
    base: &[u8],
    nonce: u32,
    created: u64,
    sid: &[u8; 8],
    origin: &[u8],
) -> Result<(), u8> {
    // At least "@method" and "@target-uri" lines come before the last line.
    let nl = base.iter().rposition(|b| *b == b'\n').ok_or(ERR_PARAMS)?;
    const PREFIX: &[u8] = b"\"@signature-params\": ";
    let rest = base[nl + 1..].strip_prefix(PREFIX).ok_or(ERR_PARAMS)?;
    let mut names: [&[u8]; MAX_COMPONENTS] = [&[]; MAX_COMPONENTS];
    let (count, end) = inner_list(rest, &mut names).ok_or(ERR_PARAMS)?;
    let names = &names[..count];
    if !names.contains(&&b"@method"[..]) || !names.contains(&&b"@target-uri"[..]) {
        return Err(ERR_PARAMS);
    }
    if !params_match(&rest[end..], nonce, created, sid) {
        return Err(ERR_PARAMS);
    }
    // One component line per listed name, in order, and no more.
    let mut lines = base[..nl].split(|b| *b == b'\n');
    let mut target: &[u8] = &[];
    for name in names {
        let line = lines.next().ok_or(ERR_PARAMS)?;
        let value = component_value(line, name).ok_or(ERR_PARAMS)?;
        if *name == b"@target-uri" {
            target = value;
        }
    }
    if lines.next().is_some() {
        return Err(ERR_PARAMS);
    }
    if !same_origin(target, origin) {
        return Err(ERR_NOT_AUTHORIZED);
    }
    Ok(())
}

/// The RFC 8941 inner list at the start of `s`: `(`, plain strings separated
/// by spaces, `)`. Each string must be a component name (see
/// `component_name`) other than "@signature-params", listed once, and there
/// may be at most MAX_COMPONENTS. Returns how many names were written to
/// `names` and the index just past `)`.
fn inner_list<'a>(s: &'a [u8], names: &mut [&'a [u8]; MAX_COMPONENTS]) -> Option<(usize, usize)> {
    if s.first() != Some(&b'(') {
        return None;
    }
    let mut i = 1;
    let mut n = 0;
    loop {
        while s.get(i) == Some(&b' ') {
            i += 1;
        }
        match s.get(i)? {
            b')' => return Some((n, i + 1)),
            b'"' => {}
            _ => return None,
        }
        let name = sf_string(s, &mut i)?;
        // Items are separated by spaces: a parameter on an item (`;`), or
        // anything else, is refused.
        if !matches!(s.get(i), Some(b' ' | b')')) {
            return None;
        }
        if n == MAX_COMPONENTS
            || !component_name(name)
            || name == b"@signature-params"
            || names[..n].contains(&name)
        {
            return None;
        }
        names[n] = name;
        n += 1;
    }
}

/// A component name as this stick accepts it: an optional `@` (derived
/// components), then one or more of a-z 0-9 - _ . (HTTP field names are
/// lowercase in a signature base).
fn component_name(name: &[u8]) -> bool {
    let body = name.strip_prefix(b"@").unwrap_or(name);
    !body.is_empty()
        && body
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// The value of the component line `"<name>": <value>`, if `line` is that
/// line and its value is printable ASCII.
fn component_value<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let value = line
        .strip_prefix(b"\"")?
        .strip_prefix(name)?
        .strip_prefix(b"\": ")?;
    value
        .iter()
        .all(|b| (0x20..=0x7e).contains(b))
        .then_some(value)
}

/// The parameters after the inner list (see `check_base`), parsed
/// structurally: `;name=value` pairs, values RFC 8941 strings or integers.
fn params_match(rest: &[u8], nonce: u32, created: u64, sid: &[u8; 8]) -> bool {
    let mut hex = [0u8; 16];
    for (k, b) in sid.iter().enumerate() {
        hex[k * 2] = HEX[(b >> 4) as usize];
        hex[k * 2 + 1] = HEX[(b & 15) as usize];
    }
    let (mut seen_created, mut seen_nonce, mut seen_keyid, mut seen_alg) =
        (false, false, false, false);
    let (mut seen_expires, mut seen_tag) = (false, false);
    let mut i = 0;
    while i < rest.len() {
        if rest[i] != b';' {
            return false;
        }
        i += 1;
        let key_start = i;
        while i < rest.len()
            && matches!(rest[i], b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*')
        {
            i += 1;
        }
        let key = &rest[key_start..i];
        if key.is_empty() || rest.get(i) != Some(&b'=') {
            return false;
        }
        i += 1;
        let value = match rest.get(i) {
            Some(b'"') => match sf_string(rest, &mut i) {
                Some(v) => Value::Str(v),
                None => return false,
            },
            Some(b'0'..=b'9') => {
                let st = i;
                while i < rest.len() && rest[i].is_ascii_digit() {
                    i += 1;
                }
                if i - st > 15 {
                    return false; // RFC 8941 integers have at most 15 digits
                }
                Value::Int(&rest[st..i])
            }
            _ => return false,
        };
        // A name seen before falls through to the refusal at the end.
        let ok = match (key, value) {
            (b"created", Value::Int(v)) if !seen_created => {
                seen_created = true;
                v == dec(created).as_bytes()
            }
            (b"nonce", Value::Str(v)) if !seen_nonce => {
                seen_nonce = true;
                v == dec(nonce as u64).as_bytes()
            }
            (b"keyid", Value::Str(v)) if !seen_keyid => {
                seen_keyid = true;
                v == &hex[..]
            }
            (b"alg", Value::Str(v)) if !seen_alg => {
                seen_alg = true;
                v == b"ecdsa-p256-sha256"
            }
            (b"expires", Value::Int(v)) if !seen_expires => {
                seen_expires = true;
                digits_value(v) > created
            }
            (b"tag", Value::Str(v)) if !seen_tag => {
                seen_tag = true;
                is_tag(v)
            }
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    seen_created && seen_nonce && seen_keyid && seen_alg
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Str(&'a [u8]),
    Int(&'a [u8]),
}

/// The value of at most 15 ASCII digits.
fn digits_value(digits: &[u8]) -> u64 {
    digits
        .iter()
        .fold(0u64, |acc, d| acc * 10 + (d - b'0') as u64)
}

/// A `tag` is one or more letters, digits or - _ . : / only. Nothing that a
/// careless verifier splitting on `;`, `=` or quotes could take for syntax
/// (no `;`, `=`, `"`, `\`, `,`, space), so a tag can't carry a second
/// `nonce` or `created` past one.
fn is_tag(v: &[u8]) -> bool {
    !v.is_empty()
        && v.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

/// An origin's scheme (true for https), host and port.
#[derive(PartialEq)]
struct Origin<'a> {
    https: bool,
    host: &'a [u8],
    port: u32,
}

/// Splits `http(s)://host[:port]...` into its origin (443 or 80 when no port
/// is given) and what follows the authority (empty, or starting with `/`,
/// `?` or `#`; `same_origin` refuses a `#` anywhere in a request's URI). The
/// host must be lowercase a-z 0-9 - . as a session's origin
/// always is; anything else (user info, an IPv6 literal, upper case, a port
/// with a leading zero or above 65535) is refused rather than normalised.
fn split_origin(s: &[u8]) -> Option<(Origin<'_>, &[u8])> {
    let (https, rest) = match s.strip_prefix(b"https://") {
        Some(r) => (true, r),
        None => (false, s.strip_prefix(b"http://")?),
    };
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (host, port) = match authority.iter().position(|b| *b == b':') {
        Some(c) => (&authority[..c], Some(&authority[c + 1..])),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return None;
    }
    let port = match port {
        None if https => 443,
        None => 80,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || p[0] == b'0' || !p.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let v = digits_value(p) as u32;
            if v > 65535 {
                return None;
            }
            v
        }
    };
    Some((Origin { https, host, port }, tail))
}

/// True if the absolute URI `uri` is on `origin`: the same scheme, host and
/// port. The URI may go on with a path or a query. A `#` anywhere in it is
/// refused: a request's target never carries a fragment, so one is either a
/// mistake or text meant to read differently to different parsers.
fn same_origin(uri: &[u8], origin: &[u8]) -> bool {
    if uri.contains(&b'#') {
        return false;
    }
    match (split_origin(uri), split_origin(origin)) {
        (Some((a, rest)), Some((b, tail))) => {
            tail.is_empty() && a == b && matches!(rest.first(), None | Some(b'/' | b'?'))
        }
        _ => false,
    }
}

/// An RFC 8941 string at `s[*i]` (`"..."`, escapes `\\` and `\"` only);
/// returns its raw content and moves past the closing quote.
fn sf_string<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    if s.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i + 1;
    let mut j = start;
    while j < s.len() {
        match s[j] {
            b'\\' => {
                if !matches!(s.get(j + 1), Some(b'\\' | b'"')) {
                    return None;
                }
                j += 2;
            }
            b'"' => {
                *i = j + 1;
                return Some(&s[start..j]);
            }
            0x20..=0x7e => j += 1,
            _ => return None,
        }
    }
    None
}

/// `origin` is `https://host[:port]` (or `http://localhost[:port]` for
/// development) and `host` is the RP ID or a subdomain of it, i.e. one of its
/// label-boundary suffixes hashes to `rp_hash`.
fn origin_belongs_to(origin: &[u8], rp_hash: &[u8; 32]) -> bool {
    let (rest, local_only) = if let Some(r) = origin.strip_prefix(b"https://") {
        (r, false)
    } else if let Some(r) = origin.strip_prefix(b"http://") {
        (r, true)
    } else {
        return false;
    };
    let host_end = rest.iter().position(|b| *b == b':').unwrap_or(rest.len());
    let (host, port) = rest.split_at(host_end);
    if host.is_empty() || !port.iter().skip(1).all(u8::is_ascii_digit) || (port.len() == 1) {
        return false;
    }
    if !host
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }
    if local_only && host != b"localhost" {
        return false;
    }
    (0..host.len())
        .filter(|&k| k == 0 || host[k - 1] == b'.')
        .any(|k| crate::crypto::same(&sha256(&host[k..]), rp_hash))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

struct Dec {
    buf: [u8; 20],
    start: usize,
}
impl Dec {
    fn as_bytes(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}
fn dec(mut v: u64) -> Dec {
    let mut d = Dec {
        buf: [0; 20],
        start: 20,
    };
    loop {
        d.start -= 1;
        d.buf[d.start] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    d
}

/// The three fields of WebAuthn client data we need, from one JSON object.
/// The whole text must be RFC 8259 JSON (UTF-8, and every member it skips
/// well formed, see `skip_value`), so the stick never accepts a text that a
/// server's strict JSON parser would read differently or refuse. Keys and
/// the three values containing escapes are refused rather than decoded
/// (browsers never escape them), and duplicate keys we read are refused.
struct ClientData<'a> {
    kind: &'a [u8],
    challenge: &'a [u8],
    origin: &'a [u8],
    /// `"crossOrigin": true` (the call came from a cross-origin iframe).
    cross_origin: bool,
    /// A `topOrigin` member is present (only set for cross-origin calls).
    top_origin: bool,
}

impl<'a> ClientData<'a> {
    fn parse(json: &'a [u8]) -> Option<Self> {
        core::str::from_utf8(json).ok()?;
        let s = json.strip_prefix(b"{")?;
        let (mut kind, mut challenge, mut origin) = (None, None, None);
        let (mut cross_origin, mut top_origin) = (None, false);
        let mut i = 0;
        let mut first = true;
        loop {
            skip_ws(s, &mut i);
            // `}` here only for an empty object, not after a trailing comma.
            if first && s.get(i) == Some(&b'}') {
                break;
            }
            first = false;
            let key = string(s, &mut i)?;
            skip_ws(s, &mut i);
            if s.get(i) != Some(&b':') {
                return None;
            }
            i += 1;
            skip_ws(s, &mut i);
            let slot = match key {
                b"type" => Some(&mut kind),
                b"challenge" => Some(&mut challenge),
                b"origin" => Some(&mut origin),
                _ => None,
            };
            if let Some(slot) = slot {
                if slot.is_some() {
                    return None; // duplicate key
                }
                *slot = Some(string(s, &mut i)?);
            } else if key == b"crossOrigin" {
                if cross_origin.is_some() {
                    return None;
                }
                cross_origin = Some(if s[i..].starts_with(b"true") {
                    i += 4;
                    true
                } else if s[i..].starts_with(b"false") {
                    i += 5;
                    false
                } else {
                    return None;
                });
            } else {
                if key == b"topOrigin" {
                    top_origin = true;
                }
                skip_value(s, &mut i)?;
            }
            skip_ws(s, &mut i);
            match s.get(i) {
                Some(b',') => i += 1,
                Some(b'}') => break,
                _ => return None,
            }
        }
        // Only whitespace may follow the object. A server's JSON parser
        // refuses trailing bytes, and both sides must read the same text.
        i += 1;
        skip_ws(s, &mut i);
        if i != s.len() {
            return None;
        }
        Some(Self {
            kind: kind?,
            challenge: challenge?,
            origin: origin?,
            cross_origin: cross_origin.unwrap_or(false),
            top_origin,
        })
    }
}

fn skip_ws(s: &[u8], i: &mut usize) {
    while matches!(s.get(*i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *i += 1;
    }
}

/// A JSON string without escapes or control characters (a key, or one of
/// the three values read). Anything else is refused, not decoded.
fn string<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    if s.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i + 1;
    let end = start + s.get(start..)?.iter().position(|b| *b == b'"')?;
    let v = &s[start..end];
    if v.iter().any(|b| *b == b'\\' || *b < 0x20) {
        return None;
    }
    *i = end + 1;
    Some(v)
}

/// Deepest nesting of arrays and objects inside a skipped value.
const MAX_JSON_DEPTH: usize = 8;

/// Skip a value we don't need, checking it is RFC 8259 JSON: a string (see
/// `skip_string`), a number (`skip_number`), `true`, `false` or `null`, or
/// an array or object of those, well formed (no trailing comma, brackets
/// matched) and at most MAX_JSON_DEPTH deep. Iterative, with a fixed stack.
fn skip_value(s: &[u8], i: &mut usize) -> Option<()> {
    // The open arrays and objects, innermost last (true: an object).
    let mut open = [false; MAX_JSON_DEPTH];
    let mut depth = 0;
    loop {
        // A value starts here.
        skip_ws(s, i);
        match *s.get(*i)? {
            c @ (b'{' | b'[') => {
                if depth == MAX_JSON_DEPTH {
                    return None;
                }
                let object = c == b'{';
                *i += 1;
                skip_ws(s, i);
                if s.get(*i) == Some(&if object { b'}' } else { b']' }) {
                    *i += 1; // empty: a complete value
                } else {
                    open[depth] = object;
                    depth += 1;
                    if object {
                        member_name(s, i)?;
                    }
                    continue;
                }
            }
            b'"' => skip_string(s, i)?,
            b't' => skip_literal(s, i, b"true")?,
            b'f' => skip_literal(s, i, b"false")?,
            b'n' => skip_literal(s, i, b"null")?,
            b'-' | b'0'..=b'9' => skip_number(s, i)?,
            _ => return None,
        }
        // A value ended: close what it ends, or go on to the next element.
        loop {
            if depth == 0 {
                return Some(());
            }
            skip_ws(s, i);
            let object = open[depth - 1];
            match *s.get(*i)? {
                b',' => {
                    *i += 1;
                    if object {
                        skip_ws(s, i);
                        member_name(s, i)?;
                    }
                    break;
                }
                b'}' if object => {
                    *i += 1;
                    depth -= 1;
                }
                b']' if !object => {
                    *i += 1;
                    depth -= 1;
                }
                _ => return None,
            }
        }
    }
}

/// `"name"` and `:` inside a skipped object.
fn member_name(s: &[u8], i: &mut usize) -> Option<()> {
    skip_string(s, i)?;
    skip_ws(s, i);
    if s.get(*i) != Some(&b':') {
        return None;
    }
    *i += 1;
    Some(())
}

/// An RFC 8259 string: no unescaped control character (below 0x20), and
/// only the escapes `\" \\ \/ \b \f \n \r \t` and `\u` with four hex digits.
/// A `\u` escape for a surrogate must be a pair, high then low, as a strict
/// parser requires; a lone one is refused.
fn skip_string(s: &[u8], i: &mut usize) -> Option<()> {
    if s.get(*i) != Some(&b'"') {
        return None;
    }
    let mut j = *i + 1;
    loop {
        match *s.get(j)? {
            b'"' => {
                *i = j + 1;
                return Some(());
            }
            b'\\' => match *s.get(j + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => j += 2,
                b'u' => match hex4(s, j + 2)? {
                    0xD800..=0xDBFF => {
                        if s.get(j + 6..j + 8)? != b"\\u" {
                            return None;
                        }
                        if !(0xDC00..=0xDFFF).contains(&hex4(s, j + 8)?) {
                            return None;
                        }
                        j += 12;
                    }
                    0xDC00..=0xDFFF => return None,
                    _ => j += 6,
                },
                _ => return None,
            },
            0x00..=0x1f => return None,
            _ => j += 1,
        }
    }
}

/// The value of the four hex digits at `s[at..at + 4]`.
fn hex4(s: &[u8], at: usize) -> Option<u16> {
    let digits = s.get(at..at + 4)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(core::str::from_utf8(digits).ok()?, 16).ok()
}

/// An RFC 8259 number: `-`? then `0` or a digit 1-9 and more digits, an
/// optional fraction (`.` and at least one digit) and an optional exponent
/// (`e` or `E`, an optional sign, at least one digit). A leading zero is
/// left for the caller to refuse (`01` stops after `0`).
fn skip_number(s: &[u8], i: &mut usize) -> Option<()> {
    let digits = |j: &mut usize| {
        let start = *j;
        while s.get(*j).is_some_and(u8::is_ascii_digit) {
            *j += 1;
        }
        *j > start
    };
    let mut j = *i;
    if s.get(j) == Some(&b'-') {
        j += 1;
    }
    match *s.get(j)? {
        b'0' => j += 1,
        b'1'..=b'9' => {
            digits(&mut j);
        }
        _ => return None,
    }
    if s.get(j) == Some(&b'.') {
        j += 1;
        if !digits(&mut j) {
            return None;
        }
    }
    if matches!(s.get(j), Some(b'e' | b'E')) {
        j += 1;
        if matches!(s.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        if !digits(&mut j) {
            return None;
        }
    }
    *i = j;
    Some(())
}

fn skip_literal(s: &[u8], i: &mut usize, literal: &[u8]) -> Option<()> {
    if s.get(*i..*i + literal.len())? != literal {
        return None;
    }
    *i += literal.len();
    Some(())
}

/// Unpadded base64url (as WebAuthn uses); returns the decoded length.
fn base64url_decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut acc = 0u32;
    let mut bits = 0;
    let mut n = 0;
    for &c in input {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if n >= out.len() {
                return None;
            }
            out[n] = (acc >> bits) as u8;
            n += 1;
        }
    }
    Some(n)
}
