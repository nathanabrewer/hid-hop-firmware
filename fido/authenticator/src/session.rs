// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Continuous request signing: a session key, opened by a FIDO2 sign-in.
//!
//! See docs/continuous-signing-design.md. A page asks the dongle for a fresh
//! P-256 session key (PREPARE), runs a WebAuthn assertion whose challenge
//! commits to that key, then hands the dongle the client data it just signed
//! (ACTIVATE). The dongle checks that this client data is exactly what it
//! signed, with user presence, moments ago, and that the challenge names this
//! session key. Only then does it sign requests: for each one it issues its own
//! nonce (a counter) and `created` time (BEGIN), and signs an RFC 9421
//! signature base only if it is well formed (see `check_base`), its
//! `@target-uri` is on the session's origin, and its `@signature-params`
//! carry those exact values (DATA, FINISH, SIGN). The session key exists only
//! in RAM.
//!
//! Wire format (request -> response), status byte first in every response:
//! - 0x01 PREPARE                        -> sid[8] pub[64]
//!   (sid is the first 8 bytes of SHA-256(pub), so a verifier can derive it)
//! - 0x02 ACTIVATE nlen u8, server_nonce[nlen], ttl_s u32 LE, clientDataJSON
//!   -> expires_in_s u32 LE, origin
//! - 0x03 BEGIN host_unix_s u64 LE       -> nonce u32 LE, created u64 LE, sid[8]
//! - 0x04 DATA bytes (appends to the signature base)
//! - 0x05 FINISH  -> signature r||s [64], next nonce u32 LE, next created u64 LE
//! - 0x06 CLOSE
//! - 0x07 INFO -> active u8, expires_in_s u32 LE, signed u32 LE, origin
//! - 0x08 SIGN base (the whole signature base)  -> as FINISH

use crate::crypto::sha256;
use p256::ecdsa::Signature;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::{Field, PrimeField};
use p256::{FieldBytes, ProjectivePoint, Scalar, SecretKey, U256};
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
pub const CHALLENGE_TAG: &[u8] = b"hidhop-session-v1";
/// The assertion must be at most this old when the session is activated.
pub const ACTIVATE_WINDOW_MS: u32 = 60_000;
/// Longest session the dongle allows, whatever the page asks for.
pub const MAX_TTL_S: u32 = 8 * 3600;
pub const MAX_BASE: usize = 1536;
pub const MAX_ORIGIN: usize = 96;
/// Issued values (nonce, `created`) are signed only this long after the
/// stick issued them, by its own uptime. FINISH pre-issues the next pair, so
/// without this a page could hold one for hours and get a signature whose
/// `created` is that old.
pub const ISSUED_MAX_AGE_MS: u32 = 30_000;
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

pub(crate) struct Session {
    key: [u8; 32],
    public: [u8; 64],
    sid: [u8; 8],
    prepared: bool,
    active: bool,
    expires_ms: u32,
    origin: [u8; MAX_ORIGIN],
    origin_len: usize,
    counter: u32,
    signed: u32,
    /// The session's clock: Unix seconds `clock_unix_s` at uptime
    /// `clock_at_ms`, fixed once per session (0: not yet). Every `created`
    /// is this plus the stick's own uptime since, so after the first BEGIN
    /// the host has no say in it.
    clock_unix_s: u64,
    clock_at_ms: u32,
    pending: Option<Issued>,
    base: [u8; MAX_BASE],
    base_len: usize,
    overflow: bool,
    pool: [Option<Presig>; PRESIG_POOL],
    /// r of the last signature made (public: it is in the signature).
    last_r: Option<Scalar>,
}

impl Session {
    pub(crate) const fn new() -> Self {
        Self {
            key: [0; 32],
            public: [0; 64],
            sid: [0; 8],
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
            last_r: None,
        }
    }

    pub(crate) fn close(&mut self) {
        self.key.zeroize();
        self.base.zeroize();
        self.wipe_pool();
        *self = Self::new();
    }

    /// Empties the pool. Setting a slot to None drops its entry, and
    /// `Presig`'s Drop overwrites the scalars in place first.
    fn wipe_pool(&mut self) {
        for slot in self.pool.iter_mut() {
            *slot = None;
        }
    }

    /// True if `r` equals an r still in the pool or the last one used. Two
    /// equal r values mean the same k twice, which with two signatures gives
    /// away the session key: only a failing random generator can cause it.
    fn r_seen(&self, r: &Scalar) -> bool {
        self.last_r.as_ref() == Some(r) || self.pool.iter().flatten().any(|p| p.r == *r)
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
                // The generator repeated itself: nothing it gave is trusted.
                self.wipe_pool();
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

    /// New session key; replaces any session (one at a time).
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

    /// Expected challenge for this session key: SHA-256(tag || nonce || pub || ttl BE).
    fn challenge(&self, server_nonce: &[u8], ttl: u32) -> [u8; 32] {
        let mut buf = [0u8; 17 + 64 + 64 + 4];
        let mut n = 0;
        for part in [
            CHALLENGE_TAG,
            server_nonce,
            &self.public[..],
            &ttl.to_be_bytes()[..],
        ] {
            buf[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        sha256(&buf[..n])
    }

    /// `dongle_unix_s` is the stick's own clock (set by a phone this power-up),
    /// 0 if unknown; if known, it fixes the session's clock now.
    pub(crate) fn activate(
        &mut self,
        body: &[u8],
        last: &mut LastUp,
        now: u32,
        dongle_unix_s: u64,
        out: &mut [u8],
    ) -> usize {
        if !self.prepared || self.active {
            return status(out, ERR_NO_SESSION);
        }
        let Some((&nlen, rest)) = body.split_first() else {
            return status(out, ERR_INVALID);
        };
        let nlen = nlen as usize;
        if !(16..=64).contains(&nlen) || rest.len() < nlen + 4 {
            return status(out, ERR_INVALID);
        }
        let (server_nonce, rest) = rest.split_at(nlen);
        let ttl = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let client_data = &rest[4..];

        // The client data must be what this dongle signed, with presence, just now.
        let fresh = last.valid && now.wrapping_sub(last.at_ms) <= ACTIVATE_WINDOW_MS;
        if !fresh || !crate::crypto::same(&sha256(client_data), &last.client_hash) {
            return status(out, ERR_NOT_AUTHORIZED);
        }
        let Some(cd) = ClientData::parse(client_data) else {
            return status(out, ERR_INVALID);
        };
        let mut challenge = [0u8; 32];
        if cd.kind != b"webauthn.get"
            || base64url_decode(cd.challenge, &mut challenge) != Some(32)
            || !crate::crypto::same(&challenge, &self.challenge(server_nonce, ttl))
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
        // One session per sign-in.
        *last = LastUp::none();
        let ttl = ttl.clamp(1, MAX_TTL_S);
        self.active = true;
        self.expires_ms = now.wrapping_add(ttl.saturating_mul(1000));
        self.origin[..cd.origin.len()].copy_from_slice(cd.origin);
        self.origin_len = cd.origin.len();
        if (1..=SF_INT_MAX).contains(&dongle_unix_s) {
            self.clock_unix_s = dongle_unix_s;
            self.clock_at_ms = now;
        }
        out[0] = OK;
        out[1..5].copy_from_slice(&ttl.to_le_bytes());
        out[5..5 + self.origin_len].copy_from_slice(self.origin());
        5 + self.origin_len
    }

    /// `dongle_unix_s` is the dongle's own clock (phone-anchored), 0 if unknown.
    ///
    /// The session's clock is fixed once, at the first moment it is needed:
    /// at ACTIVATE if a phone had set the stick's clock by then, else here at
    /// the first BEGIN, from the phone's clock if it is known by now and
    /// otherwise from the host's time in this message. After that the host's
    /// time is ignored and `created` advances with the stick's own uptime,
    /// so a host can no longer date each signature as it likes.
    pub(crate) fn begin(
        &mut self,
        body: &[u8],
        now: u32,
        dongle_unix_s: u64,
        out: &mut [u8],
    ) -> usize {
        if let Some(code) = self.check_live(now) {
            return status(out, code);
        }
        if self.clock_unix_s == 0 {
            let unix_s = if dongle_unix_s != 0 {
                dongle_unix_s
            } else {
                if body.len() != 8 {
                    return status(out, ERR_INVALID);
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(body);
                u64::from_le_bytes(b)
            };
            // A time that no RFC 8941 integer can carry could never be signed.
            if !(1..=SF_INT_MAX).contains(&unix_s) {
                return status(out, ERR_CLOCK);
            }
            self.clock_unix_s = unix_s;
            self.clock_at_ms = now;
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
    /// Only called once the clock is fixed.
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
    /// generator fails or repeats an r.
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
                // The same r as one still pooled or the last one used means
                // the same k: refuse, and drop everything the generator gave.
                self.wipe_pool();
                return None;
            }
            let s = p.k_inv * (z + p.r * *d);
            let r = p.r;
            drop(p); // overwrites this entry's k^-1 and r
            if bool::from(s.is_zero()) {
                continue; // negligible; try another k
            }
            let sig = Signature::from_scalars(r.to_bytes(), s.to_bytes()).ok()?;
            self.last_r = Some(r);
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
///   (scheme, host and port, default ports filled in). A base that fails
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
/// `?` or `#`). The host must be lowercase a-z 0-9 - . as a session's origin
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
/// port. The URI may go on with a path or a query, not a fragment.
fn same_origin(uri: &[u8], origin: &[u8]) -> bool {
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

/// The three fields of WebAuthn client data we need, from a flat JSON object.
/// Values containing escapes are rejected rather than decoded (browsers never
/// escape these three), and duplicate keys are refused.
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

/// A JSON string without escapes.
fn string<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    if s.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i + 1;
    let end = start + s.get(start..)?.iter().position(|b| *b == b'"')?;
    let v = &s[start..end];
    if v.contains(&b'\\') {
        return None;
    }
    *i = end + 1;
    Some(v)
}

/// Skip a value we don't need: strings (escapes allowed), true/false/null,
/// numbers, and nested objects/arrays (as balanced brackets).
fn skip_value(s: &[u8], i: &mut usize) -> Option<()> {
    match s.get(*i)? {
        b'"' => {
            *i += 1;
            while let Some(&c) = s.get(*i) {
                *i += 1;
                match c {
                    b'\\' => *i += 1,
                    b'"' => return Some(()),
                    _ => {}
                }
            }
            None
        }
        b'{' | b'[' => {
            let mut depth = 0i32;
            let mut in_str = false;
            while let Some(&c) = s.get(*i) {
                *i += 1;
                if in_str {
                    match c {
                        b'\\' => *i += 1,
                        b'"' => in_str = false,
                        _ => {}
                    }
                    continue;
                }
                match c {
                    b'"' => in_str = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(());
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        _ => {
            while let Some(&c) = s.get(*i) {
                if matches!(c, b',' | b'}' | b' ' | b'\n' | b'\r' | b'\t') {
                    return Some(());
                }
                *i += 1;
            }
            None
        }
    }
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
