// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Continuous request signing: sessions opened by a FIDO2 sign-in.
mod common;
use common::*;
use hidhop_authenticator::session_consts::{
    challenge, handle, HANDLE_LEN, PAGE_SECRET_LEN, PRESIG_POOL,
};
use hidhop_authenticator::{log, SlotOp, SlotResult};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://app.hidhop.test";
const RP: &str = "app.hidhop.test";
/// The server's clock when it started the session (Unix seconds).
const SERVER_TIME: u64 = 1_794_200_000;
/// The page's secret for ACTIVATE (invented; a page draws 16 random bytes).
const PAGE_SECRET: [u8; PAGE_SECRET_LEN] = *b"page-secret-0001";

/// A raw session message (no handle added).
fn sess(sim: &mut Sim, op: u8, body: &[u8]) -> Vec<u8> {
    let mut input = vec![op];
    input.extend_from_slice(body);
    let mut out = [0u8; 256];
    let n = sim
        .auth
        .process_session(&mut sim.platform, &input, &mut out);
    out[..n].to_vec()
}

/// A message for the open session: its handle, then `body`.
fn hsess(sim: &mut Sim, o: &Opened, op: u8, body: &[u8]) -> Vec<u8> {
    let mut b = o.handle.to_vec();
    b.extend_from_slice(body);
    sess(sim, op, &b)
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |acc, b| (acc << 8) | *b as u32) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Opened {
    sid: [u8; 8],
    public: [u8; 64],
    key: VerifyingKey,
    nonce: Vec<u8>,
    ttl: u32,
    server_time: u64,
    page_secret: [u8; PAGE_SECRET_LEN],
    /// From the page's secret and the stick's half in the ACTIVATE answer
    /// (zeros until then).
    handle: [u8; HANDLE_LEN],
}

/// Register a credential, prepare a session, and sign in with a challenge
/// bound to the session key. Returns the client data (not yet activated).
fn sign_in(sim: &mut Sim, ttl: u32, kind: &str, up: bool) -> (Opened, Vec<u8>) {
    sign_in_as(sim, ttl, kind, up, ORIGIN, "")
}

/// Like `sign_in`, with a chosen client-data origin and extra JSON members.
fn sign_in_as(
    sim: &mut Sim,
    ttl: u32,
    kind: &str,
    up: bool,
    origin: &str,
    extra: &str,
) -> (Opened, Vec<u8>) {
    sign_in_with(sim, ttl, up, |challenge| {
        format!(
            r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false{extra},"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"}}"#
        )
    })
}

/// Like `sign_in`, with the whole client data made from the challenge.
fn sign_in_with(
    sim: &mut Sim,
    ttl: u32,
    up: bool,
    client_data: impl Fn(&str) -> String,
) -> (Opened, Vec<u8>) {
    sign_in_bytes(sim, ttl, SERVER_TIME, up, |c| client_data(c).into_bytes())
}

/// The challenge as a server computes it, written out independently of the
/// stick's code: SHA-256 of the tag, the nonce, the key, ttl (u32 BE) and the
/// server's time (u64 BE).
fn expected_challenge(nonce: &[u8], public: &[u8], ttl: u32, server_time: u64) -> Vec<u8> {
    let mut ch = Sha256::new();
    ch.update(b"hidhop-session-v2");
    ch.update(nonce);
    ch.update(public);
    ch.update(ttl.to_be_bytes());
    ch.update(server_time.to_be_bytes());
    ch.finalize().to_vec()
}

/// Like `sign_in_with`, with the server's time and raw client-data bytes.
fn sign_in_bytes(
    sim: &mut Sim,
    ttl: u32,
    server_time: u64,
    up: bool,
    client_data: impl Fn(&str) -> Vec<u8>,
) -> (Opened, Vec<u8>) {
    sign_in_hooked(sim, ttl, server_time, up, client_data, |_| {})
}

/// Like `sign_in_bytes`, running `before_prepare` after the credential is
/// registered and before PREPARE.
fn sign_in_hooked(
    sim: &mut Sim,
    ttl: u32,
    server_time: u64,
    up: bool,
    client_data: impl Fn(&str) -> Vec<u8>,
    before_prepare: impl FnOnce(&mut Sim),
) -> (Opened, Vec<u8>) {
    let reg = registration(&sim.ok(0x01, Some(&Make::new(RP, b"user").body())));
    before_prepare(sim);
    let p = sess(sim, 0x01, &[]);
    assert_eq!(p[0], 0, "prepare");
    sign_in_prepared(sim, &reg.id, &p, ttl, server_time, up, client_data)
}

/// The sign-in after PREPARE answered `p`, with the credential `cred_id`.
fn sign_in_prepared(
    sim: &mut Sim,
    cred_id: &[u8],
    p: &[u8],
    ttl: u32,
    server_time: u64,
    up: bool,
    client_data: impl Fn(&str) -> Vec<u8>,
) -> (Opened, Vec<u8>) {
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&p[1..9]);
    let mut public = [0u8; 64];
    public.copy_from_slice(&p[9..73]);
    let mut point = vec![4u8];
    point.extend(public);
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();

    let nonce = vec![0x5a; 32];
    let cdj = client_data(&b64url(&expected_challenge(
        &nonce,
        &public,
        ttl,
        server_time,
    )));
    let hash = Sha256::digest(&cdj).to_vec();
    let mut body = vec![
        (u(1), t(RP)),
        (u(2), b(&hash)),
        (u(3), V::A(vec![descriptor(cred_id)])),
    ];
    if !up {
        body.push((u(5), m(vec![(t("up"), V::Bool(false))])));
    }
    sim.ok(0x02, Some(&m(body)));
    (
        Opened {
            sid,
            public,
            key,
            nonce,
            ttl,
            server_time,
            page_secret: PAGE_SECRET,
            handle: [0; HANDLE_LEN],
        },
        cdj,
    )
}

fn activate_body(o: &Opened, cdj: &[u8]) -> Vec<u8> {
    let mut a = vec![o.nonce.len() as u8];
    a.extend(&o.nonce);
    a.extend(o.ttl.to_le_bytes());
    a.extend(o.server_time.to_le_bytes());
    a.extend(o.page_secret);
    a.extend(cdj);
    a
}

/// The handle as a page computes it, written out independently of the
/// stick's code: the first 16 bytes of SHA-256 of the tag, the page's secret
/// and the stick's half.
fn expected_handle(page_secret: &[u8], stick_half: &[u8]) -> [u8; HANDLE_LEN] {
    let mut h = Sha256::new();
    h.update(b"hidhop-session-v2-handle");
    h.update(page_secret);
    h.update(stick_half);
    h.finalize()[..HANDLE_LEN].try_into().unwrap()
}

/// ACTIVATE; on success makes the handle from the page's secret and the
/// stick's half in the answer.
fn activate(sim: &mut Sim, o: &mut Opened, cdj: &[u8]) -> Vec<u8> {
    let a = sess(sim, 0x02, &activate_body(o, cdj));
    if a[0] == 0 {
        o.handle = expected_handle(&o.page_secret, &a[5..5 + HANDLE_LEN]);
    }
    a
}

fn base(nonce: &str, created: &str, keyid: &str) -> String {
    format!(
        "\"@method\": POST\n\"@target-uri\": https://app.hidhop.test/api/transfer\n\"content-digest\": sha-256=:abc=:\n\"@signature-params\": (\"@method\" \"@target-uri\" \"content-digest\");created={created};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ecdsa-p256-sha256\""
    )
}

/// BEGIN + DATA + FINISH; returns (status, signature, nonce, created).
fn sign(
    sim: &mut Sim,
    o: &Opened,
    edit: impl Fn(u32, u64, &str) -> String,
) -> (u8, Vec<u8>, String) {
    let r = hsess(sim, o, 0x03, &[]);
    assert_eq!(r[0], 0, "begin");
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    assert_eq!(&r[13..21], &o.sid);
    let text = edit(nonce, created, &hex(&o.sid));
    for chunk in text.as_bytes().chunks(100) {
        assert_eq!(hsess(sim, o, 0x04, chunk), vec![0]);
    }
    let f = hsess(sim, o, 0x05, &[]);
    (f[0], f.get(1..65).unwrap_or(&[]).to_vec(), text)
}

#[test]
fn a_sign_in_opens_a_session_that_signs_verifiable_requests() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let a = activate(&mut sim, &mut o, &cdj);
    assert_eq!(a[0], 0, "activate");
    assert_eq!(u32::from_le_bytes(a[1..5].try_into().unwrap()), 900);
    assert_ne!(o.handle, [0; HANDLE_LEN], "a random handle");
    assert_eq!(&a[5 + HANDLE_LEN..], ORIGIN.as_bytes());

    let mut last = 0;
    for _ in 0..3 {
        let (st, sig, text) = sign(&mut sim, &o, |n, c, k| {
            base(&n.to_string(), &c.to_string(), k)
        });
        assert_eq!(st, 0);
        let sig = Signature::from_slice(&sig).unwrap();
        o.key
            .verify(text.as_bytes(), &sig)
            .expect("RFC 9421 signature verifies");
        let n: u32 = text
            .split("nonce=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(n > last, "nonce strictly increases");
        last = n;
    }
    let info = hsess(&mut sim, &o, 0x07, &[]);
    assert_eq!(info[1], 1);
    assert_eq!(u32::from_le_bytes(info[6..10].try_into().unwrap()), 3);
    assert_eq!(&info[10..], ORIGIN.as_bytes());

    // The log: one open record for the session's origin, a count before
    // each of the three signatures, and the close on the same record.
    assert_eq!(hsess(&mut sim, &o, 0x06, &[]), vec![0]);
    let open: Vec<_> = sim
        .platform
        .log
        .iter()
        .filter_map(|l| match l {
            Log::SessionOpen(a, _) => Some(*a),
            _ => None,
        })
        .collect();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].op, log::OP_SESSION);
    assert_eq!(
        open[0].rp_id_hash.to_vec(),
        Sha256::digest(ORIGIN.as_bytes()).to_vec()
    );
    let signs = sim
        .platform
        .log
        .iter()
        .filter(|l| **l == Log::SessionSign)
        .count();
    assert_eq!(signs, 3);
    assert_eq!(
        sim.platform.log.last(),
        Some(&Log::SessionClose(log::SESSION_CLOSED))
    );
    // The handle went with the session.
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
}

/// Status codes from session.rs (kept here to keep the crate API small).
mod session_err {
    pub const INVALID: u8 = 0x01;
    pub const NO_SESSION: u8 = 0x02;
    pub const NOT_AUTHORIZED: u8 = 0x03;
    pub const PARAMS: u8 = 0x05;
    pub const CLOCK: u8 = 0x07;
    pub const RANDOM: u8 = 0x08;
    pub const LOG: u8 = 0x09;
    pub const STALE: u8 = 0x0A;
}

#[test]
fn activation_needs_the_exact_fresh_presence_assertion() {
    // Wrong ttl -> challenge doesn't match.
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    o.ttl = 3600;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );

    // Another server time than the challenge commits to: a host that moves
    // the session's clock has to change the challenge, so it is refused.
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    o.server_time += 3600;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );

    // Altered client data -> not what the dongle signed.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let forged = String::from_utf8(cdj)
        .unwrap()
        .replace(ORIGIN, "https://evil.test");
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, forged.as_bytes())),
        vec![session_err::NOT_AUTHORIZED]
    );

    // A registration-type client data is refused.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.create", true);
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );

    // A silent (no presence) assertion can't open a session.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", false);
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );

    // Too old.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    sim.platform.now += 61_000;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );

    // One session per sign-in: a new prepare can't reuse the consumed assertion.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NO_SESSION]
    );
    assert_eq!(sess(&mut sim, 0x01, &[])[0], 0);
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
}

#[test]
fn the_dongle_only_signs_its_own_nonce_and_time() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    type Edit = Box<dyn Fn(u32, u64, &str) -> String>;
    let cases: Vec<Edit> = vec![
        Box::new(|n, c, k| base(&(n + 1).to_string(), &c.to_string(), k)), // someone else's nonce
        Box::new(|_, c, k| base("1", &c.to_string(), k)), // replayed nonce 1 (after 1 used)
        Box::new(|n, c, k| base(&n.to_string(), &(c - 60).to_string(), k)), // backdated
        Box::new(|n, c, k| base(&n.to_string(), &format!("{c}9"), k)), // created prefix trick
        Box::new(|n, c, _| base(&n.to_string(), &c.to_string(), "0000000000000000")),
        Box::new(|n, c, k| {
            base(&n.to_string(), &c.to_string(), k).replace("ecdsa-p256-sha256", "hmac-sha256")
        }),
        Box::new(|n, c, k| format!("{};nonce=\"{n}\"", base(&n.to_string(), &c.to_string(), k))), // duplicated param
        Box::new(|n, c, k| format!("{}\n\"x\": y", base(&n.to_string(), &c.to_string(), k))), // params not last
    ];
    // Use nonce 1 legitimately first, so "replayed nonce 1" is a replay.
    assert_eq!(
        sign(&mut sim, &o, |n, c, k| base(
            &n.to_string(),
            &c.to_string(),
            k
        ))
        .0,
        0
    );
    for (i, case) in cases.iter().enumerate() {
        assert_eq!(sign(&mut sim, &o, case).0, session_err::PARAMS, "case {i}");
    }
    // Still works afterwards.
    assert_eq!(
        sign(&mut sim, &o, |n, c, k| base(
            &n.to_string(),
            &c.to_string(),
            k
        ))
        .0,
        0
    );
}

fn begin_created(sim: &mut Sim, o: &Opened) -> u64 {
    let r = hsess(sim, o, 0x03, &[]);
    assert_eq!(r[0], 0, "begin");
    u64::from_le_bytes(r[5..13].try_into().unwrap())
}

#[test]
fn clock_expiry_and_button() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 60, "webauthn.get", true);
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    // The session's clock starts at the server's time and runs on the
    // stick's uptime.
    assert_eq!(begin_created(&mut sim, &o), SERVER_TIME);
    sim.platform.now += 2_000;
    assert_eq!(begin_created(&mut sim, &o), SERVER_TIME + 2);
    // Expiry closes the session (audited as expired), so it's simply gone.
    sim.platform.now += 61_000;
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
    assert_eq!(last_close(&sim), Some(log::SESSION_EXPIRED));

    // A button press closes it.
    let mut sim = Sim::new();
    open(&mut sim);
    sim.auth.close_session_by_user(&mut sim.platform);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
}

fn last_close(sim: &Sim) -> Option<u8> {
    sim.platform.log.iter().rev().find_map(|l| match l {
        Log::SessionClose(state) => Some(*state),
        _ => None,
    })
}

// ---- Regression tests for the 2026-11-09 review ----

/// The housekeeping the firmware runs every ~20 ms.
fn tick(sim: &mut Sim) {
    sim.auth.session_tick(&mut sim.platform);
}

#[test]
fn an_expired_session_stays_closed_across_uptime_wrap() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 60, "webauthn.get", true);
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    sim.platform.now += 61_000;
    tick(&mut sim); // the firmware ticks every ~20 ms
    assert_eq!(
        last_close(&sim),
        Some(log::SESSION_EXPIRED),
        "closed as expired"
    );
    // 2^31 ms later the wrapped arithmetic would have looked "live" again.
    sim.platform.now = sim.platform.now.wrapping_add(1 << 31);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
}

#[test]
fn a_stale_sign_in_cant_open_a_session_after_uptime_wrap() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    sim.platform.now += 61_000;
    tick(&mut sim);
    sim.platform.now = sim.platform.now.wrapping_add(u32::MAX - 60_000);
    assert_eq!(sess(&mut sim, 0x01, &[])[0], 0);
    // A new PREPARE replaced the key; the old assertion must not be usable at all.
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
}

#[test]
fn parameters_hidden_in_strings_or_components_dont_count() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    type Edit = Box<dyn Fn(u32, u64, &str) -> String>;
    let tricks: Vec<Edit> = vec![
        // `created` smuggled inside a tag string; no real `created`.
        Box::new(|n, c, k| {
            format!(
                "\"@method\": POST\n\"@signature-params\": (\"@method\");nonce=\"{n}\";keyid=\"{k}\";alg=\"ecdsa-p256-sha256\";tag=\";created={c}\""
            )
        }),
        // All four as parameters of a component, none on the signature.
        Box::new(|n, c, k| {
            format!(
                "\"@method\": POST\n\"@signature-params\": (\"@method\";created={c};nonce=\"{n}\";keyid=\"{k}\";alg=\"ecdsa-p256-sha256\")"
            )
        }),
        // Unknown parameter.
        Box::new(|n, c, k| format!("{};bogus=1", base(&n.to_string(), &c.to_string(), k))),
        // Trailing junk after the parameters.
        Box::new(|n, c, k| format!("{} ", base(&n.to_string(), &c.to_string(), k))),
    ];
    for (i, edit) in tricks.iter().enumerate() {
        assert_eq!(sign(&mut sim, &o, edit).0, session_err::PARAMS, "trick {i}");
    }
    // Optional expires/tag are fine.
    let ok = sign(&mut sim, &o, |n, c, k| {
        format!(
            "{};expires={};tag=\"app\"",
            base(&n.to_string(), &c.to_string(), k),
            c + 300
        )
    });
    assert_eq!(ok.0, 0);
}

#[test]
fn the_session_origin_must_belong_to_the_signed_in_site() {
    // Another site's origin, though the host computed a matching hash.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_as(
        &mut sim,
        900,
        "webauthn.get",
        true,
        "https://bank.example",
        "",
    );
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
    // Lookalike suffix (not at a label boundary).
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_as(
        &mut sim,
        900,
        "webauthn.get",
        true,
        "https://evilapp.hidhop.test",
        "",
    );
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
    // Plain http for a real site.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_as(
        &mut sim,
        900,
        "webauthn.get",
        true,
        "http://app.hidhop.test",
        "",
    );
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
    // A cross-origin iframe.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_as(
        &mut sim,
        900,
        "webauthn.get",
        true,
        ORIGIN,
        r#","topOrigin":"https://other.example""#,
    );
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NOT_AUTHORIZED]
    );
    // A subdomain of the RP, with a port, is fine.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_as(
        &mut sim,
        900,
        "webauthn.get",
        true,
        "https://api.app.hidhop.test:8443",
        "",
    );
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
}

// ---- Fast signing: precomputed halves, one-shot SIGN, pre-issued values ----

fn open(sim: &mut Sim) -> Opened {
    let (mut o, cdj) = sign_in(sim, 900, "webauthn.get", true);
    assert_eq!(activate(sim, &mut o, &cdj)[0], 0);
    o
}

#[test]
fn precomputed_signatures_verify_and_are_used_once() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    // Fill the pool while "idle".
    let mut filled = 0;
    while sim.auth.session_precompute(&mut sim.platform) {
        filled += 1;
    }
    assert_eq!(filled, PRESIG_POOL);
    assert_eq!(sim.auth.session_pool_len(), PRESIG_POOL);
    let mut rs = std::collections::HashSet::new();
    for i in 0..PRESIG_POOL + 3 {
        // The last 3 run with an empty pool (computed inline): same result.
        let (st, sig, text) = sign(&mut sim, &o, |n, c, k| {
            base(&n.to_string(), &c.to_string(), k)
        });
        assert_eq!(st, 0, "request {i}");
        let sig = Signature::from_slice(&sig).unwrap();
        o.key.verify(text.as_bytes(), &sig).expect("verifies");
        assert!(sig.normalize_s().is_none(), "low-S");
        assert!(
            rs.insert(sig.r().to_bytes().to_vec()),
            "a fresh k for every signature"
        );
    }
    assert_eq!(sim.auth.session_pool_len(), 0);
    // Closing wipes whatever was precomputed.
    while sim.auth.session_precompute(&mut sim.platform) {}
    assert_eq!(hsess(&mut sim, &o, 0x06, &[]), vec![0]);
    assert_eq!(sim.auth.session_pool_len(), 0);
    assert!(
        !sim.auth.session_precompute(&mut sim.platform),
        "no session, no work"
    );
}

#[test]
fn one_shot_sign_with_pre_issued_values() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    // First request: BEGIN + SIGN (one message with the whole base).
    let r = hsess(&mut sim, &o, 0x03, &[]);
    let mut nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let mut created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    let sidhex = hex(&o.sid);
    for _ in 0..5 {
        let text = base(&nonce.to_string(), &created.to_string(), &sidhex);
        let f = hsess(&mut sim, &o, 0x08, text.as_bytes());
        assert_eq!(f[0], 0);
        assert_eq!(f.len(), 77);
        let sig = Signature::from_slice(&f[1..65]).unwrap();
        o.key.verify(text.as_bytes(), &sig).expect("verifies");
        // The reply pre-issues the next request's nonce and time.
        let next = u32::from_le_bytes(f[65..69].try_into().unwrap());
        assert_eq!(next, nonce + 1);
        let issued_created = u64::from_le_bytes(f[69..77].try_into().unwrap());
        assert!(issued_created >= created, "created never goes backwards");
        // Re-sending the same (now used) nonce is refused.
        assert_eq!(
            hsess(&mut sim, &o, 0x08, text.as_bytes()),
            vec![session_err::PARAMS]
        );
        // ...which also consumed the pending values: BEGIN again.
        let r = hsess(&mut sim, &o, 0x03, &[]);
        nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
        created = u64::from_le_bytes(r[5..13].try_into().unwrap());
        assert!(nonce > next);
    }
    // SIGN with nothing issued is refused.
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let text = base("1", &SERVER_TIME.to_string(), &hex(&o.sid));
    assert_eq!(
        hsess(&mut sim, &o, 0x08, text.as_bytes()),
        vec![session_err::NO_SESSION]
    );
}

/// ACTIVATE writes the session's record first: if it cannot, the session is
/// cleared and signs nothing. A signature the log cannot count is not made.
#[test]
fn a_session_without_its_record_signs_nothing() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    sim.platform.log_fail = true;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::LOG]
    );
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );

    let mut sim = Sim::new();
    let o = open(&mut sim);
    sim.platform.log_fail = true;
    let (status, signature, _) = sign(&mut sim, &o, |n, c, k| {
        base(&n.to_string(), &c.to_string(), k)
    });
    assert_eq!(status, session_err::LOG);
    assert!(signature.is_empty(), "nothing signed");
    sim.platform.log_fail = false;
    let (status, _, _) = sign(&mut sim, &o, |n, c, k| {
        base(&n.to_string(), &c.to_string(), k)
    });
    assert_eq!(status, 0);
}

#[test]
fn a_key_slot_change_ends_the_session_and_the_last_press() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    assert!(sim.auth.session_active(sim.platform.now));
    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Done);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert!(sim
        .platform
        .log
        .iter()
        .any(|l| matches!(l, Log::SessionClose(log::SESSION_CLOSED))));
    // The press that opened it cannot open another.
    assert_ne!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
}

#[test]
fn a_reset_ends_the_session() {
    let mut sim = Sim::new();
    open(&mut sim);
    sim.platform.now = 5_000;
    assert!(sim.auth.session_active(sim.platform.now));
    assert_eq!(
        sim.raw(&[7], false, None),
        [hidhop_authenticator::NEED_TOUCH]
    );
    assert_eq!(sim.raw(&[7], true, None), [0]);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert!(sim
        .platform
        .log
        .iter()
        .any(|l| matches!(l, Log::SessionClose(log::SESSION_CLOSED))));
}

// ---- Regression tests for the 2026-12-05 review ----

const TARGET: &str = "https://app.hidhop.test/api/transfer";
const LIST: &str = "\"@method\" \"@target-uri\" \"content-digest\"";

/// A signature base with these component lines, this inner list, the issued
/// parameters, and `extra` after them.
fn base_with(lines: &[(&str, &str)], list: &str, n: u32, c: u64, k: &str, extra: &str) -> String {
    let mut s = String::new();
    for (name, value) in lines {
        s.push_str(&format!("\"{name}\": {value}\n"));
    }
    s.push_str(&format!(
        "\"@signature-params\": ({list});created={c};nonce=\"{n}\";keyid=\"{k}\";alg=\"ecdsa-p256-sha256\"{extra}"
    ));
    s
}

fn plain(n: u32, c: u64, k: &str) -> String {
    base(&n.to_string(), &c.to_string(), k)
}

#[test]
fn the_session_id_is_derived_from_its_key() {
    let mut sim = Sim::new();
    let p = sess(&mut sim, 0x01, &[]);
    assert_eq!(p[0], 0);
    assert_eq!(&p[1..9], &Sha256::digest(&p[9..73])[..8]);
}

#[test]
fn a_tag_cannot_carry_a_second_nonce_or_time() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    // The line from the review: the stick's own values, then a tag that a
    // verifier splitting on `;` would read as a later nonce and time.
    let attack = |n: u32, c: u64, k: &str| {
        format!(
            "{};tag=\"x;created=1999999999;nonce=4000000000\"",
            plain(n, c, k)
        )
    };
    assert_eq!(sign(&mut sim, &o, attack).0, session_err::PARAMS);
    // Nothing that could be taken for syntax, and not empty.
    for tag in ["a=b", "a\\\"b", "a\\\\b", "a b", "a,b", ""] {
        let edit = |n: u32, c: u64, k: &str| format!("{};tag=\"{tag}\"", plain(n, c, k));
        assert_eq!(
            sign(&mut sim, &o, edit).0,
            session_err::PARAMS,
            "tag {tag:?}"
        );
    }
    // A parameter given twice is refused, even a harmless one.
    for extra in [
        ";tag=\"a\";tag=\"b\"",
        ";expires=1999999999;expires=1999999999",
        ";alg=\"ecdsa-p256-sha256\"",
    ] {
        let edit = |n: u32, c: u64, k: &str| format!("{}{extra}", plain(n, c, k));
        assert_eq!(sign(&mut sim, &o, edit).0, session_err::PARAMS, "{extra}");
    }
    let ok = |n: u32, c: u64, k: &str| format!("{};tag=\"app-v1:/x_y.Z9\"", plain(n, c, k));
    assert_eq!(sign(&mut sim, &o, ok).0, 0);
}

#[test]
fn the_base_must_declare_exactly_its_components() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let m = ("@method", "POST");
    let t = ("@target-uri", TARGET);
    let d = ("content-digest", "sha-256=:abc=:");
    type Case = (
        Vec<(&'static str, &'static str)>,
        &'static str,
        &'static str,
    );
    let cases: Vec<Case> = vec![
        (vec![], "", "nothing covered"),
        (vec![m, t, d], "", "lines, but an empty list"),
        (
            vec![m, d],
            "\"@method\" \"content-digest\"",
            "no @target-uri",
        ),
        (
            vec![t, d],
            "\"@target-uri\" \"content-digest\"",
            "no @method",
        ),
        (
            vec![m, t, d],
            "\"@method\" \"@target-uri\"",
            "a line the list doesn't name",
        ),
        (vec![m, t], LIST, "a listed line missing"),
        (vec![t, m, d], LIST, "lines in another order"),
        (
            vec![m, t, d, d],
            "\"@method\" \"@target-uri\" \"content-digest\" \"content-digest\"",
            "a component twice",
        ),
        (
            vec![m, t, ("@signature-params", "x")],
            "\"@method\" \"@target-uri\" \"@signature-params\"",
            "@signature-params covered",
        ),
        (
            vec![m, t, ("Content-Digest", "x")],
            "\"@method\" \"@target-uri\" \"Content-Digest\"",
            "an upper-case name",
        ),
        (
            vec![m, t, d],
            "\"@method\";req \"@target-uri\" \"content-digest\"",
            "a parameter on a component",
        ),
        (
            vec![m, t, d],
            "\"@method\" \"@target-uri\"\"content-digest\"",
            "items not separated",
        ),
        (
            vec![m, t, d],
            "@method \"@target-uri\" \"content-digest\"",
            "a token, not a string",
        ),
        (
            vec![m, t, ("content-digest", "a\tb")],
            LIST,
            "a control character in a value",
        ),
    ];
    for (lines, list, why) in &cases {
        let edit = |n: u32, c: u64, k: &str| base_with(lines, list, n, c, k, "");
        assert_eq!(sign(&mut sim, &o, edit).0, session_err::PARAMS, "{why}");
    }
    // `expires` must come after `created`.
    for delta in [0i64, -60] {
        let edit =
            |n: u32, c: u64, k: &str| format!("{};expires={}", plain(n, c, k), c as i64 + delta);
        assert_eq!(sign(&mut sim, &o, edit).0, session_err::PARAMS, "{delta}");
    }
    // RFC 8941 spaces around and between items are fine, and so is an
    // empty value.
    let ok = |n: u32, c: u64, k: &str| {
        base_with(
            &[m, t, ("content-type", "")],
            " \"@method\"  \"@target-uri\" \"content-type\" ",
            n,
            c,
            k,
            "",
        )
    };
    let (st, sig, text) = sign(&mut sim, &o, ok);
    assert_eq!(st, 0);
    let sig = Signature::from_slice(&sig).unwrap();
    o.key.verify(text.as_bytes(), &sig).expect("verifies");
}

#[test]
fn only_requests_to_the_sessions_origin_are_signed() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let two = "\"@method\" \"@target-uri\"";
    for target in [
        "https://evil.test/api/transfer",
        "https://app.hidhop.test.evil.test/api",
        "https://app.hidhop.test@evil.test/api",
        "http://app.hidhop.test/api",
        "https://app.hidhop.test:8443/api",
        "https://APP.hidhop.test/api",
        "https://app.hidhop.test:0443/api",
        "https://app.hidhop.test:/api",
        "https://app.hidhop.test#top",
        // A fragment anywhere, not only straight after the host.
        "https://app.hidhop.test/api#frag",
        "https://app.hidhop.test?x#frag",
        "https://app.hidhop.test/api/transfer?a=b#",
        "https://app.hidhop.test/a#b/c",
        "/api/transfer",
        "app.hidhop.test/api",
        "",
    ] {
        let edit = |n: u32, c: u64, k: &str| {
            base_with(
                &[("@method", "POST"), ("@target-uri", target)],
                two,
                n,
                c,
                k,
                "",
            )
        };
        assert_eq!(
            sign(&mut sim, &o, edit).0,
            session_err::NOT_AUTHORIZED,
            "{target:?}"
        );
    }
    // The default port written out, a query, no path: the same origin.
    for target in [
        "https://app.hidhop.test:443/api",
        "https://app.hidhop.test/?q=1",
        "https://app.hidhop.test?q=1",
        "https://app.hidhop.test",
    ] {
        let edit = |n: u32, c: u64, k: &str| {
            base_with(
                &[("@method", "GET"), ("@target-uri", target)],
                two,
                n,
                c,
                k,
                "",
            )
        };
        assert_eq!(sign(&mut sim, &o, edit).0, 0, "{target:?}");
    }

    // A session opened on a port signs for that port only.
    let mut sim = Sim::new();
    let origin = "https://api.app.hidhop.test:8443";
    let (mut o, cdj) = sign_in_as(&mut sim, 900, "webauthn.get", true, origin, "");
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    for (target, want) in [
        ("https://api.app.hidhop.test:8443/x", 0),
        ("https://api.app.hidhop.test/x", session_err::NOT_AUTHORIZED),
        (
            "https://app.hidhop.test:8443/x",
            session_err::NOT_AUTHORIZED,
        ),
    ] {
        let edit = |n: u32, c: u64, k: &str| {
            base_with(
                &[("@method", "GET"), ("@target-uri", target)],
                two,
                n,
                c,
                k,
                "",
            )
        };
        assert_eq!(sign(&mut sim, &o, edit).0, want, "{target}");
    }
}

/// The vector shared with the reference verifiers' tests
/// (tests/signing/verifier_test.py), for any implementation of the protocol
/// to check against: frames carry integers little-endian, the challenge
/// big-endian.
#[test]
fn the_challenge_matches_the_shared_test_vector() {
    let nonce: Vec<u8> = (0x00..=0x0f).collect();
    let mut public = [0u8; 64];
    for (k, b) in public.iter_mut().enumerate() {
        *b = 0x40 + k as u8;
    }
    let want = "47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81";
    assert_eq!(hex(&challenge(&nonce, &public, 900, 1_767_225_600)), want);
    assert_eq!(
        hex(&expected_challenge(&nonce, &public, 900, 1_767_225_600)),
        want
    );
    // The v1 layout (no time, the v1 tag) is a different challenge.
    let mut v1 = Sha256::new();
    v1.update(b"hidhop-session-v1");
    v1.update(&nonce);
    v1.update(public);
    v1.update(900u32.to_be_bytes());
    assert_ne!(hex(&v1.finalize()), want);
}

#[test]
fn the_servers_time_fixes_the_session_clock() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    // `created` is the server's time from the challenge plus the stick's
    // uptime since ACTIVATE; BEGIN carries nothing from the host.
    assert_eq!(begin_created(&mut sim, &o), SERVER_TIME);
    sim.platform.now += 5_500;
    assert_eq!(begin_created(&mut sim, &o), SERVER_TIME + 5);
    let (st, _, text) = sign(&mut sim, &o, plain);
    assert_eq!(st, 0);
    assert!(text.contains(&format!("created={};", SERVER_TIME + 5)));

    // A BEGIN still carrying a host time (a v1 page) is refused, not
    // misread, and issues nothing.
    let mut sim = Sim::new();
    let o = open(&mut sim);
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &(SERVER_TIME + 6 * 3600).to_le_bytes()),
        vec![session_err::INVALID]
    );
    assert_eq!(hsess(&mut sim, &o, 0x03, &[0]), vec![session_err::INVALID]);
    let text = plain(1, SERVER_TIME, &hex(&o.sid));
    assert_eq!(
        hsess(&mut sim, &o, 0x08, text.as_bytes()),
        vec![session_err::NO_SESSION],
        "nothing was issued"
    );
    assert!(sim.auth.session_active(sim.platform.now));

    // The server's time must be one that can be signed (an RFC 8941
    // integer, 1 to 15 digits).
    for bad in [0u64, 1_000_000_000_000_000] {
        let mut sim = Sim::new();
        let (o, cdj) = sign_in_bytes(&mut sim, 900, bad, true, |c| {
            format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#)
                .into_bytes()
        });
        assert_eq!(
            sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
            vec![session_err::CLOCK],
            "{bad}"
        );
        assert!(!sim.auth.session_active(sim.platform.now));
    }
    // The largest is fine.
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in_bytes(&mut sim, 900, 999_999_999_999_999, true, |c| {
        format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#).into_bytes()
    });
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    assert_eq!(begin_created(&mut sim, &o), 999_999_999_999_999);
}

#[test]
fn issued_values_are_good_for_5_seconds() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let k = hex(&o.sid);
    let r = hsess(&mut sim, &o, 0x03, &[]);
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    // At 5 s: signed, and the next pair pre-issued.
    sim.platform.now += 5_000;
    let f = hsess(&mut sim, &o, 0x08, plain(nonce, created, &k).as_bytes());
    assert_eq!(f[0], 0);
    let nonce = u32::from_le_bytes(f[65..69].try_into().unwrap());
    let created = u64::from_le_bytes(f[69..77].try_into().unwrap());
    assert_eq!(created, SERVER_TIME + 5);
    // Held longer than 5 s: refused, nothing signed, and spent.
    sim.platform.now += 5_001;
    let text = plain(nonce, created, &k);
    assert_eq!(
        hsess(&mut sim, &o, 0x08, text.as_bytes()),
        vec![session_err::STALE]
    );
    assert_eq!(
        hsess(&mut sim, &o, 0x08, text.as_bytes()),
        vec![session_err::NO_SESSION]
    );
    // BEGIN again and it signs, dated now.
    let (st, _, text) = sign(&mut sim, &o, plain);
    assert_eq!(st, 0);
    assert!(text.contains(&format!("created={};", SERVER_TIME + 10)));
    // FINISH after DATA obeys the same limit.
    let r = hsess(&mut sim, &o, 0x03, &[]);
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    assert_eq!(
        hsess(&mut sim, &o, 0x04, plain(nonce, created, &k).as_bytes()),
        vec![0]
    );
    sim.platform.now += 5_001;
    assert_eq!(hsess(&mut sim, &o, 0x05, &[]), vec![session_err::STALE]);
}

#[test]
fn losing_the_transport_ends_the_session() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    while sim.auth.session_precompute(&mut sim.platform) {}
    assert_eq!(sim.auth.session_pool_len(), PRESIG_POOL);
    sim.auth.close_session_on_disconnect(&mut sim.platform);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(sim.auth.session_pool_len(), 0);
    assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
    assert_eq!(
        sign_status_after_close(&mut sim, &o),
        session_err::NO_SESSION
    );

    // A sign-in waiting to be activated can't be activated after it.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    sim.auth.close_session_on_disconnect(&mut sim.platform);
    assert_ne!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
}

fn sign_status_after_close(sim: &mut Sim, o: &Opened) -> u8 {
    let text = plain(1, SERVER_TIME, &hex(&o.sid));
    hsess(sim, o, 0x08, text.as_bytes())[0]
}

#[test]
fn a_repeating_generator_ends_the_session() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    sim.platform.repeat_random = true;
    // The pool takes one half; the next draw repeats its r: the pool is
    // emptied and the session ends (logged), so nothing more is signed with
    // a key from that generator.
    assert!(sim.auth.session_precompute(&mut sim.platform));
    assert_eq!(sim.auth.session_pool_len(), 1);
    assert!(!sim.auth.session_precompute(&mut sim.platform));
    assert_eq!(sim.auth.session_pool_len(), 0);
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
    assert_eq!(
        hsess(&mut sim, &o, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
}

/// A generator stuck in a cycle of 2 or 3 outputs: each r is caught on its
/// second appearance, before a k is used twice, and the session ends.
#[test]
fn a_generator_in_a_short_cycle_is_caught() {
    for period in [2u64, 3] {
        // Signing with an empty pool (each k drawn as the request arrives).
        let mut sim = Sim::new();
        let o = open(&mut sim);
        sim.platform.cycle_random = Some(period);
        let mut rs = std::collections::HashSet::new();
        for i in 0..period {
            let (st, sig, text) = sign(&mut sim, &o, plain);
            assert_eq!(st, 0, "period {period}, request {i}");
            let sig = Signature::from_slice(&sig).unwrap();
            o.key.verify(text.as_bytes(), &sig).expect("verifies");
            assert!(rs.insert(sig.r().to_bytes().to_vec()));
        }
        let (st, sig, _) = sign(&mut sim, &o, plain);
        assert_eq!(st, session_err::RANDOM, "period {period}");
        assert!(sig.is_empty(), "nothing signed");
        assert!(!sim.auth.session_active(sim.platform.now));
        assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
        assert_eq!(
            hsess(&mut sim, &o, 0x03, &[]),
            vec![session_err::NO_SESSION]
        );

        // Filling the pool while idle.
        let mut sim = Sim::new();
        let o = open(&mut sim);
        sim.platform.cycle_random = Some(period);
        for _ in 0..period {
            assert!(sim.auth.session_precompute(&mut sim.platform));
        }
        assert!(!sim.auth.session_precompute(&mut sim.platform));
        assert_eq!(sim.auth.session_pool_len(), 0);
        assert!(!sim.auth.session_active(sim.platform.now));
        assert_eq!(
            hsess(&mut sim, &o, 0x03, &[]),
            vec![session_err::NO_SESSION]
        );

        // Signing some from the pool, then drawing again: a repeat of an r
        // already used (no longer in the pool) is caught too.
        let mut sim = Sim::new();
        let o = open(&mut sim);
        sim.platform.cycle_random = Some(period);
        assert!(sim.auth.session_precompute(&mut sim.platform));
        let (st, _, _) = sign(&mut sim, &o, plain); // uses the pooled one
        assert_eq!(st, 0);
        for i in 1..period {
            let (st, _, _) = sign(&mut sim, &o, plain); // drawn inline
            assert_eq!(st, 0, "period {period}, inline {i}");
        }
        assert_eq!(sign(&mut sim, &o, plain).0, session_err::RANDOM);
        assert!(!sim.auth.session_active(sim.platform.now));
    }
}

#[test]
fn client_data_must_end_at_its_closing_brace() {
    let json = |challenge: &str, tail: &str| {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}{tail}"#
        )
    };
    for tail in ["x", "{}", ",", "}"] {
        let mut sim = Sim::new();
        let (o, cdj) = sign_in_with(&mut sim, 900, true, |c| json(c, tail));
        assert_eq!(
            sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
            vec![session_err::INVALID],
            "{tail:?}"
        );
    }
    // A trailing comma inside the object is refused too.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_with(&mut sim, 900, true, |c| {
        format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}",}}"#)
    });
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::INVALID]
    );
    // Whitespace after it is fine.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_with(&mut sim, 900, true, |c| json(c, " \r\n"));
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
}

// ---- The session handle (T1 of the R47 re-check) ----

/// Each op that needs the handle, with a body that would otherwise be fine.
fn handle_ops() -> Vec<(u8, Vec<u8>)> {
    let text = plain(1, SERVER_TIME, "0000000000000000");
    vec![
        (0x03, vec![]),
        (0x04, b"\"@method\": POST\n".to_vec()),
        (0x05, vec![]),
        (0x06, vec![]),
        (0x07, vec![]),
        (0x08, text.into_bytes()),
    ]
}

#[test]
fn a_message_without_the_handle_ends_an_open_session() {
    for (op, body) in handle_ops() {
        for attempt in 0..4 {
            let mut sim = Sim::new();
            let o = open(&mut sim);
            assert_eq!(sign(&mut sim, &o, plain).0, 0);
            let mut flipped = o.handle;
            flipped[HANDLE_LEN - 1] ^= 1;
            let msg: Vec<u8> = match attempt {
                0 => [&flipped[..], &body].concat(),      // one bit off
                1 => body.clone(),                        // no handle
                2 => o.handle[..HANDLE_LEN - 1].to_vec(), // cut short
                _ => vec![],                              // nothing
            };
            let logged = sim.platform.log.len();
            assert_eq!(
                sess(&mut sim, op, &msg),
                vec![session_err::NO_SESSION],
                "op {op:#x}, attempt {attempt}"
            );
            // The session ended, logged, and its handle is gone.
            assert!(!sim.auth.session_active(sim.platform.now), "op {op:#x}");
            assert_eq!(sim.platform.log.len(), logged + 1, "only the close");
            assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
            assert_eq!(sim.auth.session_pool_len(), 0);
            assert_eq!(
                hsess(&mut sim, &o, 0x07, &[]),
                vec![session_err::NO_SESSION]
            );
        }
    }
}

#[test]
fn without_an_open_session_a_wrong_handle_changes_nothing() {
    // Prepared and signed in, not yet activated: a stray message does not
    // spoil the session about to open.
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let logged = sim.platform.log.len();
    for (op, body) in handle_ops() {
        for attempt in [body.clone(), [[7u8; HANDLE_LEN].to_vec(), body].concat()] {
            assert_eq!(sess(&mut sim, op, &attempt), vec![session_err::NO_SESSION]);
        }
    }
    assert_eq!(sim.platform.log.len(), logged, "nothing logged");
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    assert_eq!(sign(&mut sim, &o, plain).0, 0);

    // No session at all.
    let mut sim = Sim::new();
    for (op, body) in handle_ops() {
        assert_eq!(sess(&mut sim, op, &body), vec![session_err::NO_SESSION]);
    }
    assert!(sim.platform.log.is_empty());
}

#[test]
fn each_session_gets_its_own_handle_and_prepare_ends_the_old_one() {
    let mut sim = Sim::new();
    let first = open(&mut sim);
    assert_eq!(sign(&mut sim, &first, plain).0, 0);
    // PREPARE needs no handle and ends the open session: logged, key and
    // handle wiped, neither reused nor shown in its answer.
    let p = sess(&mut sim, 0x01, &[]);
    assert_eq!(p[0], 0);
    assert_eq!(p.len(), 73);
    assert_ne!(&p[9..73], &first.public[..], "a new key");
    assert!(!p.windows(HANDLE_LEN).any(|w| w == first.handle));
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
    assert_eq!(
        hsess(&mut sim, &first, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
    // The new key opens a session only with a fresh sign-in and a press:
    // client data naming it, but not signed by the stick, is refused.
    let mut new_public = [0u8; 64];
    new_public.copy_from_slice(&p[9..73]);
    let unsigned = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#,
        b64url(&expected_challenge(
            &first.nonce,
            &new_public,
            first.ttl,
            first.server_time
        ))
    );
    let mut body = vec![first.nonce.len() as u8];
    body.extend(&first.nonce);
    body.extend(first.ttl.to_le_bytes());
    body.extend(first.server_time.to_le_bytes());
    body.extend(first.page_secret);
    body.extend(unsigned.as_bytes());
    assert_eq!(
        sess(&mut sim, 0x02, &body),
        vec![session_err::NOT_AUTHORIZED]
    );
    let second = open(&mut sim);
    assert_ne!(second.handle, first.handle);
    assert_eq!(sign(&mut sim, &second, plain).0, 0);
    assert_eq!(
        hsess(&mut sim, &first, 0x07, &[]),
        vec![session_err::NO_SESSION]
    );
    assert!(
        !sim.auth.session_active(sim.platform.now),
        "the old handle ended the new session"
    );
}

#[test]
fn a_handle_the_generator_cannot_make_opens_no_session() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let logged = sim.platform.log.len();
    sim.platform.fail_random = true;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::RANDOM]
    );
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(sim.platform.log.len(), logged, "no session record");
    // The prepared key went too, and the sign-in is spent.
    sim.platform.fail_random = false;
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::NO_SESSION]
    );
}

#[test]
fn the_handle_is_not_in_the_log() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    assert_eq!(sign(&mut sim, &o, plain).0, 0);
    assert_eq!(hsess(&mut sim, &o, 0x06, &[]), vec![0]);
    // Nothing the log was told holds the handle's bytes in a row.
    let needle = format!("{:?}", &o.handle[..]);
    let needle = &needle[1..needle.len() - 1];
    assert!(!format!("{:?}", sim.platform.log).contains(needle));
}

// ---- Client data a strict JSON parser refuses (T7 of the R47 re-check) ----

#[test]
fn client_data_must_be_strict_json() {
    let with = |extra: &str| {
        let extra = extra.to_string();
        move |c: &str| {
            format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}",{extra}}}"#)
                .into_bytes()
        }
    };
    let deep_ok = format!("\"x\":{}1{}", "[".repeat(8), "]".repeat(8));
    let too_deep = format!("\"x\":{}1{}", "[".repeat(9), "]".repeat(9));
    for (extra, why) in [
        ("\"x\":abc", "a bare word"),
        ("\"x\":tru", "a cut-short literal"),
        ("\"x\":truex", "a literal with more after it"),
        ("\"x\":nul", "a cut-short null"),
        ("\"x\":01", "a leading zero"),
        ("\"x\":-01", "a negative leading zero"),
        ("\"x\":1.", "a fraction without digits"),
        ("\"x\":.5", "a number starting with a dot"),
        ("\"x\":+1", "a plus sign"),
        ("\"x\":-", "a lone minus"),
        ("\"x\":1e", "an exponent without digits"),
        ("\"x\":1e+", "an exponent sign without digits"),
        ("\"x\":0x10", "hex"),
        ("\"x\":\"a\tb\"", "a tab in a string"),
        ("\"x\":\"a\u{1}b\"", "a control character in a string"),
        ("\"x\":\"a\\qb\"", "an unknown escape"),
        ("\"x\":\"\\u12\"", "a short \\u escape"),
        ("\"x\":\"\\u12g4\"", "a \\u escape with a non-hex digit"),
        ("\"x\":\"\\ud800\"", "a lone high surrogate"),
        ("\"x\":\"\\uDBFFx\"", "a high surrogate followed by text"),
        (
            "\"x\":\"\\ud800\\u0041\"",
            "a high surrogate followed by a non-surrogate",
        ),
        ("\"x\":\"\\ud800\\ud800\"", "two high surrogates"),
        ("\"x\":\"\\udc00\"", "a lone low surrogate"),
        ("\"x\":\"\\uDFFF\\uD800\"", "a pair in the wrong order"),
        ("\"x\":\"abc", "an unterminated string"),
        ("\"x\":[1}", "mismatched brackets"),
        ("\"x\":{\"a\":1]", "mismatched braces"),
        ("\"x\":[1,]", "a trailing comma in an array"),
        ("\"x\":{\"a\":1,}", "a trailing comma in an object"),
        ("\"x\":[1 2]", "array items without a comma"),
        ("\"x\":{\"a\" 1}", "a member without a colon"),
        ("\"x\":{a:1}", "an unquoted member name"),
        ("\"x\":[[1]", "an unclosed array"),
        ("\"x\":'a'", "single quotes"),
        ("'x':1", "a single-quoted key"),
        ("\"x\":1,,\"y\":2", "two commas"),
        (too_deep.as_str(), "nesting deeper than 8"),
    ] {
        let mut sim = Sim::new();
        let (o, cdj) = sign_in_bytes(&mut sim, 900, SERVER_TIME, true, with(extra));
        assert_eq!(
            sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
            vec![session_err::INVALID],
            "{why}: {extra}"
        );
    }
    // Not UTF-8.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_bytes(&mut sim, 900, SERVER_TIME, true, |c| {
        let mut v = with("\"x\":\"")(c);
        v.truncate(v.len() - 1);
        v.extend_from_slice(b"\xff\"}");
        v
    });
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::INVALID],
        "not UTF-8"
    );
    // A control character in a value the stick reads.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_bytes(&mut sim, 900, SERVER_TIME, true, |c| {
        format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{c}\",\"origin\":\"{ORIGIN}\u{7}\"}}")
            .into_bytes()
    });
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::INVALID],
        "control character in origin"
    );

    // Well-formed members of every kind are skipped and accepted.
    for extra in [
        r#""n":[0,-0,1.5,-2.25e10,3E-2,4e+1,12345678901234567890]"#,
        r#""s":"esc \" \\ \/ \b \f \n \r \t \u00e9 \uD83D\uDE00 é""#,
        r#""l":[true,false,null],"o":{},"a":[],"e":{"k":[{"j":{}}]}"#,
        " \"w\" : \t[ 1 , { \"k\" : \"v\" } ] ",
        deep_ok.as_str(),
    ] {
        let mut sim = Sim::new();
        let (mut o, cdj) = sign_in_bytes(&mut sim, 900, SERVER_TIME, true, with(extra));
        assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0, "{extra}");
    }
}

// ---- Review of session v2: the page's secret (V1) and the generator (V4) ----

#[test]
fn the_handle_matches_the_shared_test_vector() {
    let page_secret: Vec<u8> = (0xa0..=0xaf).collect();
    let stick_half: [u8; HANDLE_LEN] = core::array::from_fn(|i| 0xb0 + i as u8);
    let want = "de4b9d57e7d0d006b5b40c5568a95364";
    assert_eq!(hex(&handle(&page_secret, &stick_half)), want);
    assert_eq!(hex(&expected_handle(&page_secret, &stick_half)), want);
}

/// Whatever reads ACTIVATE's answer in the page's place (a later holder of
/// the port) has the stick's half, not the handle: using the half ends the
/// session like any wrong handle.
#[test]
fn activates_answer_does_not_hold_the_handle() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let a = activate(&mut sim, &mut o, &cdj);
    assert_eq!(a[0], 0);
    assert!(!a.windows(HANDLE_LEN).any(|w| w == o.handle));
    assert!(!a.windows(PAGE_SECRET_LEN).any(|w| w == o.page_secret));
    let mut thief = o;
    thief.handle.copy_from_slice(&a[5..5 + HANDLE_LEN]);
    assert_eq!(
        hsess(&mut sim, &thief, 0x03, &[]),
        vec![session_err::NO_SESSION]
    );
    assert!(!sim.auth.session_active(sim.platform.now));
}

/// Two pages with different secrets get different handles from the same
/// stick half: the handle depends on the secret.
#[test]
fn the_handle_depends_on_the_pages_secret() {
    let half = [0x42u8; HANDLE_LEN];
    assert_ne!(
        handle(b"page-secret-0001", &half),
        handle(b"page-secret-0002", &half)
    );
}

#[test]
fn a_page_secret_of_one_repeated_byte_is_refused() {
    let mut sim = Sim::new();
    let (mut o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    for bad in [[0u8; PAGE_SECRET_LEN], [0x41; PAGE_SECRET_LEN]] {
        o.page_secret = bad;
        assert_eq!(
            sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
            vec![session_err::INVALID]
        );
    }
    // Refused before anything was spent: a real secret still opens it.
    o.page_secret = PAGE_SECRET;
    assert_eq!(activate(&mut sim, &mut o, &cdj)[0], 0);
    assert_eq!(sign(&mut sim, &o, plain).0, 0);
}

/// A generator already cycling when PREPARE draws the key (VP3 of the
/// review): the key comes round as a k after a few signatures. That
/// signature would have r equal to the public key's x and give the key
/// away; it is refused and the session ends. No signature returned shares
/// an r with another or has the public key's x as its r.
#[test]
fn a_generator_cycling_since_before_prepare_never_signs_with_the_key_as_k() {
    for period in 2u64..=9 {
        let mut sim = Sim::new();
        let (mut o, cdj) = sign_in_hooked(
            &mut sim,
            900,
            SERVER_TIME,
            true,
            |c| {
                format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#)
                    .into_bytes()
            },
            |sim| sim.platform.cycle_random = Some(period),
        );
        let a = activate(&mut sim, &mut o, &cdj);
        if a[0] != 0 {
            // The stick's draw met the key's in the cycle: the draw check
            // refused it, and no session opened.
            assert_eq!(a, vec![session_err::RANDOM], "period {period}");
            assert!(!sim.auth.session_active(sim.platform.now));
            continue;
        }
        let own_x = o.public[..32].to_vec();
        let mut rs = std::collections::HashSet::new();
        let mut ended = false;
        for i in 0..3 * period + 3 {
            let (st, sig, text) = sign(&mut sim, &o, plain);
            if st != 0 {
                assert_eq!(st, session_err::RANDOM, "period {period}, request {i}");
                assert!(sig.is_empty());
                ended = true;
                break;
            }
            let sig = Signature::from_slice(&sig).unwrap();
            o.key.verify(text.as_bytes(), &sig).expect("verifies");
            let r = sig.r().to_bytes().to_vec();
            assert_ne!(r, own_x, "period {period}: k was the session key");
            assert!(rs.insert(r), "period {period}: an r repeated");
        }
        assert!(ended, "period {period}: the cycle was never caught");
        assert!(!sim.auth.session_active(sim.platform.now));
        assert_eq!(last_close(&sim), Some(log::SESSION_CLOSED));
    }
}

/// The same with the pool filled while idle: the k that is the key is
/// caught when it is precomputed, before any request.
#[test]
fn a_cycle_since_before_prepare_is_caught_while_filling_the_pool() {
    for period in 2u64..=9 {
        let mut sim = Sim::new();
        let (mut o, cdj) = sign_in_hooked(
            &mut sim,
            900,
            SERVER_TIME,
            true,
            |c| {
                format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#)
                    .into_bytes()
            },
            |sim| sim.platform.cycle_random = Some(period),
        );
        if activate(&mut sim, &mut o, &cdj)[0] != 0 {
            continue; // as above: no session opened
        }
        let mut worked = 0;
        while sim.auth.session_precompute(&mut sim.platform) {
            worked += 1;
            assert!(worked <= PRESIG_POOL, "period {period}");
        }
        assert!(
            !sim.auth.session_active(sim.platform.now),
            "period {period}: the session should have ended"
        );
        assert_eq!(sim.auth.session_pool_len(), 0);
    }
}

/// A generator that gives the same draw twice in a row fails the draw
/// check: no session opens, and none will until the stick restarts.
#[test]
fn a_stuck_generator_opens_no_session_until_restart() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in_hooked(
        &mut sim,
        900,
        SERVER_TIME,
        true,
        |c| {
            format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#)
                .into_bytes()
        },
        |sim| sim.platform.repeat_random = true,
    );
    let logged = sim.platform.log.len();
    assert_eq!(
        sess(&mut sim, 0x02, &activate_body(&o, &cdj)),
        vec![session_err::RANDOM]
    );
    assert!(!sim.auth.session_active(sim.platform.now));
    assert_eq!(sim.platform.log.len(), logged, "no session record");
    // Still refused once the generator looks healthy again.
    sim.platform.repeat_random = false;
    assert_eq!(sess(&mut sim, 0x01, &[]), vec![session_err::RANDOM]);
    // A restart (a new authenticator) starts the check afresh.
    let mut sim = Sim::new();
    let o = open(&mut sim);
    assert_eq!(sign(&mut sim, &o, plain).0, 0);
}

/// A generator whose draws are one repeated byte fails the draw check at
/// PREPARE: no key is made from it.
#[test]
fn a_draw_of_one_repeated_byte_makes_no_key() {
    let mut sim = Sim::new();
    sim.platform.constant_random = Some(0x00);
    assert_eq!(sess(&mut sim, 0x01, &[]), vec![session_err::RANDOM]);
}

/// A generator cycling through a few values across sessions: without a
/// memory of draws across sessions, a later session's key or k could be an
/// earlier session's k, and one signature would give that key away. Over
/// all the sessions, no r of a returned signature repeats or equals any
/// session key's x: no k is used twice and no k is a session key. Once the
/// draw check fails, no session opens again.
#[test]
fn a_generator_cycling_across_sessions_never_reuses_a_draw() {
    let cdj_for = |c: &str| {
        format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#).into_bytes()
    };
    let mut reopened = Vec::new();
    for period in 2u64..=60 {
        let mut sim = Sim::new();
        let reg = registration(&sim.ok(0x01, Some(&Make::new(RP, b"user").body())));
        sim.platform.cycle_random = Some(period);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let mut refused = false;
        // Few signatures per session, so that the repeat usually falls in a
        // later session than the value it repeats.
        for round in 0..4 {
            let p = sess(&mut sim, 0x01, &[]);
            if p[0] != 0 {
                assert_eq!(
                    p,
                    vec![session_err::RANDOM],
                    "period {period}, round {round}"
                );
                refused = true;
                break;
            }
            let (mut o, cdj) =
                sign_in_prepared(&mut sim, &reg.id, &p, 900, SERVER_TIME, true, cdj_for);
            seen.push(o.public[..32].to_vec());
            let a = activate(&mut sim, &mut o, &cdj);
            if a[0] != 0 {
                assert_eq!(
                    a,
                    vec![session_err::RANDOM],
                    "period {period}, round {round}"
                );
                refused = true;
                break;
            }
            for _ in 0..period / 2 {
                let (st, sig, text) = sign(&mut sim, &o, plain);
                if st != 0 {
                    assert_eq!(st, session_err::RANDOM, "period {period}, round {round}");
                    assert!(!sim.auth.session_active(sim.platform.now));
                    refused = true;
                    break;
                }
                let sig = Signature::from_slice(&sig).unwrap();
                o.key.verify(text.as_bytes(), &sig).expect("verifies");
                seen.push(sig.r().to_bytes().to_vec());
            }
            if refused {
                break;
            }
            sim.auth.close_session_by_user(&mut sim.platform);
        }
        // A reused k first: that is what gives a key away.
        let distinct: std::collections::HashSet<_> = seen.iter().collect();
        assert_eq!(
            distinct.len(),
            seen.len(),
            "period {period}: a k was used twice or was a session key"
        );
        assert!(refused, "period {period}: the cycle was never caught");
        // Sticky: nothing opens again until a restart.
        sim.platform.cycle_random = None;
        if sess(&mut sim, 0x01, &[]) != vec![session_err::RANDOM] {
            reopened.push(period);
        }
    }
    assert!(
        reopened.is_empty(),
        "a session opened again after the check failed, periods {reopened:?}"
    );
}
