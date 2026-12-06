// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Continuous request signing: sessions opened by a FIDO2 sign-in.
mod common;
use common::*;
use hidhop_authenticator::session_consts::PRESIG_POOL;
use hidhop_authenticator::{log, SlotOp, SlotResult};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://app.hidhop.test";
const RP: &str = "app.hidhop.test";
const HOST_TIME: u64 = 1_794_200_000;

fn sess(sim: &mut Sim, op: u8, body: &[u8]) -> Vec<u8> {
    let mut input = vec![op];
    input.extend_from_slice(body);
    let mut out = [0u8; 256];
    let n = sim
        .auth
        .process_session(&mut sim.platform, &input, 0, &mut out);
    out[..n].to_vec()
}

fn sess_clock(sim: &mut Sim, op: u8, body: &[u8], dongle_unix: u64) -> Vec<u8> {
    let mut input = vec![op];
    input.extend_from_slice(body);
    let mut out = [0u8; 256];
    let n = sim
        .auth
        .process_session(&mut sim.platform, &input, dongle_unix, &mut out);
    out[..n].to_vec()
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
    key: VerifyingKey,
    nonce: Vec<u8>,
    ttl: u32,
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
    let reg = registration(&sim.ok(0x01, Some(&Make::new(RP, b"user").body())));
    let p = sess(sim, 0x01, &[]);
    assert_eq!(p[0], 0, "prepare");
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&p[1..9]);
    let public = p[9..73].to_vec();
    let mut point = vec![4u8];
    point.extend(&public);
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();

    let nonce = vec![0x5a; 32];
    let mut ch = Sha256::new();
    ch.update(b"hidhop-session-v1");
    ch.update(&nonce);
    ch.update(&public);
    ch.update(ttl.to_be_bytes());
    let challenge = b64url(&ch.finalize());
    let cdj = client_data(&challenge);
    let hash = Sha256::digest(cdj.as_bytes()).to_vec();
    let mut body = vec![
        (u(1), t(RP)),
        (u(2), b(&hash)),
        (u(3), V::A(vec![descriptor(&reg.id)])),
    ];
    if !up {
        body.push((u(5), m(vec![(t("up"), V::Bool(false))])));
    }
    sim.ok(0x02, Some(&m(body)));
    (
        Opened {
            sid,
            key,
            nonce,
            ttl,
        },
        cdj.into_bytes(),
    )
}

fn activate_body(o: &Opened, cdj: &[u8]) -> Vec<u8> {
    let mut a = vec![o.nonce.len() as u8];
    a.extend(&o.nonce);
    a.extend(o.ttl.to_le_bytes());
    a.extend(cdj);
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
    let r = sess(sim, 0x03, &HOST_TIME.to_le_bytes());
    assert_eq!(r[0], 0, "begin");
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    assert_eq!(&r[13..21], &o.sid);
    let text = edit(nonce, created, &hex(&o.sid));
    for chunk in text.as_bytes().chunks(100) {
        assert_eq!(sess(sim, 0x04, chunk), vec![0]);
    }
    let f = sess(sim, 0x05, &[]);
    (f[0], f.get(1..65).unwrap_or(&[]).to_vec(), text)
}

#[test]
fn a_sign_in_opens_a_session_that_signs_verifiable_requests() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    let a = sess(&mut sim, 0x02, &activate_body(&o, &cdj));
    assert_eq!(a[0], 0, "activate");
    assert_eq!(u32::from_le_bytes(a[1..5].try_into().unwrap()), 900);
    assert_eq!(&a[5..], ORIGIN.as_bytes());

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
    let info = sess(&mut sim, 0x07, &[]);
    assert_eq!(info[1], 1);
    assert_eq!(u32::from_le_bytes(info[6..10].try_into().unwrap()), 3);

    // The log: one open record for the session's origin, a count before
    // each of the three signatures, and the close on the same record.
    assert_eq!(sess(&mut sim, 0x06, &[]), vec![0]);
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
    assert_eq!(
        sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes()),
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
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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

fn begin_created(sim: &mut Sim, host: u64, dongle_unix: u64) -> u64 {
    let r = sess_clock(sim, 0x03, &host.to_le_bytes(), dongle_unix);
    assert_eq!(r[0], 0, "begin");
    u64::from_le_bytes(r[5..13].try_into().unwrap())
}

#[test]
fn clock_expiry_and_button() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 60, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
    // The dongle's own clock wins over the host's when it has one.
    assert_eq!(
        begin_created(&mut sim, HOST_TIME, HOST_TIME + 500),
        HOST_TIME + 500
    );
    // Once fixed, the session's clock runs on the stick's uptime: neither a
    // later host time nor a later phone time moves it.
    sim.platform.now += 2_000;
    assert_eq!(begin_created(&mut sim, HOST_TIME + 100, 0), HOST_TIME + 502);
    assert_eq!(
        begin_created(&mut sim, HOST_TIME, HOST_TIME + 9_000),
        HOST_TIME + 502
    );
    // Expiry closes the session (audited as expired), so it's simply gone.
    sim.platform.now += 61_000;
    assert_eq!(
        sess(&mut sim, 0x03, &(HOST_TIME + 600).to_le_bytes()),
        vec![session_err::NO_SESSION]
    );
    assert_eq!(last_close(&sim), Some(log::SESSION_EXPIRED));

    // A button press closes it.
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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

/// Sends any session message (INFO) so the authenticator runs its tick.
fn tick(sim: &mut Sim) {
    sess(sim, 0x07, &[]);
}

#[test]
fn an_expired_session_stays_closed_across_uptime_wrap() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 60, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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
        sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes()),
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
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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
    let (o, cdj) = sign_in(sim, 900, "webauthn.get", true);
    assert_eq!(sess(sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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
    assert_eq!(sess(&mut sim, 0x06, &[]), vec![0]);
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
    let r = sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes());
    let mut nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let mut created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    let sidhex = hex(&o.sid);
    for _ in 0..5 {
        let text = base(&nonce.to_string(), &created.to_string(), &sidhex);
        let f = sess(&mut sim, 0x08, text.as_bytes());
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
            sess(&mut sim, 0x08, text.as_bytes()),
            vec![session_err::PARAMS]
        );
        // ...which also consumed the pending values: BEGIN again.
        let r = sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes());
        nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
        created = u64::from_le_bytes(r[5..13].try_into().unwrap());
        assert!(nonce > next);
    }
    // SIGN with nothing issued is refused.
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let text = base("1", &HOST_TIME.to_string(), &hex(&o.sid));
    assert_eq!(
        sess(&mut sim, 0x08, text.as_bytes()),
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
        sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes()),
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
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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
    let (o, cdj) = sign_in_as(&mut sim, 900, "webauthn.get", true, origin, "");
    assert_eq!(sess(&mut sim, 0x02, &activate_body(&o, &cdj))[0], 0);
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

#[test]
fn without_a_phone_the_hosts_time_counts_once_per_session() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    assert_eq!(begin_created(&mut sim, HOST_TIME, 0), HOST_TIME);
    // Later host times, far ahead or behind, are ignored: `created` follows
    // the stick's uptime from the first BEGIN.
    sim.platform.now += 5_500;
    assert_eq!(
        begin_created(&mut sim, HOST_TIME + 6 * 3600, 0),
        HOST_TIME + 5
    );
    assert_eq!(begin_created(&mut sim, HOST_TIME - 100, 0), HOST_TIME + 5);
    let (st, _, text) = sign(&mut sim, &o, plain);
    assert_eq!(st, 0);
    assert!(text.contains(&format!("created={};", HOST_TIME + 5)));

    // The first host time must be one that can be signed.
    for bad in [0u64, 1_000_000_000_000_000] {
        let mut sim = Sim::new();
        open(&mut sim);
        assert_eq!(
            sess(&mut sim, 0x03, &bad.to_le_bytes()),
            vec![session_err::CLOCK]
        );
    }
    let mut sim = Sim::new();
    open(&mut sim);
    assert_eq!(sess(&mut sim, 0x03, &[1, 2, 3]), vec![session_err::INVALID]);
}

#[test]
fn a_phone_clock_at_activation_takes_precedence() {
    let mut sim = Sim::new();
    let (o, cdj) = sign_in(&mut sim, 900, "webauthn.get", true);
    assert_eq!(
        sess_clock(&mut sim, 0x02, &activate_body(&o, &cdj), HOST_TIME)[0],
        0
    );
    sim.platform.now += 1_000;
    // A host six hours ahead at the first BEGIN has no say.
    assert_eq!(
        begin_created(&mut sim, HOST_TIME + 6 * 3600, 0),
        HOST_TIME + 1
    );
}

#[test]
fn issued_values_are_good_for_30_seconds() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    let k = hex(&o.sid);
    let r = sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes());
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    // At 30 s: signed, and the next pair pre-issued.
    sim.platform.now += 30_000;
    let f = sess(&mut sim, 0x08, plain(nonce, created, &k).as_bytes());
    assert_eq!(f[0], 0);
    let nonce = u32::from_le_bytes(f[65..69].try_into().unwrap());
    let created = u64::from_le_bytes(f[69..77].try_into().unwrap());
    assert_eq!(created, HOST_TIME + 30);
    // Held longer than 30 s: refused, nothing signed, and spent.
    sim.platform.now += 30_001;
    let text = plain(nonce, created, &k);
    assert_eq!(
        sess(&mut sim, 0x08, text.as_bytes()),
        vec![session_err::STALE]
    );
    assert_eq!(
        sess(&mut sim, 0x08, text.as_bytes()),
        vec![session_err::NO_SESSION]
    );
    // BEGIN again and it signs, dated now.
    let (st, _, text) = sign(&mut sim, &o, plain);
    assert_eq!(st, 0);
    assert!(text.contains(&format!("created={};", HOST_TIME + 60)));
    // FINISH after DATA obeys the same limit.
    let r = sess(&mut sim, 0x03, &HOST_TIME.to_le_bytes());
    let nonce = u32::from_le_bytes(r[1..5].try_into().unwrap());
    let created = u64::from_le_bytes(r[5..13].try_into().unwrap());
    assert_eq!(
        sess(&mut sim, 0x04, plain(nonce, created, &k).as_bytes()),
        vec![0]
    );
    sim.platform.now += 30_001;
    assert_eq!(sess(&mut sim, 0x05, &[]), vec![session_err::STALE]);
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
    let text = plain(1, HOST_TIME, &hex(&o.sid));
    sess(sim, 0x08, text.as_bytes())[0]
}

#[test]
fn a_repeating_generator_stops_signing() {
    let mut sim = Sim::new();
    let o = open(&mut sim);
    sim.platform.repeat_random = true;
    // The pool takes one half; the next draw repeats its r, so the pool is
    // emptied.
    assert!(sim.auth.session_precompute(&mut sim.platform));
    assert_eq!(sim.auth.session_pool_len(), 1);
    assert!(!sim.auth.session_precompute(&mut sim.platform));
    assert_eq!(sim.auth.session_pool_len(), 0);
    // One signature with that k (never used yet); after it, a half with the
    // same r is neither pooled nor used.
    let (st, sig, text) = sign(&mut sim, &o, plain);
    assert_eq!(st, 0);
    let sig = Signature::from_slice(&sig).unwrap();
    o.key.verify(text.as_bytes(), &sig).expect("verifies");
    assert!(!sim.auth.session_precompute(&mut sim.platform));
    let (st, sig, _) = sign(&mut sim, &o, plain);
    assert_eq!(st, session_err::RANDOM);
    assert!(sig.is_empty(), "nothing signed");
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
