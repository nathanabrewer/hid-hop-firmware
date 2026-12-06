// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! authenticatorClientPIN: PIN set/change, tokens, retries and lockout.
mod common;
use common::*;
use hidhop_authenticator::*;

fn retries(sim: &mut Sim) -> (u64, bool) {
    let r = sim.ok(0x06, Some(&m(vec![(u(2), u(1))])));
    (r.at(3).u(), r.at(4).bool())
}

fn wrong_token(sim: &mut Sim, protocol: u8, pin: &str) -> u8 {
    let mut c = Client::new(sim, protocol);
    let req = token_request(&mut c, pin, Some(1), Some("example.com"));
    sim.status(0x06, Some(&req))
}

#[test]
fn set_pin_both_protocols_and_policy() {
    for protocol in [1, 2] {
        let mut sim = Sim::new();
        assert_eq!(retries(&mut sim), (8, false));
        // Too short (code points, not bytes), too long, bad MAC, bad padding.
        for bad in ["123", "\u{e9}\u{e9}\u{e9}"] {
            let mut c = Client::new(&mut sim, protocol);
            let req = set_pin_request(&mut c, bad);
            assert_eq!(sim.status(0x06, Some(&req)), status::PIN_POLICY_VIOLATION);
        }
        let mut c = Client::new(&mut sim, protocol);
        let enc = c.encrypt(&[b'1'; 64]);
        let tag = c.auth_shared(&[&enc]);
        let req = m(vec![
            (u(1), u(protocol as u64)),
            (u(2), u(3)),
            (u(3), c.cose.clone()),
            (u(4), V::B(tag)),
            (u(5), V::B(enc)),
        ]);
        assert_eq!(sim.status(0x06, Some(&req)), status::PIN_POLICY_VIOLATION);
        let mut c = Client::new(&mut sim, protocol);
        let enc = c.encrypt(&[b'1'; 32]);
        let tag = c.auth_shared(&[&enc]);
        let req = m(vec![
            (u(1), u(protocol as u64)),
            (u(2), u(3)),
            (u(3), c.cose.clone()),
            (u(4), V::B(tag)),
            (u(5), V::B(enc)),
        ]);
        assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_PARAMETER);
        let mut c = Client::new(&mut sim, protocol);
        let mut req = set_pin_request(&mut c, "1234");
        if let V::M(entries) = &mut req {
            entries[3].1 = V::B(vec![0; if protocol == 1 { 16 } else { 32 }]);
        }
        assert_eq!(sim.status(0x06, Some(&req)), status::PIN_AUTH_INVALID);
        // Missing parameters.
        let req = m(vec![(u(1), u(protocol as u64)), (u(2), u(3))]);
        assert_eq!(sim.status(0x06, Some(&req)), status::MISSING_PARAMETER);
        assert!(sim.store.is_empty(), "failed attempts store nothing");

        set_pin(&mut sim, protocol, "\u{e9}\u{e9}\u{e9}\u{e9}");
        assert!(sim.info().at(4).field("clientPin").bool());
        assert_eq!(sim.store.len(), 1);
        assert!(
            !sim.store.contains("\u{e9}\u{e9}\u{e9}\u{e9}".as_bytes()),
            "PIN stored in clear"
        );
        // A second setPIN is refused.
        let mut c = Client::new(&mut sim, protocol);
        let req = set_pin_request(&mut c, "5678");
        assert_eq!(sim.status(0x06, Some(&req)), status::PIN_AUTH_INVALID);
        // The PIN survives a power cycle.
        sim.power_cycle();
        assert!(sim.info().at(4).field("clientPin").bool());
        token(&mut sim, protocol, "\u{e9}\u{e9}\u{e9}\u{e9}", None, None);
    }
}

#[test]
fn protocol_and_subcommand_errors() {
    let mut sim = Sim::new();
    let req = m(vec![(u(1), u(3)), (u(2), u(2))]);
    assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_PARAMETER);
    assert_eq!(
        sim.status(0x06, Some(&m(vec![(u(2), u(2))]))),
        status::MISSING_PARAMETER
    );
    assert_eq!(
        sim.status(0x06, Some(&m(vec![(u(1), u(2))]))),
        status::MISSING_PARAMETER
    );
    let req = m(vec![(u(1), u(2)), (u(2), u(8))]);
    assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_SUBCOMMAND);
    // A point that is not on the curve is rejected.
    let mut c = Client::new(&mut sim, 2);
    let mut req = set_pin_request(&mut c, "1234");
    if let V::M(entries) = &mut req {
        entries[2].1 = m(vec![
            (u(1), u(2)),
            (u(3), V::N(-25)),
            (V::N(-1), u(1)),
            (V::N(-2), b(&[1; 32])),
            (V::N(-3), b(&[2; 32])),
        ]);
    }
    assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_PARAMETER);
    // Token without a PIN.
    let mut c = Client::new(&mut sim, 2);
    let req = token_request(&mut c, "1234", None, None);
    assert_eq!(sim.status(0x06, Some(&req)), status::PIN_NOT_SET);
    // getUVRetries is always answered.
    let r = sim.ok(0x06, Some(&m(vec![(u(2), u(7))])));
    assert_eq!(r.at(5).u(), UV_RETRIES as u64);
}

#[test]
fn change_pin_resets_tokens() {
    for protocol in [1, 2] {
        let mut sim = Sim::new();
        set_pin(&mut sim, protocol, "1234");
        let (c, tok) = token(&mut sim, protocol, "1234", Some(1), Some("example.com"));
        let change = |sim: &mut Sim, current: &str, new: &str| {
            let mut c = Client::new(sim, protocol);
            let new_enc = c.encrypt(&padded(new));
            let hash_enc = c.encrypt(&pin_hash(current));
            let tag = c.auth_shared(&[&new_enc, &hash_enc]);
            let req = m(vec![
                (u(1), u(protocol as u64)),
                (u(2), u(4)),
                (u(3), c.cose.clone()),
                (u(4), V::B(tag)),
                (u(5), V::B(new_enc)),
                (u(6), V::B(hash_enc)),
            ]);
            sim.status(0x06, Some(&req))
        };
        assert_eq!(change(&mut sim, "9999", "5678"), status::PIN_INVALID);
        assert_eq!(retries(&mut sim).0, 7);
        assert_eq!(change(&mut sim, "1234", "56"), status::PIN_POLICY_VIOLATION);
        assert_eq!(change(&mut sim, "1234", "5678"), 0);
        assert_eq!(retries(&mut sim).0, 8);
        // The earlier token no longer works.
        let make = Make::new("example.com", b"u").token(&c, &tok).body();
        assert_eq!(sim.status(1, Some(&make)), status::PIN_AUTH_INVALID);
        assert_eq!(wrong_token(&mut sim, protocol, "1234"), status::PIN_INVALID);
        token(&mut sim, protocol, "5678", None, None);
        let mut fresh = Sim::new();
        assert_eq!(change(&mut fresh, "1234", "5678"), status::PIN_NOT_SET);
    }
}

#[test]
fn three_wrong_pins_need_a_power_cycle_and_eight_block() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    assert_eq!(wrong_token(&mut sim, 2, "0000"), status::PIN_INVALID);
    assert_eq!(wrong_token(&mut sim, 2, "0000"), status::PIN_INVALID);
    assert_eq!(wrong_token(&mut sim, 2, "0000"), status::PIN_AUTH_BLOCKED);
    assert_eq!(retries(&mut sim), (5, true));
    // Even the right PIN is refused until power is cycled, without using a retry.
    assert_eq!(wrong_token(&mut sim, 2, "1234"), status::PIN_AUTH_BLOCKED);
    assert_eq!(retries(&mut sim).0, 5);
    sim.power_cycle();
    assert_eq!(
        retries(&mut sim),
        (5, false),
        "retries persist across power cycles"
    );
    token(&mut sim, 2, "1234", None, None);
    assert_eq!(retries(&mut sim).0, 8);
    for round in 0..3 {
        for _ in 0..if round < 2 { 3 } else { 2 } {
            wrong_token(&mut sim, 1, "0000");
        }
        sim.power_cycle();
    }
    assert_eq!(retries(&mut sim).0, 0);
    assert_eq!(wrong_token(&mut sim, 2, "1234"), status::PIN_BLOCKED);
    sim.power_cycle();
    assert_eq!(wrong_token(&mut sim, 2, "1234"), status::PIN_BLOCKED);
}

#[test]
fn the_failing_attempt_that_empties_retries_reports_blocked() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    for _ in 0..7 {
        let code = wrong_token(&mut sim, 2, "0000");
        assert!(code == status::PIN_INVALID || code == status::PIN_AUTH_BLOCKED);
        if code == status::PIN_AUTH_BLOCKED {
            sim.power_cycle();
        }
    }
    assert_eq!(retries(&mut sim).0, 1);
    assert_eq!(wrong_token(&mut sim, 2, "0000"), status::PIN_BLOCKED);
}

#[test]
fn a_wrong_pin_regenerates_the_key_agreement_key() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    let mut c = Client::new(&mut sim, 2);
    let first = token_request(&mut c, "0000", Some(1), Some("x"));
    assert_eq!(sim.status(0x06, Some(&first)), status::PIN_INVALID);
    // The old shared secret no longer decrypts correctly: the right PIN
    // encrypted under it is rejected.
    let second = token_request(&mut c, "1234", Some(1), Some("x"));
    assert_eq!(sim.status(0x06, Some(&second)), status::PIN_INVALID);
}

#[test]
fn token_permissions_and_legacy_get_pin_token() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    let mut c = Client::new(&mut sim, 2);
    let mut req = token_request(&mut c, "1234", None, None);
    if let V::M(entries) = &mut req {
        entries.push((u(9), u(1)));
    }
    assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_PARAMETER);
    let mut c = Client::new(&mut sim, 2);
    let req = token_request(&mut c, "1234", Some(0), None);
    assert_eq!(sim.status(0x06, Some(&req)), status::INVALID_PARAMETER);
    for unsupported in [0x08, 0x10, 0x20] {
        let mut c = Client::new(&mut sim, 2);
        let req = token_request(&mut c, "1234", Some(unsupported), None);
        assert_eq!(
            sim.status(0x06, Some(&req)),
            status::UNAUTHORIZED_PERMISSION
        );
    }
    let mut c = Client::new(&mut sim, 2);
    let mut req = token_request(&mut c, "1234", None, None);
    if let V::M(entries) = &mut req {
        entries[1].1 = u(9); // permissions missing for subcommand 9
    }
    assert_eq!(sim.status(0x06, Some(&req)), status::MISSING_PARAMETER);
    assert_eq!(retries(&mut sim).0, 8, "parameter errors use no retries");

    // getPinToken grants mc+ga for any RP (bound on first use).
    let (c, tok) = token(&mut sim, 1, "1234", None, None);
    let make = Make::new("a.example", b"u").token(&c, &tok).body();
    let reg = registration(&sim.ok(1, Some(&make)));
    assert_eq!(reg.flags & 0x04, 0x04, "UV set with a verified token");
    // Consumed: the same token cannot be used again for mc/ga.
    assert_eq!(sim.status(1, Some(&make)), status::PIN_AUTH_INVALID);

    // A ga-only token cannot make credentials; an RP-bound token only works there.
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let make = Make::new("a.example", b"u").token(&c, &tok).body();
    assert_eq!(sim.status(1, Some(&make)), status::PIN_AUTH_INVALID);
    let get = Get::new("b.example").allow(&reg.id).token(&c, &tok).body();
    assert_eq!(sim.status(2, Some(&get)), status::PIN_AUTH_INVALID);
    let get = Get::new("a.example").allow(&reg.id).token(&c, &tok).body();
    let r = sim.ok(2, Some(&get));
    assert_eq!(verify_assertion(&r, &reg.key)[32], 0x05);
    // A protocol-2 token MAC'd as protocol 1 (16 bytes) is refused.
    let (_, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let short = hmac(&tok, &[&CDH])[..16].to_vec();
    let get = Get::new("a.example").allow(&reg.id);
    let get = Get {
        auth: Some((2, short)),
        ..get
    }
    .body();
    assert_eq!(sim.status(2, Some(&get)), status::PIN_AUTH_INVALID);
}

/// A token issued without a site binds to the first site it is used for,
/// whether or not that use collected user presence (CTAP 2.1,
/// authenticatorGetAssertion step 6.1.6.1). A silent sign-in must not
/// leave the token usable for every other site.
#[test]
fn a_token_binds_to_its_first_site_even_without_presence() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = Make::new("a.example", b"u").token(&c, &tok).body();
    let a = registration(&sim.ok(1, Some(&make)));
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("b.example"));
    let make = Make::new("b.example", b"u").token(&c, &tok).body();
    let b_reg = registration(&sim.ok(1, Some(&make)));
    // A sign-in token with no site, used first for a silent sign-in.
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), None);
    let get = Get::new("a.example")
        .allow(&a.id)
        .silent()
        .token(&c, &tok)
        .body();
    let r = sim.ok(2, Some(&get));
    assert_eq!(
        verify_assertion(&r, &a.key)[32] & 0x01,
        0,
        "no presence signed"
    );
    // Now bound to a.example: another site is refused, silent or not.
    let get = Get::new("b.example")
        .allow(&b_reg.id)
        .silent()
        .token(&c, &tok)
        .body();
    assert_eq!(sim.status(2, Some(&get)), status::PIN_AUTH_INVALID);
    let get = Get::new("b.example")
        .allow(&b_reg.id)
        .token(&c, &tok)
        .body();
    assert_eq!(sim.status(2, Some(&get)), status::PIN_AUTH_INVALID);
    // The site it is bound to still works.
    let get = Get::new("a.example")
        .allow(&a.id)
        .silent()
        .token(&c, &tok)
        .body();
    sim.ok(2, Some(&get));
}

#[test]
fn tokens_expire() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    // Unused for longer than 30 s.
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), None);
    sim.platform.now += 31_000;
    let make = Make::new("a.example", b"u").token(&c, &tok).body();
    assert_eq!(sim.status(1, Some(&make)), status::PIN_AUTH_INVALID);
    // Used, but older than 10 minutes.
    let (c, tok) = token(&mut sim, 2, "1234", Some(4), None);
    let tag = c.authenticate(&tok, &[&[1]]);
    let meta = m(vec![(u(1), u(1)), (u(3), u(2)), (u(4), V::B(tag.clone()))]);
    sim.ok(0x0a, Some(&meta));
    sim.platform.now += 590_000;
    sim.ok(0x0a, Some(&meta));
    sim.platform.now += 20_000;
    assert_eq!(sim.status(0x0a, Some(&meta)), status::PIN_AUTH_INVALID);
}

#[test]
fn empty_pin_auth_param_probe() {
    let mut sim = Sim::new();
    let probe = Make::new("a.example", b"u").param(2, vec![]).body();
    let mut input = vec![1];
    input.extend(probe.bytes());
    assert_eq!(sim.raw(&input, false, None), [NEED_TOUCH]);
    assert_eq!(sim.status(1, Some(&probe)), status::PIN_NOT_SET);
    set_pin(&mut sim, 2, "1234");
    assert_eq!(sim.status(1, Some(&probe)), status::PIN_INVALID);
    let probe = Get::new("a.example");
    let probe = Get {
        auth: Some((1, vec![])),
        ..probe
    }
    .body();
    assert_eq!(sim.status(2, Some(&probe)), status::PIN_INVALID);
}

#[test]
fn storage_failures_fail_closed() {
    let mut sim = Sim::new();
    sim.store.broken = true;
    let mut input = vec![4];
    assert_eq!(sim.raw(&input, false, None), [status::OTHER]);
    input = vec![1];
    input.extend(Make::new("a.example", b"u").body().bytes());
    assert_eq!(sim.raw(&input, true, None), [status::OTHER]);
    sim.store.broken = false;
    set_pin(&mut sim, 2, "1234");
    sim.power_cycle();
    sim.store.broken = true;
    // An unreadable PIN record must not look like "no PIN".
    let make = Make::new("a.example", b"u").rk().body();
    assert_eq!(sim.status(1, Some(&make)), status::OTHER);
    // A retry that cannot be persisted is not spent on a comparison.
    sim.store.broken = false;
    sim.info();
    sim.store.broken = true;
    assert_eq!(wrong_token(&mut sim, 2, "1234"), status::OTHER);
    // Entropy failure.
    sim.store.broken = false;
    let mut fresh = Sim::new();
    fresh.platform.fail_random = true;
    assert_eq!(
        fresh.status(0x06, Some(&m(vec![(u(1), u(2)), (u(2), u(2))]))),
        status::OTHER
    );
}

/// The phone path may manage the PIN and nothing else.
#[test]
fn phone_path_only_manages_the_pin() {
    let phone = |sim: &mut Sim, command: u8, body: Option<&V>| -> Vec<u8> {
        let mut input = vec![command];
        if let Some(body) = body {
            input.extend(body.bytes());
        }
        let mut out = [0u8; MAX_MESSAGE];
        let mut n =
            sim.auth
                .process_phone(&mut sim.platform, &mut sim.store, &input, false, &mut out);
        // Setting or changing the PIN waits for a press on the stick.
        if out[..n] == [NEED_TOUCH] {
            n = sim
                .auth
                .process_phone(&mut sim.platform, &mut sim.store, &input, true, &mut out);
        }
        out[..n].to_vec()
    };
    for protocol in [1u8, 2] {
        let mut sim = Sim::new();
        // Retries and key agreement are answered.
        let r = phone(&mut sim, 0x06, Some(&m(vec![(u(2), u(1))])));
        assert_eq!(r[0], 0);
        assert_eq!(V::parse(&r[1..]).at(3).u(), PIN_RETRIES as u64);
        let ka = m(vec![(u(1), u(protocol as u64)), (u(2), u(2))]);
        assert_eq!(phone(&mut sim, 0x06, Some(&ka))[0], 0);
        // A first PIN, then a change, through the phone path.
        let mut c = Client::new(&mut sim, protocol);
        let req = set_pin_request(&mut c, "1234");
        let mut out = [0u8; MAX_MESSAGE];
        let n = sim.auth.process_phone(
            &mut sim.platform,
            &mut sim.store,
            &[&[0x06u8][..], &req.bytes()].concat(),
            false,
            &mut out,
        );
        assert_eq!(
            out[..n],
            [NEED_TOUCH],
            "the phone's session alone is not an act"
        );
        assert_eq!(phone(&mut sim, 0x06, Some(&req)), vec![0]);
        assert_eq!(sim.platform.acts().last().unwrap().op, log::OP_PIN_SET);
        let change = |sim: &mut Sim, current: &str, new: &str| {
            let mut c = Client::new(sim, protocol);
            let new_enc = c.encrypt(&padded(new));
            let hash_enc = c.encrypt(&pin_hash(current));
            let tag = c.auth_shared(&[&new_enc, &hash_enc]);
            m(vec![
                (u(1), u(protocol as u64)),
                (u(2), u(4)),
                (u(3), c.cose.clone()),
                (u(4), V::B(tag)),
                (u(5), V::B(new_enc)),
                (u(6), V::B(hash_enc)),
            ])
        };
        let wrong = change(&mut sim, "0000", "5678");
        assert_eq!(
            phone(&mut sim, 0x06, Some(&wrong)),
            vec![status::PIN_INVALID]
        );
        let right = change(&mut sim, "1234", "5678");
        assert_eq!(phone(&mut sim, 0x06, Some(&right)), vec![0]);
        // The new PIN is the one every client must now use.
        let (_c, _tok) = token(&mut sim, protocol, "5678", Some(1), Some("example.com"));
        assert_eq!(wrong_token(&mut sim, protocol, "1234"), status::PIN_INVALID);
        // Tokens, UV tokens, and every non-PIN command are refused.
        let mut c = Client::new(&mut sim, protocol);
        let tok = token_request(&mut c, "5678", Some(1), Some("example.com"));
        assert_eq!(
            phone(&mut sim, 0x06, Some(&tok)),
            vec![status::OPERATION_DENIED]
        );
        for sub in [5u64, 6, 7, 9] {
            let req = m(vec![(u(1), u(protocol as u64)), (u(2), u(sub))]);
            assert_eq!(
                phone(&mut sim, 0x06, Some(&req)),
                vec![status::OPERATION_DENIED]
            );
        }
        for cmd in [0x01u8, 0x02, 0x04, 0x07, 0x08, 0x0a, 0x0b, 0x41] {
            assert_eq!(phone(&mut sim, cmd, None), vec![status::OPERATION_DENIED]);
        }
        assert_eq!(phone(&mut sim, 0x06, None), vec![status::OPERATION_DENIED]);
        assert_eq!(
            phone(&mut sim, 0x06, Some(&V::B(vec![1, 2]))),
            vec![status::OPERATION_DENIED]
        );
    }
}

/// A phone PIN request between USB getAssertion and getNextAssertion must not
/// break the USB sequence.
#[test]
fn phone_request_leaves_usb_sequences_alone() {
    let mut sim = Sim::new();
    sim.ok(0x01, Some(&Make::new("example.com", b"alice").rk().body()));
    sim.ok(0x01, Some(&Make::new("example.com", b"bob").rk().body()));
    let first = sim.ok(0x02, Some(&Get::new("example.com").body()));
    assert_eq!(first.at(5).u(), 2, "two discoverable credentials");
    let mut out = [0u8; MAX_MESSAGE];
    let mut input = vec![0x06];
    input.extend(m(vec![(u(2), u(1))]).bytes());
    let n = sim
        .auth
        .process_phone(&mut sim.platform, &mut sim.store, &input, false, &mut out);
    assert_eq!(out[..n][0], 0);
    let next = sim.ok(0x08, None);
    assert!(next.has(1), "getNextAssertion still works");
}
