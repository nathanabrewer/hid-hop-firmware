// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Discoverable credentials, GetNextAssertion, credProtect and built-in UV.
mod common;
use common::*;
use hidhop_authenticator::*;

fn make_rk(sim: &mut Sim, rp: &str, user: &[u8], name: &str) -> Registration {
    let (c, tok) = token(sim, 2, "1234", Some(1), Some(rp));
    let make = Make::new(rp, user).name(name).rk().token(&c, &tok).body();
    registration(&sim.ok(1, Some(&make)))
}

fn with_pin() -> Sim {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    sim
}

#[test]
fn discoverable_credentials_need_verification_once_protected() {
    let mut sim = Sim::new();
    // Unprotected device: rk without UV is allowed (uv flag clear).
    let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"u").rk().body())));
    assert_eq!(reg.flags, 0x41);
    assert_eq!(reg.id[0], 0x05, "level 1, discoverable");
    set_pin(&mut sim, 2, "1234");
    let make = Make::new("a.example", b"v").rk().body();
    assert_eq!(sim.status(1, Some(&make)), status::PUAT_REQUIRED);
    // Non-discoverable without UV stays allowed (makeCredUvNotRqd).
    let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"v").body())));
    assert_eq!(reg.flags & 0x04, 0);
    let reg = make_rk(&mut sim, "a.example", b"v", "bob");
    assert_eq!(reg.flags, 0x45);
    assert_eq!(sim.passkeys(), 2);
    assert!(!sim.info().has(0x14));
}

#[test]
fn discovery_orders_newest_first_and_get_next_assertion_walks_the_rest() {
    let mut sim = with_pin();
    let alice = make_rk(&mut sim, "a.example", b"alice", "alice");
    let bob = make_rk(&mut sim, "a.example", b"bob", "bob");
    let carol = make_rk(&mut sim, "a.example", b"carol", "carol");
    make_rk(&mut sim, "other.example", b"alice", "alice");

    // With UV: names included, newest first, count on the first response only.
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let r = sim.ok(2, Some(&Get::new("a.example").token(&c, &tok).body()));
    assert_eq!(r.at(5).u(), 3);
    assert_eq!(r.at(1).field("id").b(), &carol.id[..]);
    assert_eq!(r.at(4).field("id").b(), b"carol");
    assert_eq!(r.at(4).field("name").t(), "carol");
    assert_eq!(r.at(4).field("displayName").t(), "carol display");
    assert_eq!(verify_assertion(&r, &carol.key)[32], 0x05);
    for expected in [&bob, &alice] {
        let r = sim.ok(8, None);
        assert!(!r.has(5));
        assert_eq!(r.at(1).field("id").b(), &expected.id[..]);
        assert_eq!(verify_assertion(&r, &expected.key)[32], 0x05);
    }
    assert_eq!(sim.status(8, None), status::NOT_ALLOWED);

    // Without UV: user handle only, no names.
    let r = sim.ok(2, Some(&Get::new("a.example").body()));
    assert_eq!(r.at(5).u(), 3);
    assert_eq!(r.at(4), &m(vec![(t("id"), b(b"carol"))]));
    assert_eq!(verify_assertion(&r, &carol.key)[32], 0x01);
    // The state times out after 30 s and is dropped by any other command.
    sim.platform.now += 31_000;
    assert_eq!(sim.status(8, None), status::NOT_ALLOWED);
    sim.ok(2, Some(&Get::new("a.example").body()));
    sim.ok(0x0b, None);
    assert_eq!(sim.status(8, None), status::NOT_ALLOWED);
    sim.ok(2, Some(&Get::new("a.example").body()));
    sim.info(); // GetInfo in between is allowed
    sim.ok(8, None);

    // A single match has no count; an unknown RP has none.
    let r = sim.ok(2, Some(&Get::new("other.example").body()));
    assert!(!r.has(5));
    assert_eq!(
        sim.status(2, Some(&Get::new("none.example").body())),
        status::NO_CREDENTIALS
    );
    // allowList with a discoverable credential returns its user handle, no count.
    let r = sim.ok(2, Some(&Get::new("a.example").allow(&bob.id).body()));
    assert!(!r.has(5));
    assert_eq!(r.at(4).field("id").b(), b"bob");
    // An empty allowList means discovery.
    let mut get = Get::new("a.example").body();
    if let V::M(entries) = &mut get {
        entries.push((u(3), V::A(vec![])));
    }
    assert_eq!(sim.ok(2, Some(&get)).at(5).u(), 3);
    // rk option on GetAssertion is not supported.
    let mut get = Get::new("a.example").body();
    if let V::M(entries) = &mut get {
        entries.push((u(5), m(vec![(t("rk"), V::Bool(true))])));
    }
    assert_eq!(sim.status(2, Some(&get)), status::UNSUPPORTED_OPTION);
}

#[test]
fn same_user_overwrites_and_capacity_is_enforced() {
    let mut sim = with_pin();
    let first = make_rk(&mut sim, "a.example", b"same", "first");
    let second = make_rk(&mut sim, "a.example", b"same", "second");
    let r = sim.ok(2, Some(&Get::new("a.example").body()));
    assert!(!r.has(5), "overwritten, not added");
    assert_eq!(r.at(1).field("id").b(), &second.id[..]);
    // The replaced credential no longer works, even with its ID.
    let get = Get::new("a.example").allow(&first.id).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    for i in 1..CAPACITY {
        make_rk(&mut sim, "b.example", &[i as u8], "x");
    }
    assert_eq!(sim.passkeys(), CAPACITY);
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("b.example"));
    let make = Make::new("b.example", b"one more")
        .rk()
        .token(&c, &tok)
        .body();
    assert_eq!(sim.status(1, Some(&make)), status::KEY_STORE_FULL);
    // Overwriting still works when full; records survive a power cycle.
    make_rk(&mut sim, "b.example", &[1], "renamed");
    sim.power_cycle();
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("b.example"));
    let r = sim.ok(2, Some(&Get::new("b.example").token(&c, &tok).body()));
    assert_eq!(r.at(5).u(), CAPACITY as u64 - 1);
    assert_eq!(r.at(4).field("name").t(), "renamed");
}

/// Two key slots holding a passkey for the same site and user are two
/// passkeys: registering in one slot must never replace the other slot's.
#[test]
fn same_user_in_another_key_slot_is_a_separate_passkey() {
    let mut sim = with_pin();
    let in_slot0 = make_rk(&mut sim, "a.example", b"same", "slot 0");
    let mut roots = [[0u8; 32]; SLOTS];
    roots[0] = ROOT;
    roots[1] = [0xa5; 32];
    assert!(sim.auth.set_keys(&roots, 0b11, 1));
    let in_slot1 = make_rk(&mut sim, "a.example", b"same", "slot 1");
    assert_ne!(in_slot0.id, in_slot1.id);
    assert_eq!(in_slot1.id[1], 0, "an ID names no slot");
    assert_eq!(sim.passkeys(), 2, "two records stored");
    // Each slot finds its own passkey, and only that one.
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let r = sim.ok(2, Some(&Get::new("a.example").token(&c, &tok).body()));
    assert!(!r.has(5), "slot 1 sees one passkey");
    assert_eq!(r.at(1).field("id").b(), &in_slot1.id[..]);
    assert!(sim.auth.set_keys(&roots, 0b11, 0));
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let r = sim.ok(2, Some(&Get::new("a.example").token(&c, &tok).body()));
    assert!(!r.has(5), "slot 0 sees one passkey");
    assert_eq!(r.at(1).field("id").b(), &in_slot0.id[..]);
    // And registering again in slot 0 still replaces slot 0's own passkey.
    make_rk(&mut sim, "a.example", b"same", "slot 0 again");
    assert_eq!(sim.passkeys(), 2, "replaced, not added");
    let get = Get::new("a.example").allow(&in_slot0.id).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    assert!(sim.auth.set_keys(&roots, 0b11, 1));
    let get = Get::new("a.example").allow(&in_slot1.id).body();
    assert_eq!(
        sim.status(2, Some(&get)),
        status::OK,
        "slot 1's passkey untouched"
    );
}

#[test]
fn cred_protect_levels_are_enforced() {
    let mut sim = with_pin();
    let mut regs = vec![];
    for level in 1..=3u64 {
        let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
        let make = Make::new("a.example", &[level as u8])
            .rk()
            .ext("credProtect", u(level))
            .token(&c, &tok)
            .body();
        let reg = registration(&sim.ok(1, Some(&make)));
        assert_eq!(reg.extensions, Some(m(vec![(t("credProtect"), u(level))])));
        assert_eq!(reg.id[0] & 3, level as u8);
        regs.push(reg);
    }
    // Discovery without UV only finds level 1.
    let r = sim.ok(2, Some(&Get::new("a.example").body()));
    assert!(!r.has(5));
    assert_eq!(r.at(1).field("id").b(), &regs[0].id[..]);
    // With the ID, level 2 is usable without UV; level 3 is not.
    sim.ok(2, Some(&Get::new("a.example").allow(&regs[1].id).body()));
    let get = Get::new("a.example").allow(&regs[2].id).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    // With UV all three are found.
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    let r = sim.ok(2, Some(&Get::new("a.example").token(&c, &tok).body()));
    assert_eq!(r.at(5).u(), 3);
    // Level 3 non-discoverable, and exclusion of a level-3 credential without UV.
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = Make::new("a.example", b"nr")
        .ext("credProtect", u(3))
        .token(&c, &tok)
        .body();
    let nr = registration(&sim.ok(1, Some(&make)));
    let get = Get::new("a.example").allow(&nr.id).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    let make = Make::new("a.example", b"x").exclude(&nr.id).body();
    assert_eq!(sim.status(1, Some(&make)), 0, "hidden without UV");
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = Make::new("a.example", b"x")
        .exclude(&nr.id)
        .token(&c, &tok)
        .body();
    assert_eq!(sim.status(1, Some(&make)), status::CREDENTIAL_EXCLUDED);
    // No credProtect requested: no output, level 1.
    let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"y").body())));
    assert_eq!(reg.extensions, None);
}

#[test]
fn built_in_uv_parks_for_the_phone_and_falls_back_to_pin() {
    let mut sim = Sim::new();
    sim.platform.uv = true;
    sim.uv = Uv::Approve;
    let make = Make::new("a.example", b"u").rk().uv().body();
    let mut input = vec![1];
    input.extend(make.bytes());
    assert_eq!(sim.raw(&input, false, None), [NEED_UV_AND_TOUCH]);
    assert_eq!(sim.auth.uv_prompt(), b"a.example");
    assert_eq!(sim.raw(&input, true, None), [NEED_UV]);
    assert_eq!(
        sim.raw(&input, false, Some(true)),
        [NEED_TOUCH],
        "UV never implies UP"
    );
    let reg = registration(&sim.ok(1, Some(&make)));
    assert_eq!(reg.flags, 0x45);
    // Discoverable credential creation on a phone-protected device needs UV.
    let make = Make::new("a.example", b"v").rk().body();
    assert_eq!(sim.status(1, Some(&make)), status::OPERATION_DENIED);
    // GetAssertion with uv: names included, flags UP|UV.
    let r = sim.ok(2, Some(&Get::new("a.example").uv().body()));
    assert_eq!(verify_assertion(&r, &reg.key)[32], 0x05);
    assert_eq!(r.at(4).field("name").t(), "alice");
    // Silent UV-only assertion: no touch needed.
    sim.touch = false;
    let r = sim.ok(2, Some(&Get::new("a.example").uv().silent().body()));
    assert_eq!(verify_assertion(&r, &reg.key)[32], 0x04);
    sim.touch = true;

    // Denial without a PIN: OPERATION_DENIED, and retries count down.
    sim.uv = Uv::Deny;
    let get = Get::new("a.example").uv().body();
    assert_eq!(sim.status(2, Some(&get)), status::OPERATION_DENIED);
    let r = sim.ok(0x06, Some(&m(vec![(u(2), u(7))])));
    assert_eq!(r.at(5).u(), UV_RETRIES as u64 - 1);
    // With a PIN, a denial tells the platform to use the PIN instead.
    set_pin(&mut sim, 2, "1234");
    assert_eq!(sim.status(2, Some(&get)), status::PUAT_REQUIRED);
    // A correct PIN restores the UV retries.
    token(&mut sim, 2, "1234", None, None);
    let r = sim.ok(0x06, Some(&m(vec![(u(2), u(7))])));
    assert_eq!(r.at(5).u(), UV_RETRIES as u64);

    // Without a phone, "uv" is an invalid option and the PIN path still works.
    sim.platform.uv = false;
    assert_eq!(sim.status(2, Some(&get)), status::INVALID_OPTION);
    let (c, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
    sim.ok(2, Some(&Get::new("a.example").token(&c, &tok).body()));
}

#[test]
fn uv_retries_run_out() {
    let mut sim = Sim::new();
    sim.platform.uv = true;
    sim.uv = Uv::Deny;
    let get = Get::new("a.example").uv().body();
    for _ in 0..UV_RETRIES - 1 {
        assert_eq!(sim.status(2, Some(&get)), status::OPERATION_DENIED);
    }
    assert_eq!(sim.status(2, Some(&get)), status::PIN_BLOCKED);
    // Blocked: no further prompt is shown.
    sim.uv = Uv::Approve;
    let mut input = vec![2];
    input.extend(get.bytes());
    assert_eq!(sim.raw(&input, false, None), [status::PIN_BLOCKED]);
}

#[test]
fn pin_uv_auth_token_using_uv() {
    let mut sim = Sim::new();
    let request = |c: &Client, permissions: u64, rp: Option<&str>| {
        let mut e = vec![
            (u(1), u(c.protocol as u64)),
            (u(2), u(6)),
            (u(3), c.cose.clone()),
            (u(9), u(permissions)),
        ];
        if let Some(rp) = rp {
            e.push((u(10), t(rp)));
        }
        m(e)
    };
    // No phone: not allowed.
    let c = Client::new(&mut sim, 2);
    assert_eq!(
        sim.status(0x06, Some(&request(&c, 1, None))),
        status::NOT_ALLOWED
    );
    sim.platform.uv = true;
    let c = Client::new(&mut sim, 2);
    let mut input = vec![6];
    input.extend(request(&c, 3, Some("a.example")).bytes());
    assert_eq!(
        sim.raw(&input, false, None),
        [NEED_UV],
        "no touch for a token"
    );
    assert_eq!(sim.auth.uv_prompt(), b"a.example");
    assert_eq!(
        sim.status(0x06, Some(&request(&c, 0, None))),
        status::INVALID_PARAMETER
    );
    assert_eq!(
        sim.status(0x06, Some(&request(&c, 0x10, None))),
        status::UNAUTHORIZED_PERMISSION
    );
    sim.uv = Uv::Deny;
    assert_eq!(
        sim.status(0x06, Some(&request(&c, 3, None))),
        status::UV_INVALID
    );
    sim.uv = Uv::Approve;
    for protocol in [1, 2] {
        let c = Client::new(&mut sim, protocol);
        let r = sim.ok(0x06, Some(&request(&c, 3, Some("a.example"))));
        let tok = c.decrypt(r.at(2).b());
        let make = Make::new("a.example", b"u").rk().token(&c, &tok).body();
        let reg = registration(&sim.ok(1, Some(&make)));
        assert_eq!(reg.flags, 0x45);
    }
    // Repeated denials block UV tokens.
    sim.uv = Uv::Deny;
    let c = Client::new(&mut sim, 2);
    let mut last = 0;
    for _ in 0..UV_RETRIES {
        last = sim.status(0x06, Some(&request(&c, 3, None)));
    }
    assert_eq!(last, status::UV_BLOCKED);
    assert_eq!(
        sim.status(0x06, Some(&request(&c, 3, None))),
        status::UV_BLOCKED
    );
}

#[test]
fn park_responses_change_no_state() {
    let mut sim = with_pin();
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = Make::new("a.example", b"u").rk().token(&c, &tok).body();
    let mut input = vec![1];
    input.extend(make.bytes());
    let writes = sim.store.writes;
    for _ in 0..3 {
        assert_eq!(sim.raw(&input, false, None), [NEED_TOUCH]);
    }
    assert_eq!(sim.store.writes, writes);
    // The token is still valid for the touched retry, then consumed.
    let out = sim.raw(&input, true, None);
    assert_eq!(out[0], 0);
    assert_eq!(sim.raw(&input, true, None), [status::PIN_AUTH_INVALID]);
}
