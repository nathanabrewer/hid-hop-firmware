// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! authenticatorCredentialManagement, authenticatorReset and hmac-secret.
mod common;
use common::*;
use hidhop_authenticator::*;

fn with_pin() -> Sim {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    sim
}

fn make_rk(sim: &mut Sim, rp: &str, user: &[u8], level: u64) -> Registration {
    let (c, tok) = token(sim, 2, "1234", Some(1), Some(rp));
    let make = Make::new(rp, user)
        .name(&format!("user-{}", user[0]))
        .rk()
        .ext("credProtect", u(level))
        .token(&c, &tok)
        .body();
    registration(&sim.ok(1, Some(&make)))
}

/// A credential-management request authenticated with `tok`.
fn cm(command: u8, c: &Client, tok: &[u8], sub: u64, params: Option<V>) -> (u8, V) {
    let mut message = vec![sub as u8];
    if let Some(p) = &params {
        message.extend(p.bytes());
    }
    let mut e = vec![(u(1), u(sub))];
    if let Some(p) = params {
        e.push((u(2), p));
    }
    e.push((u(3), u(c.protocol as u64)));
    e.push((u(4), V::B(c.authenticate(tok, &[&message]))));
    (command, m(e))
}

fn send(sim: &mut Sim, req: (u8, V)) -> V {
    sim.ok(req.0, Some(&req.1))
}

fn status_of(sim: &mut Sim, req: (u8, V)) -> u8 {
    sim.status(req.0, Some(&req.1))
}

#[test]
fn metadata_enumeration_update_and_delete() {
    let mut sim = with_pin();
    let a1 = make_rk(&mut sim, "a.example", &[1], 1);
    let a2 = make_rk(&mut sim, "a.example", &[2], 3);
    make_rk(
        &mut sim,
        "a-very-long-relying-party-identifier.example.com",
        &[3],
        2,
    );
    // Non-discoverable credentials are not managed.
    sim.ok(1, Some(&Make::new("a.example", b"nr").body()));

    for command in [0x0a, 0x41] {
        let (c, tok) = token(&mut sim, 1, "1234", Some(4), None);
        let r = send(&mut sim, cm(command, &c, &tok, 1, None));
        assert_eq!((r.at(1).u(), r.at(2).u()), (3, CAPACITY as u64 - 3));

        let r = send(&mut sim, cm(command, &c, &tok, 2, None));
        assert_eq!(r.at(5).u(), 2);
        let mut rps = vec![(r.at(3).field("id").t().to_string(), r.at(4).b().to_vec())];
        let r = sim.ok(command, Some(&m(vec![(u(1), u(3))])));
        assert!(!r.has(5));
        rps.push((r.at(3).field("id").t().to_string(), r.at(4).b().to_vec()));
        assert_eq!(
            sim.status(command, Some(&m(vec![(u(1), u(3))]))),
            status::NOT_ALLOWED
        );
        rps.sort();
        assert_eq!(rps[0], ("a.example".to_string(), rp_hash("a.example")));
        // Long RP IDs are shown truncated, but the hash is of the full ID.
        assert_eq!(rps[1].0, "\u{2026}-party-identifier.example.com");
        assert_eq!(rps[1].0.len(), 32);
        assert_eq!(
            rps[1].1,
            rp_hash("a-very-long-relying-party-identifier.example.com")
        );

        let params = m(vec![(u(1), b(&rp_hash("a.example")))]);
        let r = send(&mut sim, cm(command, &c, &tok, 4, Some(params)));
        assert_eq!(r.at(9).u(), 2);
        let mut seen = vec![(r.at(7).field("id").b().to_vec(), r.at(10).u())];
        assert_eq!(
            r.at(6).field("name").t(),
            format!("user-{}", r.at(6).field("id").b()[0])
        );
        let key = r.at(8);
        assert_eq!(key.get(&V::U(3)), Some(&V::N(-7)));
        let r = sim.ok(command, Some(&m(vec![(u(1), u(5))])));
        assert!(!r.has(9));
        seen.push((r.at(7).field("id").b().to_vec(), r.at(10).u()));
        seen.sort();
        let mut expected = vec![(a1.id.clone(), 1), (a2.id.clone(), 3)];
        expected.sort();
        assert_eq!(seen, expected);
        assert_eq!(
            sim.status(command, Some(&m(vec![(u(1), u(5))]))),
            status::NOT_ALLOWED
        );
    }

    // updateUserInformation: user ID must match; empty fields are removed.
    let (c, tok) = token(&mut sim, 2, "1234", Some(4), None);
    let params = m(vec![
        (u(2), descriptor(&a1.id)),
        (u(3), m(vec![(t("id"), b(&[9])), (t("name"), t("x"))])),
    ]);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 7, Some(params))),
        status::INVALID_PARAMETER
    );
    let params = m(vec![
        (u(2), descriptor(&a1.id)),
        (
            u(3),
            m(vec![
                (t("id"), b(&[1])),
                (t("name"), t("renamed")),
                (t("displayName"), t("")),
            ]),
        ),
    ]);
    send(&mut sim, cm(0x0a, &c, &tok, 7, Some(params)));
    let r = sim.ok(2, Some(&Get::new("a.example").allow(&a1.id).body()));
    assert_eq!(r.at(4), &m(vec![(t("id"), b(&[1]))]), "no names without UV");
    let params = m(vec![(u(1), b(&rp_hash("a.example")))]);
    let r = send(&mut sim, cm(0x0a, &c, &tok, 4, Some(params)));
    let users: Vec<V> = std::iter::once(r.at(6).clone())
        .chain(std::iter::once(
            sim.ok(0x0a, Some(&m(vec![(u(1), u(5))]))).at(6).clone(),
        ))
        .collect();
    assert!(users.contains(&m(vec![(t("id"), b(&[1])), (t("name"), t("renamed"))])));

    // deleteCredential.
    let params = m(vec![(u(2), descriptor(&a1.id))]);
    send(&mut sim, cm(0x0a, &c, &tok, 6, Some(params.clone())));
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 6, Some(params))),
        status::NO_CREDENTIALS
    );
    let get = Get::new("a.example").allow(&a1.id).body();
    assert_eq!(
        sim.status(2, Some(&get)),
        status::NO_CREDENTIALS,
        "deleted for good"
    );
    let r = send(&mut sim, cm(0x0a, &c, &tok, 1, None));
    assert_eq!(r.at(1).u(), 2);
    let params = m(vec![(u(1), b(&rp_hash("none.example")))]);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 4, Some(params))),
        status::NO_CREDENTIALS
    );
}

#[test]
fn management_requires_a_cm_token() {
    let mut sim = with_pin();
    make_rk(&mut sim, "a.example", &[1], 1);
    assert_eq!(
        sim.status(0x0a, Some(&m(vec![(u(1), u(1))]))),
        status::PUAT_REQUIRED
    );
    assert_eq!(
        sim.status(0x0a, Some(&m(vec![(u(1), u(9))]))),
        status::INVALID_SUBCOMMAND
    );
    assert_eq!(
        sim.status(0x0a, Some(&m(vec![]))),
        status::MISSING_PARAMETER
    );
    // mc/ga-only token.
    let (c, tok) = token(&mut sim, 2, "1234", Some(3), None);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 1, None)),
        status::PIN_AUTH_INVALID
    );
    // Wrong MAC, missing protocol, missing params.
    let (c, tok) = token(&mut sim, 2, "1234", Some(4), None);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &[0; 32], 1, None)),
        status::PIN_AUTH_INVALID
    );
    let req = m(vec![(u(1), u(1)), (u(4), b(&[0; 32]))]);
    assert_eq!(sim.status(0x0a, Some(&req)), status::MISSING_PARAMETER);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 6, None)),
        status::MISSING_PARAMETER
    );
    // The MAC covers the parameters exactly.
    let mut req = cm(
        0x0a,
        &c,
        &tok,
        4,
        Some(m(vec![(u(1), b(&rp_hash("a.example")))])),
    );
    if let V::M(entries) = &mut req.1 {
        entries[1].1 = m(vec![(u(1), b(&rp_hash("b.example")))]);
    }
    assert_eq!(status_of(&mut sim, req), status::PIN_AUTH_INVALID);
    // An RP-bound cm token: no metadata or RP list, only its own RP.
    let (c, tok) = token(&mut sim, 2, "1234", Some(4), Some("a.example"));
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 1, None)),
        status::PIN_AUTH_INVALID
    );
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 2, None)),
        status::PIN_AUTH_INVALID
    );
    let params = m(vec![(u(1), b(&rp_hash("b.example")))]);
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 4, Some(params))),
        status::PIN_AUTH_INVALID
    );
    let params = m(vec![(u(1), b(&rp_hash("a.example")))]);
    send(&mut sim, cm(0x0a, &c, &tok, 4, Some(params)));
    // No credentials at all.
    let mut empty = with_pin();
    let (c, tok) = token(&mut empty, 2, "1234", Some(4), None);
    assert_eq!(
        status_of(&mut empty, cm(0x0a, &c, &tok, 2, None)),
        status::NO_CREDENTIALS
    );
    let r = send(&mut empty, cm(0x0a, &c, &tok, 1, None));
    assert_eq!(r.at(1).u(), 0);
}

#[test]
fn reset_needs_touch_within_ten_seconds_and_voids_everything() {
    let mut sim = with_pin();
    let rk = make_rk(&mut sim, "a.example", &[1], 1);
    let nr = registration(&sim.ok(1, Some(&Make::new("a.example", b"nr").body())));
    sim.power_cycle();

    // Too late after power-up.
    sim.platform.now = RESET_WINDOW_MS + 1;
    assert_eq!(sim.raw(&[7], false, None), [status::NOT_ALLOWED]);
    assert_eq!(sim.raw(&[7], true, None), [status::NOT_ALLOWED]);
    // Within the window: waits for a touch, which may come later.
    sim.power_cycle();
    sim.platform.now = 9_000;
    assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
    sim.platform.now = 25_000;
    // Without a touch nothing happened.
    assert!(sim.info().at(4).field("clientPin").bool());
    // A different command in between drops the pending reset.
    assert_eq!(sim.raw(&[7], true, None), [status::NOT_ALLOWED]);
    sim.power_cycle();
    sim.platform.now = 500;
    assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
    sim.platform.now = 20_000;
    // A failing root save: the reset goes on (the PIN and the passkeys are
    // erased), answers OTHER with its record saying so, and the stick makes
    // nothing until the next power-up finishes it with a new root.
    sim.platform.fail_save = true;
    assert_eq!(sim.raw(&[7], true, None), [status::OTHER]);
    assert!(sim.store.is_empty());
    assert!(sim.auth.storage_error());
    assert!(matches!(
        sim.platform.log.last(),
        Some(Log::SetResult(_, status::OTHER))
    ));
    let make = Make::new("a.example", b"x").body();
    assert_ne!(sim.status(1, Some(&make)), 0);
    sim.platform.fail_save = false;
    sim.power_cycle();
    assert_eq!(sim.platform.saved.len(), 1);
    assert_ne!(sim.platform.saved[0].1, ROOT);
    assert_eq!(
        slots::Table::decode(sim.platform.table.as_ref().unwrap()),
        Some(slots::Table::first())
    );
    sim.platform.now = 500;
    assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
    assert_eq!(sim.raw(&[7], true, None), [0]);
    assert_eq!(sim.platform.saved.len(), 2);
    assert_ne!(sim.platform.saved[1].1, sim.platform.saved[0].1);
    assert!(sim.store.is_empty());
    let info = sim.info();
    assert!(!info.at(4).field("clientPin").bool());
    assert!(!info.has(0x14));
    for id in [&rk.id, &nr.id] {
        let get = Get::new("a.example").allow(id).body();
        assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    }
    assert_eq!(
        sim.status(2, Some(&Get::new("a.example").body())),
        status::NO_CREDENTIALS
    );
    // After a power cycle the new root (as saved) is used; PIN can be set again.
    sim.power_cycle();
    let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"u").body())));
    sim.ok(2, Some(&Get::new("a.example").allow(&reg.id).body()));
    set_pin(&mut sim, 1, "abcd");
    assert_eq!(sim.raw(&[7, 0xa0], true, None), [status::INVALID_LENGTH]);
}

fn hmac_input(c: &mut Client, salts: &[u8], protocol_field: bool) -> V {
    let enc = c.encrypt(salts);
    let auth = c.auth_shared(&[&enc]);
    let mut e = vec![
        (u(1), c.cose.clone()),
        (u(2), V::B(enc)),
        (u(3), V::B(auth)),
    ];
    if protocol_field {
        e.push((u(4), u(c.protocol as u64)));
    }
    m(e)
}

fn hmac_output(r: &V, c: &Client) -> Vec<u8> {
    let auth = r.at(2).b();
    assert_eq!(auth[32] & 0x80, 0x80);
    let ext = V::parse(&auth[37..]);
    c.decrypt(ext.field("hmac-secret").b())
}

#[test]
fn hmac_secret_round_trip_both_protocols() {
    let mut sim = with_pin();
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = Make::new("a.example", b"u")
        .rk()
        .ext("hmac-secret", V::Bool(true))
        .token(&c, &tok)
        .body();
    let reg = registration(&sim.ok(1, Some(&make)));
    assert_eq!(
        reg.extensions,
        Some(m(vec![(t("hmac-secret"), V::Bool(true))]))
    );
    let salt1 = [7u8; 32];
    let salt2 = [8u8; 32];
    let mut outputs = vec![];
    for protocol in [1, 2] {
        for uv in [false, true] {
            let mut c = Client::new(&mut sim, protocol);
            let input = hmac_input(&mut c, &[salt1, salt2].concat(), protocol == 2);
            let mut get = Get::new("a.example").ext("hmac-secret", input);
            if uv {
                let (tc, tok) = token(&mut sim, 2, "1234", Some(2), Some("a.example"));
                get = get.token(&tc, &tok);
            }
            let r = sim.ok(2, Some(&get.body()));
            let auth = verify_assertion(&r, &reg.key);
            assert_eq!(auth[32] & 0x04 != 0, uv);
            let out = hmac_output(&r, &c);
            assert_eq!(out.len(), 64);
            outputs.push((protocol, uv, out));
        }
    }
    // Same salts: same secret across protocols; different with and without UV.
    assert_eq!(outputs[0].2, outputs[2].2);
    assert_eq!(outputs[1].2, outputs[3].2);
    assert_ne!(outputs[0].2, outputs[1].2);
    assert_ne!(outputs[0].2[..32], outputs[0].2[32..]);
    // One salt; output1 matches the two-salt output1.
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &salt1, true);
    let r = sim.ok(
        2,
        Some(&Get::new("a.example").ext("hmac-secret", input).body()),
    );
    assert_eq!(hmac_output(&r, &c), outputs[0].2[..32]);
    // Also for a non-discoverable credential, across a power cycle.
    let nr = registration(&sim.ok(1, Some(&Make::new("a.example", b"nr").body())));
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &salt1, true);
    let get = Get::new("a.example")
        .allow(&nr.id)
        .ext("hmac-secret", input)
        .body();
    let first = hmac_output(&sim.ok(2, Some(&get)), &c);
    sim.power_cycle();
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &salt1, true);
    let get = Get::new("a.example")
        .allow(&nr.id)
        .ext("hmac-secret", input)
        .body();
    assert_eq!(hmac_output(&sim.ok(2, Some(&get)), &c), first);
    assert_ne!(first, outputs[0].2[..32]);
}

#[test]
fn hmac_secret_errors_and_get_next_assertion() {
    let mut sim = with_pin();
    for user in [1u8, 2] {
        make_rk(&mut sim, "a.example", &[user], 1);
    }
    let mut c = Client::new(&mut sim, 2);
    let mut input = hmac_input(&mut c, &[1; 32], true);
    // Wrong saltAuth.
    if let V::M(entries) = &mut input {
        entries[2].1 = V::B(vec![0; 32]);
    }
    let get = Get::new("a.example").ext("hmac-secret", input).body();
    assert_eq!(sim.status(2, Some(&get)), status::PIN_AUTH_INVALID);
    // Bad salt length.
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &[1; 48], true);
    let get = Get::new("a.example").ext("hmac-secret", input).body();
    assert_eq!(sim.status(2, Some(&get)), status::INVALID_PARAMETER);
    // up=false is unsupported with hmac-secret.
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &[1; 32], true);
    let get = Get::new("a.example")
        .silent()
        .ext("hmac-secret", input)
        .body();
    assert_eq!(sim.status(2, Some(&get)), status::UNSUPPORTED_OPTION);
    // Unknown protocol.
    let mut c = Client::new(&mut sim, 2);
    let mut input = hmac_input(&mut c, &[1; 32], true);
    if let V::M(entries) = &mut input {
        entries[3].1 = u(5);
    }
    let get = Get::new("a.example").ext("hmac-secret", input).body();
    assert_eq!(sim.status(2, Some(&get)), status::INVALID_PARAMETER);
    // Each credential from GetNextAssertion gets its own output.
    let mut c = Client::new(&mut sim, 2);
    let input = hmac_input(&mut c, &[1; 32], true);
    let get = Get::new("a.example").ext("hmac-secret", input).body();
    let first = hmac_output(&sim.ok(2, Some(&get)), &c);
    let second = hmac_output(&sim.ok(8, None), &c);
    assert_ne!(first, second);
    assert_eq!(first.len(), 32);
}

/// Deleting a passkey and changing its names need a press and are recorded
/// first; listing goes to the burst. A record that cannot be written leaves
/// the passkey as it was: no path deletes one on an error.
#[test]
fn deletion_and_names_need_a_press_and_a_record() {
    let mut sim = with_pin();
    let a1 = make_rk(&mut sim, "a.example", &[1], 1);
    let (c, tok) = token(&mut sim, 2, "1234", Some(4), None);

    sim.platform.log.clear();
    send(&mut sim, cm(0x0a, &c, &tok, 1, None));
    let r = sim.platform.requests();
    assert_eq!(
        (r.len(), r[0].kind, r[0].token),
        (1, log::KIND_LISTED, true)
    );
    assert!(sim.platform.acts().is_empty());

    let params = m(vec![(u(2), descriptor(&a1.id))]);
    sim.touch = false;
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 6, Some(params.clone()))),
        NEED_TOUCH
    );
    sim.touch = true;

    sim.platform.log_fail = true;
    assert_eq!(
        status_of(&mut sim, cm(0x0a, &c, &tok, 6, Some(params.clone()))),
        status::OTHER
    );
    sim.platform.log_fail = false;
    let found = sim.ok(0x02, Some(&Get::new("a.example").allow(&a1.id).body()));
    assert!(found.has(1), "the passkey is still there");

    let (c, tok) = token(&mut sim, 2, "1234", Some(4), None);
    let user = m(vec![(t("id"), V::B(vec![1])), (t("name"), t("renamed"))]);
    let rename = m(vec![(u(2), descriptor(&a1.id)), (u(3), user)]);
    send(&mut sim, cm(0x0a, &c, &tok, 7, Some(rename)));
    let a = *sim.platform.acts().last().unwrap();
    assert_eq!(
        (a.op, a.auth, a.flags),
        (log::OP_RENAME, log::AUTH_PIN_TOKEN, log::SIGNED_UP)
    );
    assert_eq!(a.rp_id_hash.as_slice(), rp_hash("a.example").as_slice());

    send(&mut sim, cm(0x0a, &c, &tok, 6, Some(params)));
    assert_eq!(sim.platform.acts().last().unwrap().op, log::OP_DELETE);
    assert_eq!(
        sim.status(0x02, Some(&Get::new("a.example").allow(&a1.id).body())),
        status::NO_CREDENTIALS
    );
}
