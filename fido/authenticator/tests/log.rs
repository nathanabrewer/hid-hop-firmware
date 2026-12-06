// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! The sign-in log (docs/AUDIT-LOG-TOUCHLESS.md, section 6): one record per
//! act, written before what it describes; requests without an act go to the
//! burst before they sign or answer; a log that cannot be written fails the
//! request with nothing changed; the log may hold or refuse a request.

mod common;
use common::*;
use hidhop_authenticator::*;

fn last_act(s: &Sim) -> LogAct {
    *s.platform.acts().last().expect("an act was logged")
}

#[test]
fn a_registration_and_a_sign_in_are_one_record_each() {
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1, 2, 3]).body())));
    assert_eq!(
        s.platform.log.len(),
        1,
        "one record, written once the press came"
    );
    let a = last_act(&s);
    assert_eq!((a.op, a.result, a.slot), (log::OP_REGISTER, status::OK, 0));
    assert_eq!(
        (a.flags, a.auth, a.signed),
        (log::SIGNED_UP, log::AUTH_PRESS, log::SIGNED_UP)
    );
    assert_eq!(a.rp_id_hash.as_slice(), rp_hash("example.com").as_slice());

    s.platform.log.clear();
    let g = s.ok(0x02, Some(&Get::new("example.com").allow(&reg.id).body()));
    verify_assertion(&g, &reg.key);
    assert_eq!(s.platform.log.len(), 1);
    let a = last_act(&s);
    assert_eq!(
        (a.op, a.result, a.signed),
        (log::OP_SIGN_IN, status::OK, log::SIGNED_UP)
    );
    assert_eq!(a.rp_id_hash.as_slice(), rp_hash("example.com").as_slice());
}

#[test]
fn further_assertions_are_counted_on_the_sign_in_record() {
    let mut s = Sim::new();
    for i in 0..CAPACITY as u8 {
        s.ok(0x01, Some(&Make::new("example.com", &[i]).rk().body()));
    }
    s.platform.log.clear();
    let first = s.ok(0x02, Some(&Get::new("example.com").body()));
    assert_eq!(first.at(5).u(), CAPACITY as u64);
    for _ in 1..CAPACITY {
        s.ok(0x08, None);
    }
    let acts = s.platform.acts();
    assert_eq!(acts.len(), 1, "one record for the whole sign-in");
    let seq = match s.platform.log[0] {
        Log::Act(_, seq) => seq,
        other => panic!("expected the act first, got {other:?}"),
    };
    let more = s
        .platform
        .log
        .iter()
        .filter(|l| **l == Log::More(seq))
        .count();
    assert_eq!(more, CAPACITY - 1);
}

#[test]
fn a_silent_sign_in_goes_to_the_burst_with_its_site() {
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[9]).body())));
    s.platform.log.clear();
    let g = s.ok(
        0x02,
        Some(&Get::new("example.com").allow(&reg.id).silent().body()),
    );
    verify_assertion(&g, &reg.key);
    assert!(
        s.platform.acts().is_empty(),
        "no press, no record of an act"
    );
    let r = s.platform.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(
        (r[0].kind, r[0].signed, r[0].token),
        (log::KIND_SILENT, 0, false)
    );
    assert_eq!(
        r[0].rp_id_hash,
        Some(rp_hash("example.com").as_slice().try_into().unwrap())
    );
}

#[test]
fn a_silent_sign_in_with_a_token_is_listed_with_the_uv_bit() {
    let mut s = Sim::new();
    set_pin(&mut s, 2, "1234");
    let (c, tok) = token(&mut s, 2, "1234", Some(3), Some("example.com"));
    let make = Make::new("example.com", &[5]).token(&c, &tok).body();
    let reg = registration(&s.ok(0x01, Some(&make)));
    let (c, tok) = token(&mut s, 2, "1234", Some(2), Some("example.com"));
    s.platform.log.clear();
    let get = Get::new("example.com")
        .allow(&reg.id)
        .silent()
        .token(&c, &tok)
        .body();
    s.ok(0x02, Some(&get));
    let r = s.platform.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].kind, log::KIND_SILENT_TOKEN);
    assert!(r[0].token);
    assert_eq!(r[0].signed, log::SIGNED_UV);
}

#[test]
fn a_pin_token_goes_to_the_burst_and_a_phone_token_is_a_record() {
    let mut s = Sim::new();
    set_pin(&mut s, 2, "1234");
    s.platform.log.clear();
    token(&mut s, 2, "1234", Some(2), Some("example.com"));
    assert!(s.platform.acts().is_empty());
    let r = s.platform.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].kind, log::KIND_PIN_REQUEST);
    assert_eq!(
        r[0].rp_id_hash,
        Some(rp_hash("example.com").as_slice().try_into().unwrap())
    );
    assert_eq!(
        s.platform.log.last(),
        Some(&Log::Outcome(log::KIND_PIN_TOKEN, 0))
    );

    // A wrong PIN is an outcome of the request, logged before the reply.
    let mut c = Client::new(&mut s, 2);
    let bad = token_request(&mut c, "9999", Some(2), Some("example.com"));
    assert_eq!(s.status(0x06, Some(&bad)), status::PIN_INVALID);
    assert_eq!(
        s.platform.log.last(),
        Some(&Log::Outcome(log::KIND_WRONG_PIN, status::PIN_INVALID))
    );

    // A token approved on the phone is an act.
    let mut s = Sim::new();
    s.platform.uv = true;
    s.uv = Uv::Approve;
    let c = Client::new(&mut s, 2);
    let req = m(vec![
        (u(1), u(2)),
        (u(2), u(6)),
        (u(3), c.cose.clone()),
        (u(9), u(2)),
        (u(10), t("example.com")),
    ]);
    s.platform.log.clear();
    s.ok(0x06, Some(&req));
    let a = last_act(&s);
    assert_eq!(
        (a.op, a.auth, a.flags),
        (log::OP_PHONE_TOKEN, log::AUTH_PHONE, log::SIGNED_UV)
    );
    assert_eq!(a.rp_id_hash.as_slice(), rp_hash("example.com").as_slice());
}

#[test]
fn a_right_pin_usually_costs_no_write() {
    let mut s = Sim::new();
    set_pin(&mut s, 2, "1234");
    token(&mut s, 2, "1234", None, None); // stored 7, RAM 8
    let before = s.store.writes;
    token(&mut s, 2, "1234", None, None);
    // The decrement stores 7 again; the store under test counts it, flash
    // would skip it (NVS writes nothing for an unchanged value). No
    // write-back: the stored value is already the resting one.
    assert_eq!(s.store.writes, before + 1);
    // After wrong PINs, one write-back to the resting value.
    assert_eq!(wrong(&mut s, "0000"), status::PIN_INVALID);
    assert_eq!(wrong(&mut s, "0000"), status::PIN_INVALID);
    let before = s.store.writes;
    token(&mut s, 2, "1234", None, None);
    assert_eq!(
        s.store.writes,
        before + 2,
        "decrement, then write back to max - 1"
    );
    let r = s.ok(0x06, Some(&m(vec![(u(1), u(2)), (u(2), u(1))])));
    assert_eq!(
        r.at(3).u(),
        PIN_RETRIES as u64,
        "the count shown is the maximum"
    );
}

fn wrong(s: &mut Sim, pin: &str) -> u8 {
    let mut c = Client::new(s, 2);
    let req = token_request(&mut c, pin, None, None);
    s.status(0x06, Some(&req))
}

#[test]
fn a_failed_record_fails_the_request_and_changes_nothing() {
    // Registration: no passkey stored, nothing signed.
    let mut s = Sim::new();
    s.platform.log_fail = true;
    let out = s.send(0x01, Some(&Make::new("example.com", b"alice").rk().body()));
    assert_eq!(out, vec![status::OTHER]);
    s.platform.log_fail = false;
    assert_eq!(
        s.status(0x02, Some(&Get::new("example.com").body())),
        status::NO_CREDENTIALS
    );

    // Sign-in with a press: no signature, no presence remembered, no
    // further assertions armed.
    let mut s = Sim::new();
    s.ok(0x01, Some(&Make::new("example.com", b"alice").rk().body()));
    s.ok(0x01, Some(&Make::new("example.com", b"bob").rk().body()));
    s.platform.log_fail = true;
    assert_eq!(
        s.send(0x02, Some(&Get::new("example.com").body())),
        vec![status::OTHER]
    );
    s.platform.log_fail = false;
    assert_eq!(s.status(0x08, None), status::NOT_ALLOWED);

    // A silent sign-in the log cannot record is not signed either.
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1]).body())));
    s.platform.log_fail = true;
    let get = Get::new("example.com").allow(&reg.id).silent().body();
    assert_eq!(s.send(0x02, Some(&get)), vec![status::OTHER]);

    // A further assertion the log cannot count is not released.
    let mut s = Sim::new();
    s.ok(0x01, Some(&Make::new("example.com", b"alice").rk().body()));
    s.ok(0x01, Some(&Make::new("example.com", b"bob").rk().body()));
    s.ok(0x02, Some(&Get::new("example.com").body()));
    s.platform.log_fail = true;
    assert_eq!(s.send(0x08, None), vec![status::OTHER]);
    s.platform.log_fail = false;
    assert_eq!(s.status(0x08, None), status::NOT_ALLOWED);
}

#[test]
fn the_log_may_hold_or_refuse_a_request_without_an_act() {
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1]).body())));
    let get = Get::new("example.com").allow(&reg.id).silent().body();
    let mut input = vec![0x02];
    input.extend(get.bytes());

    s.platform.decision = LogDecision::Wait(1500);
    assert_eq!(s.raw(&input, false, None), vec![NEED_WAIT, 0xdc, 0x05]);
    s.platform.decision = LogDecision::Refused;
    assert_eq!(s.raw(&input, false, None), vec![status::OPERATION_DENIED]);
    s.platform.decision = LogDecision::Failed;
    assert_eq!(s.raw(&input, false, None), vec![status::OTHER]);
    s.platform.decision = LogDecision::Go;
    assert_eq!(s.raw(&input, false, None)[0], status::OK);

    // An error outcome without an act goes to the burst too; refused there,
    // the host hears OPERATION_DENIED.
    let bogus = [0x01u8; HANDLE_LEN];
    s.platform.log.clear();
    assert_eq!(
        s.status(0x02, Some(&Get::new("example.com").allow(&bogus).body())),
        status::NO_CREDENTIALS
    );
    let r = s.platform.requests();
    assert_eq!(
        (r[0].kind, r[0].result),
        (log::KIND_NO_CREDS, status::NO_CREDENTIALS)
    );
    s.platform.decision = LogDecision::Refused;
    assert_eq!(
        s.status(0x02, Some(&Get::new("example.com").allow(&bogus).body())),
        status::OPERATION_DENIED
    );
}

#[test]
fn an_error_after_a_press_is_a_record_with_its_status() {
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1]).body())));
    s.platform.log.clear();
    // Excluded: the press is an act; its record carries the error.
    let make = Make::new("example.com", &[2]).exclude(&reg.id).body();
    assert_eq!(s.status(0x01, Some(&make)), status::CREDENTIAL_EXCLUDED);
    let a = last_act(&s);
    assert_eq!(
        (a.op, a.result, a.flags),
        (
            log::OP_REGISTER,
            status::CREDENTIAL_EXCLUDED,
            log::SIGNED_UP
        )
    );
    assert!(s.platform.requests().is_empty());
}

#[test]
fn pin_changes_park_for_a_press_and_are_recorded_first() {
    let mut s = Sim::new();
    s.touch = false;
    let mut c = Client::new(&mut s, 2);
    let req = set_pin_request(&mut c, "1234");
    assert_eq!(s.send(0x06, Some(&req)), vec![NEED_TOUCH]);
    assert!(
        s.platform.log.is_empty(),
        "nothing logged or stored while parked"
    );
    s.touch = true;
    assert_eq!(s.send(0x06, Some(&req)), vec![0]);
    assert_eq!(last_act(&s).op, log::OP_PIN_SET);

    // A failed record leaves the PIN unset.
    let mut s = Sim::new();
    s.platform.log_fail = true;
    let mut c = Client::new(&mut s, 2);
    let req = set_pin_request(&mut c, "1234");
    assert_eq!(s.send(0x06, Some(&req)), vec![status::OTHER]);
    let r = s.ok(0x06, Some(&m(vec![(u(1), u(2)), (u(2), u(1))])));
    assert_eq!(r.at(3).u(), PIN_RETRIES as u64);
    s.platform.log_fail = false;
    set_pin(&mut s, 2, "1234"); // still possible: it was never set
}

#[test]
fn the_ring_ending_a_session_closes_it() {
    let mut s = Sim::new();
    s.platform.session_open = true;
    s.platform.ring_ends_session = true;
    s.ok(0x01, Some(&Make::new("example.com", &[1]).body()));
    assert!(!s.platform.session_open);
}

#[test]
fn log_entries_never_carry_root_material() {
    let mut s = Sim::new();
    let mut roots = [[0u8; 32]; SLOTS];
    roots[0] = [0x7c; 32];
    assert!(s.auth.set_keys(&roots, 1, 0));
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[4]).body())));
    s.ok(0x02, Some(&Get::new("example.com").allow(&reg.id).body()));
    s.ok(
        0x02,
        Some(&Get::new("example.com").allow(&reg.id).silent().body()),
    );
    assert!(!s.platform.log.is_empty());
    for entry in &s.platform.log {
        let site = match entry {
            Log::Act(a, _) | Log::SessionOpen(a, _) => Some(a.rp_id_hash),
            Log::Request(r) => r.rp_id_hash,
            _ => None,
        };
        assert_ne!(site, Some([0x7c; 32]), "a root pattern leaked into the log");
    }
}

#[test]
fn a_request_that_times_out_or_is_cancelled_counts_in_the_burst() {
    let mut s = Sim::new();
    s.touch = false;
    let body = Make::new("example.com", &[1]).body();
    assert_eq!(s.send(0x01, Some(&body)), [NEED_TOUCH]);
    assert!(s.platform.log.is_empty(), "a park is not logged");
    s.auth.ended(&mut s.platform, 0x2f);
    let r = s.platform.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(
        (r[0].kind, r[0].result, r[0].ended, r[0].token),
        (log::KIND_TIMED_OUT, 0x2f, true, false)
    );
    assert_eq!(
        r[0].rp_id_hash.map(|h| h.to_vec()),
        Some(rp_hash("example.com"))
    );
    // Once only.
    s.auth.ended(&mut s.platform, 0x2f);
    assert_eq!(s.platform.log.len(), 1);
    // authenticatorSelection, cancelled: names no site.
    assert_eq!(s.send(0x0b, None), [NEED_TOUCH]);
    s.auth.ended(&mut s.platform, 0x2d);
    let r = s.platform.requests();
    assert_eq!(
        (r[1].kind, r[1].result, r[1].rp_id_hash),
        (log::KIND_CANCELLED, 0x2d, None)
    );
    // A request that ended with its own answer leaves nothing to log.
    s.touch = true;
    s.ok(0x0b, None);
    s.auth.ended(&mut s.platform, 0x2f);
    assert_eq!(s.platform.requests().len(), 2);
    assert!(s.platform.acts().is_empty());
}

#[test]
fn a_phone_approval_whose_press_never_came_is_an_act() {
    let mut s = Sim::new();
    s.platform.uv = true;
    s.uv = Uv::Approve;
    s.touch = false;
    let body = Make::new("example.com", &[1]).uv().body();
    assert_eq!(s.send(0x01, Some(&body)), [NEED_TOUCH]);
    assert!(s.platform.log.is_empty());
    s.auth.ended(&mut s.platform, 0x2f);
    let a = s.platform.acts();
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0].op, a[0].result, a[0].auth, a[0].flags, a[0].signed),
        (log::OP_REGISTER, 0x2f, log::AUTH_PHONE, log::SIGNED_UV, 0)
    );
    assert_eq!(a[0].rp_id_hash.to_vec(), rp_hash("example.com"));
    assert!(s.platform.requests().is_empty());
}

#[test]
fn a_log_that_cannot_be_written_never_says_which_sites_have_a_passkey() {
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1]).body())));
    s.platform.log_fail = true;
    // Silent: a site with a passkey and one without get the same answer.
    let with = Get::new("example.com").allow(&reg.id).silent().body();
    let without = Get::new("example.org").silent().body();
    assert_eq!(s.send(0x02, Some(&with)), vec![status::OTHER]);
    assert_eq!(s.send(0x02, Some(&without)), vec![status::OTHER]);
    // With a press, an error the record could not be written for is OTHER too.
    assert_eq!(
        s.send(0x02, Some(&Get::new("example.org").body())),
        vec![status::OTHER]
    );
}

#[test]
fn a_pin_attempt_whose_outcome_cannot_be_written_gets_no_token() {
    let mut s = Sim::new();
    set_pin(&mut s, 2, "1234");
    s.platform.outcome_fail = true;
    let mut c = Client::new(&mut s, 2);
    let req = token_request(&mut c, "1234", None, None);
    assert_eq!(s.send(0x06, Some(&req)), vec![status::OTHER]);
    let mut c = Client::new(&mut s, 2);
    let req = token_request(&mut c, "9999", None, None);
    assert_eq!(s.send(0x06, Some(&req)), vec![status::OTHER]);
    s.platform.outcome_fail = false;
    let (_, tok) = token(&mut s, 2, "1234", None, None);
    assert_eq!(tok.len(), 32);
}

#[test]
fn a_record_that_ends_the_session_through_the_ring_closes_it_on_every_path() {
    // The final error of a pressed registration, written as an act.
    let mut s = Sim::new();
    let reg = registration(&s.ok(0x01, Some(&Make::new("example.com", &[1]).body())));
    s.platform.ring_ends_session = true;
    s.platform.session_open = true;
    let make = Make::new("example.com", &[2]).exclude(&reg.id).body();
    assert_eq!(s.status(0x01, Some(&make)), status::CREDENTIAL_EXCLUDED);
    assert!(!s.platform.session_open);
}

#[test]
fn a_token_whose_first_use_the_log_stopped_keeps_its_first_use_limit() {
    let mut s = Sim::new();
    set_pin(&mut s, 2, "1234");
    let (c, tok) = token(&mut s, 2, "1234", Some(3), Some("example.com"));
    let make = Make::new("example.com", &[5]).token(&c, &tok).body();
    let reg = registration(&s.ok(0x01, Some(&make)));
    for (decision, code) in [
        (LogDecision::Refused, status::OPERATION_DENIED),
        (LogDecision::Failed, status::OTHER),
    ] {
        let (c, tok) = token(&mut s, 2, "1234", Some(2), Some("example.com"));
        let get = Get::new("example.com")
            .allow(&reg.id)
            .silent()
            .token(&c, &tok)
            .body();
        s.platform.decision = decision;
        assert_eq!(s.status(0x02, Some(&get)), code);
        s.platform.decision = LogDecision::Go;
        s.platform.now += 31_000;
        assert_eq!(s.status(0x02, Some(&get)), status::PIN_AUTH_INVALID);
    }
    // A first use the log let through keeps the token past 30 seconds.
    let (c, tok) = token(&mut s, 2, "1234", Some(2), Some("example.com"));
    let get = Get::new("example.com")
        .allow(&reg.id)
        .silent()
        .token(&c, &tok)
        .body();
    assert_eq!(s.status(0x02, Some(&get)), status::OK);
    s.platform.now += 31_000;
    assert_eq!(s.status(0x02, Some(&get)), status::OK);
}
