// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Non-discoverable credentials, GetInfo, selection and input limits.
mod common;
use common::*;
use hidhop_authenticator::*;

#[test]
fn get_info_advertises_ctap21_features_canonically() {
    let mut sim = Sim::new();
    let info = sim.info();
    assert_eq!(info.at(1), &V::A(vec![t("FIDO_2_0"), t("FIDO_2_1")]));
    assert_eq!(info.at(2), &V::A(vec![t("credProtect"), t("hmac-secret")]));
    assert_eq!(info.at(3).b(), &aaguid::HIDHOP);
    let options = info.at(4);
    for (name, value) in [
        ("rk", true),
        ("up", true),
        ("credMgmt", true),
        ("clientPin", false),
        ("pinUvAuthToken", true),
        ("makeCredUvNotRqd", true),
        ("credentialMgmtPreview", true),
    ] {
        assert_eq!(options.field(name).bool(), value, "{name}");
    }
    assert!(options.get(&t("uv")).is_none());
    assert_eq!(info.at(5).u(), 1024);
    assert_eq!(info.at(6), &V::A(vec![u(2), u(1)]));
    assert_eq!(info.at(7).u(), 8);
    assert_eq!(info.at(8).u(), HANDLE_LEN as u64);
    assert_eq!(info.at(9), &V::A(vec![t("usb")]));
    assert_eq!(info.at(10).len(), 1);
    assert_eq!(info.at(13).u(), 4);
    assert_eq!(info.at(14).u(), FIRMWARE_VERSION as u64);
    assert!(!info.has(0x11));
    // No remaining-passkeys count: the store is shared by every key slot.
    assert!(!info.has(0x14));

    // Built-in UV and the PIN state are reported as they change.
    sim.platform.uv = true;
    set_pin(&mut sim, 2, "1234");
    let info = sim.info();
    assert!(info.at(4).field("uv").bool());
    assert!(info.at(4).field("clientPin").bool());
    assert_eq!(info.at(0x11).u(), 1);
    assert_eq!(sim.raw(&[4, 0xa0], false, None), [status::INVALID_LENGTH]);
}

#[test]
fn registration_and_assertion_are_verifiable_and_rp_bound() {
    let mut sim = Sim::new();
    let reg = registration(&sim.ok(1, Some(&Make::new("example.com", b"u").body())));
    assert_eq!(&reg.auth[..32], &rp_hash("example.com")[..]);
    assert_eq!(reg.flags, 0x41); // UP + AT, no UV without verification
    assert_eq!(reg.id.len(), HANDLE_LEN);
    assert_eq!(
        reg.id[0], 1,
        "level-1 non-discoverable IDs keep the original format"
    );

    let get = Get::new("example.com").allow(&reg.id).body();
    let mut input = vec![2];
    input.extend(get.bytes());
    assert_eq!(sim.raw(&input, false, None), [NEED_TOUCH]);
    let r = sim.ok(2, Some(&get));
    let auth = verify_assertion(&r, &reg.key);
    assert_eq!(auth.len(), 37);
    assert_eq!(auth[32], 0x01);
    assert_eq!(r.at(1).field("id").b(), &reg.id[..]);
    assert!(
        !r.has(4) && !r.has(5),
        "no user or count for server-side credentials"
    );

    // Silent probe: no touch, UP clear, still a valid signature.
    sim.touch = false;
    let r = sim.ok(
        2,
        Some(&Get::new("example.com").allow(&reg.id).silent().body()),
    );
    assert_eq!(verify_assertion(&r, &reg.key)[32], 0);
    sim.touch = true;

    let wrong_rp = Get::new("evil.example").allow(&reg.id).body();
    assert_eq!(sim.status(2, Some(&wrong_rp)), status::NO_CREDENTIALS);
    let mut tampered = reg.id.clone();
    tampered[2] ^= 1;
    let get = Get::new("example.com").allow(&tampered).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);
    let mut flagged = reg.id.clone();
    flagged[0] = 3; // claims a different policy: the MAC covers it
    let get = Get::new("example.com").allow(&flagged).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);

    // Byte 1 names no slot: it is 0, and the MAC covers it.
    assert_eq!(reg.id[1], 0);
    let mut slotted = reg.id.clone();
    slotted[1] = 1;
    let get = Get::new("example.com").allow(&slotted).body();
    assert_eq!(sim.status(2, Some(&get)), status::NO_CREDENTIALS);

    // Another root does not recognise the credential, in any slot.
    let mut other = Sim::new();
    let mut roots = [[0u8; 32]; SLOTS];
    roots[0] = [1; 32];
    roots[1] = [2; 32];
    other.auth.set_keys(&roots, 3, 0);
    let get = Get::new("example.com").allow(&reg.id).body();
    assert_eq!(other.status(2, Some(&get)), status::NO_CREDENTIALS);
    other.auth.set_keys(&roots, 3, 1);
    assert_eq!(other.status(2, Some(&get)), status::NO_CREDENTIALS);

    // Excluded: still needs a touch first, then CREDENTIAL_EXCLUDED.
    let make = Make::new("example.com", b"u").exclude(&reg.id).body();
    let mut input = vec![1];
    input.extend(make.bytes());
    assert_eq!(sim.raw(&input, false, None), [NEED_TOUCH]);
    assert_eq!(sim.status(1, Some(&make)), status::CREDENTIAL_EXCLUDED);
    let make = Make::new("other.example", b"u").exclude(&reg.id).body();
    assert_eq!(sim.status(1, Some(&make)), 0);

    // A fresh authenticator with the same root reproduces the credential.
    let mut again = Sim::new();
    let r = again.ok(2, Some(&Get::new("example.com").allow(&reg.id).body()));
    verify_assertion(&r, &reg.key);
    let second = registration(&sim.ok(1, Some(&Make::new("example.com", b"u").body())));
    assert_ne!(second.id, reg.id);
}

#[test]
fn make_credential_parameter_errors() {
    let mut sim = Sim::new();
    let good = Make::new("example.com", b"u").body();
    let without = |key: u64| {
        let V::M(entries) = good.clone() else {
            unreachable!()
        };
        V::M(entries.into_iter().filter(|(k, _)| *k != u(key)).collect())
    };
    for key in [1, 2, 3, 4] {
        assert_eq!(
            sim.status(1, Some(&without(key))),
            status::MISSING_PARAMETER
        );
    }
    let mut rs256 = Make::new("example.com", b"u").body();
    if let V::M(entries) = &mut rs256 {
        entries[3].1 = V::A(vec![m(vec![
            (t("alg"), V::N(-257)),
            (t("type"), t("public-key")),
        ])]);
    }
    assert_eq!(sim.status(1, Some(&rs256)), status::UNSUPPORTED_ALGORITHM);
    let mut up_false = Make::new("example.com", b"u");
    up_false.up = Some(false);
    assert_eq!(
        sim.status(1, Some(&up_false.body())),
        status::INVALID_OPTION
    );
    // "uv" without a built-in method is an invalid option.
    let uv = Make::new("example.com", b"u").uv().body();
    assert_eq!(sim.status(1, Some(&uv)), status::INVALID_OPTION);
    let long_user = Make::new("example.com", &[1; 65]).body();
    assert_eq!(sim.status(1, Some(&long_user)), status::INVALID_PARAMETER);
    let mut enterprise = Make::new("example.com", b"u").body();
    if let V::M(entries) = &mut enterprise {
        entries.push((u(10), u(1)));
    }
    assert_eq!(sim.status(1, Some(&enterprise)), status::INVALID_PARAMETER);
    // pinUvAuthParam without a protocol, or an unknown protocol.
    let mut no_protocol = Make::new("example.com", b"u").body();
    if let V::M(entries) = &mut no_protocol {
        entries.push((u(8), b(&[0; 32])));
    }
    assert_eq!(sim.status(1, Some(&no_protocol)), status::MISSING_PARAMETER);
    let bad = Make::new("example.com", b"u").param(3, vec![0; 32]).body();
    assert_eq!(sim.status(1, Some(&bad)), status::INVALID_PARAMETER);
    // Duplicate keys and trailing bytes are malformed.
    let mut input = vec![1];
    input.extend(good.bytes());
    input.push(0);
    assert_eq!(sim.raw(&input, true, None), [status::INVALID_CBOR]);
    let mut dup = good.clone();
    if let V::M(entries) = &mut dup {
        entries.push((u(1), b(&CDH)));
    }
    assert_eq!(sim.status(1, Some(&dup)), status::INVALID_CBOR);
}

#[test]
fn unknown_commands_and_strict_limits() {
    let mut sim = Sim::new();
    for command in 0u8..=255 {
        if ![1, 2, 4, 6, 7, 8, 0x0a, 0x0b, 0x41].contains(&command) {
            assert_eq!(sim.raw(&[command], true, None), [status::INVALID_COMMAND]);
        }
    }
    assert_eq!(
        sim.raw(&vec![1; 1025], true, None),
        [status::INVALID_LENGTH]
    );
    let mut tiny = [0u8; 1];
    let n = sim.auth.process(
        &mut sim.platform,
        &mut sim.store,
        &[4],
        false,
        None,
        &mut tiny,
    );
    assert_eq!(n, 1);
    assert_eq!(tiny[0], status::OTHER);
    // No occupied slot: credential operations fail, GetInfo still works.
    let mut empty = Sim::new();
    empty.auth.set_keys(&[[0; 32]; SLOTS], 0, 0);
    assert!(!empty.auth.set_keys(&[[0; 32]; SLOTS], 0, 8));
    let make = Make::new("example.com", b"u").body();
    assert_eq!(empty.status(1, Some(&make)), status::NO_CREDENTIALS);
    empty.info();
}

#[test]
fn selection_waits_for_touch() {
    let mut sim = Sim::new();
    assert_eq!(sim.raw(&[0x0b], false, None), [NEED_TOUCH]);
    assert_eq!(sim.raw(&[0x0b], true, None), [0]);
    assert_eq!(sim.raw(&[0x0b, 0xa0], true, None), [status::INVALID_LENGTH]);
}

#[test]
fn malformed_input_corpus_never_panics_or_returns_secret() {
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    let mut state = 0x87654321u32;
    for size in 0..1025 {
        let mut input = vec![0u8; size];
        for byte in &mut input {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        if !input.is_empty() {
            input[0] = [1, 2, 6, 7, 8, 0x0a, 0x0b][size % 7];
        }
        if input.is_empty() {
            continue;
        }
        for touched in [false, true] {
            let out = sim.raw(&input, touched, Some(true));
            assert!(!out.windows(32).any(|w| w == ROOT));
        }
    }
}
