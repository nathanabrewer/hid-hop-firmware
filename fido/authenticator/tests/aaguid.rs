// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! The AAGUID: what each build presents, from one source, and that it is no
//! input to credential IDs or keys.
mod common;
use common::*;
use hidhop_authenticator::*;

fn is_v4(u: &[u8; 16]) -> bool {
    u[6] >> 4 == 4 && u[8] & 0xc0 == 0x80
}

#[test]
fn the_values_are_random_v4_uuids_and_distinct() {
    for (name, u) in [
        ("HID-HOP", aaguid::HIDHOP),
        ("HID-HOP Pro", aaguid::HIDHOP_PRO),
    ] {
        assert!(is_v4(&u), "{name}: version 4, variant 10xx");
        assert_ne!(u, [0; 16], "{name}");
    }
    assert_ne!(aaguid::HIDHOP, aaguid::HIDHOP_PRO);
    assert_eq!(aaguid::NONE, [0; 16]);
}

#[test]
fn only_known_models_present_a_model() {
    assert_eq!(aaguid::for_model(aaguid::MODEL_FLASH_KEYS), &aaguid::HIDHOP);
    for model in 0..=u8::MAX {
        let u = aaguid::for_model(model);
        // Nothing presents the reserved value yet.
        assert_ne!(u, &aaguid::HIDHOP_PRO, "model {model}");
        if model != aaguid::MODEL_FLASH_KEYS {
            assert_eq!(u, &aaguid::NONE, "model {model}");
        }
    }
}

#[test]
fn get_info_and_new_credentials_carry_the_platform_value() {
    for value in [aaguid::HIDHOP, aaguid::NONE] {
        let mut sim = Sim::new();
        sim.platform.aaguid = value;
        assert_eq!(sim.info().at(3).b(), &value);
        let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"u").body())));
        assert_eq!(&reg.auth[37..53], &value);
        let reg = registration(&sim.ok(1, Some(&Make::new("a.example", b"v").rk().body())));
        assert_eq!(&reg.auth[37..53], &value);
    }
}

/// Credentials made by a build that presented no model (every build before
/// this one) still sign in after the firmware presents one: the AAGUID is no
/// input to the credential ID, the credential key or the root.
#[test]
fn credentials_made_without_a_model_still_assert() {
    let mut sim = Sim::new();
    sim.platform.aaguid = aaguid::NONE;
    let old = registration(&sim.ok(1, Some(&Make::new("a.example", b"u").body())));
    let old_rk = registration(&sim.ok(1, Some(&Make::new("b.example", b"v").rk().body())));
    assert_eq!(&old.auth[37..53], &[0; 16]);

    // The firmware update: a power cycle into a build with a model.
    sim.power_cycle();
    sim.platform.aaguid = aaguid::HIDHOP;

    let r = sim.ok(2, Some(&Get::new("a.example").allow(&old.id).body()));
    verify_assertion(&r, &old.key);
    assert_eq!(r.at(1).field("id").b(), &old.id[..]);
    let r = sim.ok(2, Some(&Get::new("b.example").body()));
    verify_assertion(&r, &old_rk.key);
    assert_eq!(r.at(1).field("id").b(), &old_rk.id[..]);

    // The same request under either AAGUID makes the same credential key:
    // two sims with the same root and random source differ only in it.
    let mut a = Sim::new();
    let mut b = Sim::new();
    a.platform.aaguid = aaguid::NONE;
    b.platform.aaguid = aaguid::HIDHOP;
    let ra = registration(&a.ok(1, Some(&Make::new("c.example", b"w").body())));
    let rb = registration(&b.ok(1, Some(&Make::new("c.example", b"w").body())));
    assert_eq!(ra.id, rb.id);
    assert_eq!(ra.key, rb.key);
    assert_ne!(ra.auth[37..53], rb.auth[37..53]);
}
