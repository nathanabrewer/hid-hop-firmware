// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

use hidhop_authenticator::generate_master_key;

#[test]
fn generation_requires_device_randomness_and_binds_optional_input() {
    let random = [0x3c; 32];
    let extra = [0x72; 32];
    let plain = generate_master_key(&random, None, 0).unwrap();
    let mixed = generate_master_key(&random, Some(&extra), 0).unwrap();
    assert_ne!(*plain, *mixed);
    assert_ne!(*mixed, extra);
    assert_ne!(*mixed, random);
    assert_eq!(
        *mixed,
        *generate_master_key(&random, Some(&extra), 0).unwrap()
    );
    assert_ne!(
        *mixed,
        *generate_master_key(&[0x3d; 32], Some(&extra), 0).unwrap()
    );
    assert_ne!(
        *mixed,
        *generate_master_key(&random, Some(&[0x73; 32]), 0).unwrap()
    );
    assert_ne!(
        *mixed,
        *generate_master_key(&random, Some(&extra), 1).unwrap()
    );
    // Predictable extra input is permitted; the independent device RNG is mandatory.
    assert!(generate_master_key(&random, Some(&[0; 32]), 7).is_some());
    assert!(generate_master_key(&[0; 32], Some(&extra), 0).is_none());
    assert!(generate_master_key(&random, None, 8).is_none());
}
