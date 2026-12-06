// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

use hidhop_fido_protocol::Endpoint;
fn main() {
    let mut endpoint = Endpoint::new();
    let mut report = [0u8; 64];
    report[..4].fill(255);
    report[4] = 0x86;
    report[6] = 8;
    let init = endpoint.receive(&report, 0).unwrap();
    report.fill(0);
    report[..4].copy_from_slice(&init.payload()[8..12]);
    report[4] = 0x90;
    report[6] = 1;
    report[7] = 4;
    let response = endpoint.receive(&report, 1).unwrap();
    for byte in response.payload() {
        print!("{byte:02x}");
    }
    println!();
}
