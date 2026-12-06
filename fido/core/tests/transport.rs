// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

use hidhop_fido_protocol::*;

fn initial(cid: u32, cmd: u8, payload: &[u8], declared: usize) -> [u8; 64] {
    let mut p = [0; 64];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = cmd | 0x80;
    p[5..7].copy_from_slice(&(declared as u16).to_be_bytes());
    p[7..7 + payload.len().min(57)].copy_from_slice(&payload[..payload.len().min(57)]);
    p
}
fn continuation(cid: u32, seq: u8, payload: &[u8]) -> [u8; 64] {
    let mut p = [0; 64];
    p[..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = seq;
    p[5..5 + payload.len()].copy_from_slice(payload);
    p
}
fn allocate(e: &mut Endpoint) -> u32 {
    let response = e
        .receive(&initial(BROADCAST, INIT, b"12345678", 8), 0)
        .unwrap();
    assert_eq!(response.channel, BROADCAST);
    assert_eq!(&response.payload()[..8], b"12345678");
    assert_eq!(&response.payload()[12..], &[2, 0, 1, 0, 12]);
    u32::from_be_bytes(response.payload()[8..12].try_into().unwrap())
}
fn error(response: Option<Response>, cid: u32, code: u8) {
    let r = response.unwrap();
    assert_eq!(r.channel, cid);
    assert_eq!(r.command, ERROR);
    assert_eq!(r.payload(), [code]);
}

#[test]
fn channels_nonce_and_reserved_channels() {
    let mut e = Endpoint::new();
    let a = allocate(&mut e);
    let b = allocate(&mut e);
    assert_ne!(a, b);
    assert_ne!(a, 0);
    assert_ne!(a, BROADCAST);
    error(e.receive(&initial(0, PING, &[], 0), 0), 0, 11);
    error(
        e.receive(&initial(BROADCAST, PING, &[], 0), 0),
        BROADCAST,
        11,
    );
    error(e.receive(&initial(1234, PING, &[], 0), 0), 1234, 11);
    error(
        e.receive(&initial(BROADCAST, INIT, &[], 7), 0),
        BROADCAST,
        3,
    );
}
#[test]
fn ping_round_trips_boundary_sizes_and_zero_padding() {
    for len in [0, 1, 56, 57, 58, 116, 117, 1023, 1024] {
        let mut e = Endpoint::new();
        let cid = allocate(&mut e);
        let data: Vec<u8> = (0..len).map(|n| (n % 251) as u8).collect();
        let mut response = e.receive(&initial(cid, PING, &data, len), 0);
        for (seq, chunk) in data[len.min(57)..].chunks(59).enumerate() {
            assert!(response.is_none());
            response = e.receive(&continuation(cid, seq as u8, chunk), 1);
        }
        let r = response.unwrap();
        assert_eq!(r.payload(), data);
        let mut wire = Vec::new();
        for index in 0..r.report_count() {
            let p = r.report(index).unwrap();
            assert_eq!(&p[..4], cid.to_be_bytes());
            let header = if index == 0 {
                assert_eq!(p[4], 0x81);
                7
            } else {
                assert_eq!(p[4], (index - 1) as u8);
                5
            };
            let count = (len - wire.len()).min(64 - header);
            wire.extend_from_slice(&p[header..header + count]);
            assert!(p[header + count..].iter().all(|v| *v == 0));
        }
        assert_eq!(wire, data);
        assert!(r.report(r.report_count()).is_none());
    }
}
#[test]
fn oversize_empty_cbor_and_unknown_commands_fail() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    error(e.receive(&initial(cid, PING, &[], 1025), 0), cid, 3);
    error(e.receive(&initial(cid, CBOR, &[], 0), 0), cid, 3);
    error(e.receive(&initial(cid, 0x03, &[0], 1), 0), cid, 1); // No U2F advertised.
}
#[test]
fn interleaved_channel_cannot_replace_transaction() {
    let mut e = Endpoint::new();
    let a = allocate(&mut e);
    let b = allocate(&mut e);
    assert!(e.receive(&initial(a, PING, &[1; 57], 60), 10).is_none());
    error(e.receive(&initial(b, PING, &[9], 1), 11), b, 6);
    let r = e.receive(&continuation(a, 0, &[2; 3]), 12).unwrap();
    assert_eq!(&r.payload()[57..], &[2; 3]);
}
#[test]
fn sequence_error_aborts_and_stray_continuations_are_ignored() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    e.receive(&initial(cid, PING, &[1; 57], 120), 0);
    error(e.receive(&continuation(cid, 1, &[2; 59]), 1), cid, 4);
    assert!(e.receive(&continuation(cid, 0, &[2; 59]), 2).is_none());
    assert_eq!(
        e.receive(&initial(cid, PING, b"ok", 2), 3)
            .unwrap()
            .payload(),
        b"ok"
    );
}
#[test]
fn timeout_and_uptime_wrap_release_transaction() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    let start = u32::MAX - 100;
    e.receive(&initial(cid, PING, &[1; 57], 120), start);
    assert!(e.poll(start.wrapping_add(499)).is_none());
    error(e.poll(start.wrapping_add(500)), cid, 5);
    assert!(e.poll(start.wrapping_add(501)).is_none());
}
#[test]
fn init_resynchronizes_same_channel_without_reallocating() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    e.receive(&initial(cid, PING, &[1; 57], 120), 0);
    let r = e.receive(&initial(cid, INIT, b"abcdefgh", 8), 1).unwrap();
    assert_eq!(&r.payload()[..8], b"abcdefgh");
    assert_eq!(&r.payload()[8..12], cid.to_be_bytes());
    assert!(e.receive(&continuation(cid, 0, &[2; 59]), 2).is_none());
}
#[test]
fn idle_cancel_and_same_channel_non_init_do_not_get_responses() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    assert!(e.receive(&initial(cid, CANCEL, &[], 0), 0).is_none());
    e.receive(&initial(cid, PING, &[1; 57], 60), 1);
    assert!(e.receive(&initial(cid, PING, b"overwrite", 9), 2).is_none());
    assert!(e.receive(&initial(cid, CANCEL, &[], 0), 2).is_none());
    assert_eq!(
        e.receive(&continuation(cid, 0, &[2; 3]), 3)
            .unwrap()
            .payload()
            .len(),
        60
    );
}
#[test]
fn reset_expires_channels_and_incomplete_data() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    e.receive(&initial(cid, PING, &[1; 57], 120), 0);
    e.reset();
    error(e.receive(&initial(cid, PING, b"no", 2), 1), cid, 11);
    assert!(e.poll(500).is_none());
}
#[test]
fn credential_operations_fail_closed_and_getinfo_has_no_trailing_parameters() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    for command in [1, 2, 6, 7, 8] {
        let r = e.receive(&initial(cid, CBOR, &[command], 1), 0).unwrap();
        assert_eq!(r.command, CBOR);
        assert_eq!(r.payload(), [0x27]);
    }
    assert_eq!(
        e.receive(&initial(cid, CBOR, &[4, 0xa0], 2), 0)
            .unwrap()
            .payload(),
        [2]
    );
    assert_eq!(
        e.receive(&initial(cid, CBOR, &[0xff], 1), 0)
            .unwrap()
            .payload(),
        [1]
    );
    let r = e.receive(&initial(cid, CBOR, &[4], 1), 0).unwrap();
    assert_eq!(r.payload()[0], 0);
    assert_eq!(r.payload()[1], 0xa4);
}
#[test]
fn arbitrary_reports_remain_bounded_and_recoverable() {
    let mut e = Endpoint::new();
    let cid = allocate(&mut e);
    let mut seed = 0xa55a1234u32;
    for now in 0..20_000 {
        let mut p = [0; 64];
        for byte in &mut p {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *byte = seed as u8;
        }
        if now % 2 == 0 {
            p[..4].copy_from_slice(&cid.to_be_bytes());
        }
        if let Some(r) = e.poll(now) {
            assert!(r.report_count() <= MAX_REPORTS);
        }
        if let Some(r) = e.receive(&p, now) {
            assert!(r.report_count() <= MAX_REPORTS);
        }
    }
    e.receive(&initial(cid, INIT, b"12345678", 8), 20_001);
    assert_eq!(
        e.receive(&initial(cid, PING, b"alive", 5), 20_002)
            .unwrap()
            .payload(),
        b"alive"
    );
}

/// Asks for touch on 0x01 until touched; records whether it saw a touch.
struct TouchCtap {
    calls: Vec<bool>,
}
impl Ctap for TouchCtap {
    fn ctap(&mut self, request: &[u8], evidence: Evidence, out: &mut [u8]) -> usize {
        let touched = evidence.touched;
        self.calls.push(touched);
        if request[0] == 0x01 && !touched {
            out[0] = NEED_TOUCH;
            return 1;
        }
        out[..3].copy_from_slice(&[0x00, 0xa0, request[0]]);
        3
    }
}
fn keepalive(response: Option<Response>, cid: u32) {
    let r = response.expect("keepalive");
    assert_eq!((r.channel, r.command), (cid, KEEPALIVE));
    assert_eq!(r.payload(), [2]); // UPNEEDED
}
fn park(e: &mut Endpoint, ctap: &mut TouchCtap, now: u32) -> u32 {
    let cid = allocate(e);
    keepalive(
        e.receive_with(&initial(cid, CBOR, &[0x01, 0xa0], 2), now, ctap),
        cid,
    );
    assert!(e.waiting_for_touch());
    cid
}

#[test]
fn touch_completes_a_parked_request_with_keepalives_meanwhile() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    let cid = park(&mut e, &mut ctap, 1_000);
    assert!(e.poll(1_050).is_none());
    keepalive(e.poll(1_100), cid);
    assert!(e.poll(1_150).is_none());
    keepalive(e.poll(1_200), cid);
    let r = e.touch(&mut ctap).unwrap();
    assert_eq!((r.channel, r.command), (cid, CBOR));
    assert_eq!(r.payload(), [0x00, 0xa0, 0x01]);
    assert_eq!(ctap.calls, [false, true]);
    assert!(!e.waiting_for_touch());
    assert!(e.poll(1_400).is_none());
}

#[test]
fn touch_without_a_waiting_request_is_discarded() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    assert!(e.touch(&mut ctap).is_none());
    // An early press must not satisfy a later request.
    let cid = park(&mut e, &mut ctap, 0);
    assert_eq!(ctap.calls, [false]);
    keepalive(e.poll(100), cid);
}

#[test]
fn requests_that_need_no_touch_answer_immediately() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    let cid = allocate(&mut e);
    let r = e
        .receive_with(&initial(cid, CBOR, &[0x02], 1), 0, &mut ctap)
        .unwrap();
    assert_eq!(r.payload(), [0x00, 0xa0, 0x02]);
    assert!(!e.waiting_for_touch());
}

#[test]
fn cancel_ends_the_wait_with_keepalive_cancel() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    let cid = park(&mut e, &mut ctap, 0);
    // Another client cannot start a channel while this request waits.
    error(
        e.receive(&initial(BROADCAST, INIT, b"12345678", 8), 5),
        BROADCAST,
        6, // CHANNEL_BUSY
    );
    assert!(e.waiting_for_touch());
    let r = e.receive(&initial(cid, CANCEL, &[], 0), 10).unwrap();
    assert_eq!((r.command, r.payload()), (CBOR, &[0x2d][..]));
    assert!(!e.waiting_for_touch());
    assert!(e.touch(&mut ctap).is_none());
}

#[test]
fn wait_times_out_with_user_action_timeout() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    let start = u32::MAX - 10; // across the clock wrap
    let cid = park(&mut e, &mut ctap, start);
    let mut now = start;
    while now.wrapping_sub(start) < TOUCH_TIMEOUT_MS - KEEPALIVE_INTERVAL_MS {
        now = now.wrapping_add(KEEPALIVE_INTERVAL_MS);
        keepalive(e.poll(now), cid);
    }
    let r = e.poll(start.wrapping_add(TOUCH_TIMEOUT_MS)).unwrap();
    assert_eq!(
        (r.channel, r.command, r.payload()),
        (cid, CBOR, &[0x2f][..])
    );
    assert!(!e.waiting_for_touch());
}

#[test]
fn other_requests_are_busy_while_waiting_and_init_abandons_the_wait() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    let cid = park(&mut e, &mut ctap, 0);
    error(
        e.receive(&initial(cid, PING, b"x", 1), 1),
        cid,
        6, // CHANNEL_BUSY: same channel, new request
    );
    assert!(e.waiting_for_touch());
    let r = e.receive(&initial(cid, INIT, b"abcdefgh", 8), 2).unwrap();
    assert_eq!(r.command, INIT);
    assert!(!e.waiting_for_touch());
    assert!(e.touch(&mut ctap).is_none());
}

/// 0x03 needs UV and touch, 0x04 needs UV only, 0x05 keeps asking for a
/// touch even after one (a broken implementation). Records the evidence seen.
struct UvCtap {
    calls: Vec<Evidence>,
}
impl Ctap for UvCtap {
    fn ctap(&mut self, request: &[u8], evidence: Evidence, out: &mut [u8]) -> usize {
        self.calls.push(evidence);
        let status = match (request[0], evidence.uv, evidence.touched) {
            (0x03, None, false) => NEED_UV_AND_TOUCH,
            (0x03, None, true) => NEED_UV,
            (0x03, Some(true), false) => NEED_TOUCH,
            (0x04, None, _) => NEED_UV,
            (0x05, _, _) => NEED_TOUCH,
            (_, Some(false), _) => 0x27,
            _ => 0x00,
        };
        out[0] = status;
        1
    }
}
fn keepalive_status(response: Option<Response>, cid: u32, status: u8) {
    let r = response.expect("keepalive");
    assert_eq!((r.channel, r.command), (cid, KEEPALIVE));
    assert_eq!(r.payload(), [status]);
}

#[test]
fn uv_then_touch_in_either_order_completes_the_request() {
    for uv_first in [true, false] {
        let mut e = Endpoint::new();
        let mut ctap = UvCtap { calls: vec![] };
        let cid = allocate(&mut e);
        keepalive_status(
            e.receive_with(&initial(cid, CBOR, &[0x03], 1), 0, &mut ctap),
            cid,
            2,
        );
        assert!(e.waiting_for_touch() && e.waiting_for_uv());
        if uv_first {
            keepalive_status(e.uv_result(&mut ctap, true), cid, 2);
            assert!(e.waiting_for_touch() && !e.waiting_for_uv());
            assert!(e.uv_result(&mut ctap, true).is_none());
            keepalive_status(e.poll(100), cid, 2);
            let r = e.touch(&mut ctap).unwrap();
            assert_eq!((r.command, r.payload()), (CBOR, &[0x00][..]));
        } else {
            // Touch first: only verification is outstanding, so "processing".
            keepalive_status(e.touch(&mut ctap), cid, 1);
            assert!(!e.waiting_for_touch() && e.waiting_for_uv());
            assert!(e.touch(&mut ctap).is_none());
            keepalive_status(e.poll(100), cid, 1);
            let r = e.uv_result(&mut ctap, true).unwrap();
            assert_eq!((r.command, r.payload()), (CBOR, &[0x00][..]));
        }
        let last = *ctap.calls.last().unwrap();
        assert_eq!(
            last,
            Evidence {
                touched: true,
                uv: Some(true)
            }
        );
        assert!(!e.waiting_for_touch() && !e.waiting_for_uv());
    }
}

#[test]
fn uv_only_requests_report_processing_and_denial_is_final() {
    let mut e = Endpoint::new();
    let mut ctap = UvCtap { calls: vec![] };
    let cid = allocate(&mut e);
    assert!(e.uv_result(&mut ctap, true).is_none());
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x04], 1), 0, &mut ctap),
        cid,
        1,
    );
    assert!(!e.waiting_for_touch() && e.waiting_for_uv());
    // A press is not what this request waits for.
    assert!(e.touch(&mut ctap).is_none());
    let r = e.uv_result(&mut ctap, false).unwrap();
    assert_eq!((r.command, r.payload()), (CBOR, &[0x27][..]));
    assert_eq!(ctap.calls.len(), 2);
    assert!(!e.waiting_for_uv());
    // UV wait also ends with CANCEL and with the timeout.
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x04], 1), 10, &mut ctap),
        cid,
        1,
    );
    let r = e.receive(&initial(cid, CANCEL, &[], 0), 20).unwrap();
    assert_eq!(r.payload(), [0x2d]);
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x04], 1), 30, &mut ctap),
        cid,
        1,
    );
    let r = e.poll(30 + TOUCH_TIMEOUT_MS).unwrap();
    assert_eq!((r.command, r.payload()), (CBOR, &[0x2f][..]));
}

#[test]
fn asking_again_for_given_evidence_is_an_internal_error() {
    let mut e = Endpoint::new();
    let mut ctap = UvCtap { calls: vec![] };
    let cid = allocate(&mut e);
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x05], 1), 0, &mut ctap),
        cid,
        2,
    );
    let r = e.touch(&mut ctap).unwrap();
    assert_eq!((r.command, r.payload()), (CBOR, &[0x7f][..]));
    assert!(!e.waiting_for_touch());
}

/// Holds 0x06 (NEED_WAIT) for each of `holds` in turn, then answers.
struct HoldCtap {
    holds: Vec<u16>,
    calls: u32,
}
impl Ctap for HoldCtap {
    fn ctap(&mut self, request: &[u8], _evidence: Evidence, out: &mut [u8]) -> usize {
        self.calls += 1;
        if request[0] == 0x06 && !self.holds.is_empty() {
            let ms = self.holds.remove(0).to_le_bytes();
            out[..3].copy_from_slice(&[NEED_WAIT, ms[0], ms[1]]);
            return 3;
        }
        out[..3].copy_from_slice(&[0x00, 0xa0, request[0]]);
        3
    }
}

#[test]
fn a_held_request_runs_again_when_its_time_is_up() {
    let mut e = Endpoint::new();
    let mut ctap = HoldCtap {
        holds: vec![150, 150],
        calls: 0,
    };
    let cid = allocate(&mut e);
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x06], 1), 1_000, &mut ctap),
        cid,
        1, // PROCESSING
    );
    assert!(!e.waiting_for_touch() && !e.waiting_for_uv());
    // A press or a phone answer does not end a hold.
    assert!(e.touch(&mut ctap).is_none());
    assert!(e.uv_result(&mut ctap, true).is_none());
    assert!(e.poll_held(&mut ctap, 1_149).is_none());
    keepalive_status(e.poll(1_100), cid, 1);
    // Held again for 150 ms from the re-run.
    keepalive_status(e.poll_held(&mut ctap, 1_150), cid, 1);
    assert!(e.poll_held(&mut ctap, 1_299).is_none());
    let r = e.poll_held(&mut ctap, 1_300).unwrap();
    assert_eq!((r.channel, r.command), (cid, CBOR));
    assert_eq!(r.payload(), [0x00, 0xa0, 0x06]);
    assert_eq!(ctap.calls, 3);
    assert!(e.poll_held(&mut ctap, 2_000).is_none());
    assert!(e.poll(2_000).is_none());
}

#[test]
fn a_hold_crosses_the_clock_wrap_and_cancel_ends_it() {
    let mut e = Endpoint::new();
    let mut ctap = HoldCtap {
        holds: vec![100, 100],
        calls: 0,
    };
    let start = u32::MAX - 50;
    let cid = allocate(&mut e);
    keepalive_status(
        e.receive_with(&initial(cid, CBOR, &[0x06], 1), start, &mut ctap),
        cid,
        1,
    );
    assert!(e.poll_held(&mut ctap, start.wrapping_add(99)).is_none());
    keepalive_status(e.poll_held(&mut ctap, start.wrapping_add(100)), cid, 1);
    let r = e
        .receive(&initial(cid, CANCEL, &[], 0), start.wrapping_add(120))
        .unwrap();
    assert_eq!((r.command, r.payload()), (CBOR, &[0x2d][..]));
    assert!(e.poll_held(&mut ctap, start.wrapping_add(500)).is_none());
    assert_eq!(ctap.calls, 2);
}

#[test]
fn a_parked_request_ended_without_an_answer_is_reported_once() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    // Answered by the authenticator: nothing to report.
    let cid = park(&mut e, &mut ctap, 0);
    assert!(e.touch(&mut ctap).is_some());
    assert_eq!(e.take_ended(), None);
    // Timed out.
    e.receive_with(&initial(cid, CBOR, &[0x01, 0xa0], 2), 10, &mut ctap);
    assert_eq!(e.take_ended(), None);
    e.poll(10 + TOUCH_TIMEOUT_MS).unwrap();
    assert_eq!(e.take_ended(), Some(0x2f));
    assert_eq!(e.take_ended(), None);
    // Abandoned by INIT on its channel, and by a reset: cancelled.
    e.receive_with(&initial(cid, CBOR, &[0x01, 0xa0], 2), 40_000, &mut ctap);
    e.receive(&initial(cid, INIT, b"12345678", 8), 40_010)
        .unwrap();
    assert_eq!(e.take_ended(), Some(0x2d));
    park(&mut e, &mut ctap, 40_020);
    e.reset();
    assert_eq!(e.take_ended(), Some(0x2d));
    // A reset with nothing parked reports nothing.
    e.reset();
    assert_eq!(e.take_ended(), None);
}

#[test]
fn a_contested_press_cancels_the_parked_request() {
    let mut e = Endpoint::new();
    let mut ctap = TouchCtap { calls: vec![] };
    // Nothing parked: nothing to cancel, nothing reported.
    assert!(e.cancel_parked().is_none());
    assert_eq!(e.take_ended(), None);
    let cid = park(&mut e, &mut ctap, 0);
    let response = e.cancel_parked().unwrap();
    assert_eq!((response.channel, response.command), (cid, CBOR));
    assert_eq!(response.payload(), &[0x2d]);
    assert_eq!(e.take_ended(), Some(0x2d));
    // The press that followed is not given to it.
    assert!(e.touch(&mut ctap).is_none());
    assert!(!e.waiting_for_touch());
}
