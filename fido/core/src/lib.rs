// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! CTAPHID transport. Credential operations are delegated to a [`Ctap`]
//! implementation; this crate holds no keys and performs no cryptography.
//! Single in-flight transaction; bounded buffers; no allocation or hardware access.
#![no_std]
#![forbid(unsafe_code)]

pub const REPORT_SIZE: usize = 64;
pub const MAX_MESSAGE: usize = 1024;
pub const MAX_REPORTS: usize = 1 + (MAX_MESSAGE - 57).div_ceil(59);
pub const BROADCAST: u32 = u32::MAX;
pub const TIMEOUT_MS: u32 = 500;
pub const PING: u8 = 0x01;
pub const INIT: u8 = 0x06;
pub const CBOR: u8 = 0x10;
pub const CANCEL: u8 = 0x11;
pub const KEEPALIVE: u8 = 0x3b;
pub const ERROR: u8 = 0x3f;
/// Hosts expect a keepalive at least this often while a request waits for touch.
pub const KEEPALIVE_INTERVAL_MS: u32 = 100;
/// How long a request may wait for the button before failing.
pub const TOUCH_TIMEOUT_MS: u32 = 30_000;
/// CTAP status a [`Ctap`] returns (as its whole response) to request a touch.
pub const NEED_TOUCH: u8 = 0x2f;
/// Vendor status a [`Ctap`] returns to request built-in user verification
/// (for example an approval on a paired phone). Never sent to the host.
pub const NEED_UV: u8 = 0xf2;
/// Vendor status: both user verification and a touch are needed, in any order.
pub const NEED_UV_AND_TOUCH: u8 = 0xf3;
/// Park: hold the request for the milliseconds that follow (u16, LE), then
/// run it again (the sign-in log's back-off; never sent to a host).
pub const NEED_WAIT: u8 = 0xf4;
const KEEPALIVE_PROCESSING: u8 = 1;
const KEEPALIVE_UP_NEEDED: u8 = 2;
const WAIT_TOUCH: u8 = 1;
const WAIT_UV: u8 = 2;
const WAIT_TIME: u8 = 4;

/// What the user has done for the request being processed. Both start out
/// absent; the transport adds each one only while the request waits for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// A physical press made after this request arrived.
    pub touched: bool,
    /// Result of built-in user verification; None if not performed.
    pub uv: Option<bool>,
}

/// The evidence a park status asks for, or 0 if `payload` is a final response.
fn wanted(payload: &[u8]) -> u8 {
    match payload {
        [NEED_TOUCH] => WAIT_TOUCH,
        [NEED_UV] => WAIT_UV,
        [NEED_UV_AND_TOUCH] => WAIT_UV | WAIT_TOUCH,
        [NEED_WAIT, _, _] => WAIT_TIME,
        _ => 0,
    }
}

/// Milliseconds a NEED_WAIT park asks for.
fn wait_of(payload: &[u8]) -> u32 {
    match payload {
        [NEED_WAIT, lo, hi] => u32::from(u16::from_le_bytes([*lo, *hi])),
        _ => 0,
    }
}
const CTAP_KEEPALIVE_CANCEL: u8 = 0x2d;
const CTAP_USER_ACTION_TIMEOUT: u8 = 0x2f;
const CTAP_OTHER: u8 = 0x7f;

const INVALID_CMD: u8 = 0x01;
const INVALID_LEN: u8 = 0x03;
const INVALID_SEQ: u8 = 0x04;
const MSG_TIMEOUT: u8 = 0x05;
const CHANNEL_BUSY: u8 = 0x06;
const INVALID_CHANNEL: u8 = 0x0b;

/// CTAP2 command processor behind the transport.
pub trait Ctap {
    /// Writes a CTAP status byte plus CBOR into `out` (MAX_MESSAGE bytes) and
    /// returns its length; 0 means an internal failure. `evidence.touched` is
    /// true only for a physical press that happened after this request
    /// arrived. A response of exactly `[NEED_TOUCH]`, `[NEED_UV]` or
    /// `[NEED_UV_AND_TOUCH]` parks the request: the transport sends
    /// keepalives until the evidence arrives (then calls again with the same
    /// request), a CANCEL, or the timeout. A park response must not change
    /// any state, because the request will be processed again.
    fn ctap(&mut self, request: &[u8], evidence: Evidence, out: &mut [u8]) -> usize;
}

/// GetInfo only; every credential operation is refused. Used where no
/// authenticator is linked (host transport tests, the transport-only lab).
pub struct LabCtap;

impl Ctap for LabCtap {
    fn ctap(&mut self, request: &[u8], _evidence: Evidence, out: &mut [u8]) -> usize {
        let reply: &[u8] = match request[0] {
            0x04 if request.len() == 1 => GET_INFO,
            0x04 => &[0x02],                             // INVALID_PARAMETER
            0x01 | 0x02 | 0x06 | 0x07 | 0x08 => &[0x27], // OPERATION_DENIED
            _ => &[0x01],                                // INVALID_COMMAND
        };
        out[..reply.len()].copy_from_slice(reply);
        reply.len()
    }
}

/// An owned response, which must be completely transmitted before accepting
/// another packet. Padding is always zero; request bytes cannot leak into it.
pub struct Response {
    pub channel: u32,
    pub command: u8,
    payload: [u8; MAX_MESSAGE],
    len: usize,
}

impl Response {
    fn new(channel: u32, command: u8, payload: &[u8]) -> Self {
        let mut result = Self {
            channel,
            command,
            payload: [0; MAX_MESSAGE],
            len: payload.len(),
        };
        result.payload[..payload.len()].copy_from_slice(payload);
        result
    }
    fn error(channel: u32, code: u8) -> Self {
        Self::new(channel, ERROR, &[code])
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.len]
    }
    pub fn report_count(&self) -> usize {
        1 + self.len.saturating_sub(57).div_ceil(59)
    }
    pub fn report(&self, index: usize) -> Option<[u8; REPORT_SIZE]> {
        if index >= self.report_count() {
            return None;
        }
        let mut out = [0; REPORT_SIZE];
        out[..4].copy_from_slice(&self.channel.to_be_bytes());
        let (offset, header) = if index == 0 {
            out[4] = self.command | 0x80;
            out[5..7].copy_from_slice(&(self.len as u16).to_be_bytes());
            (0, 7)
        } else {
            out[4] = (index - 1) as u8;
            (57 + (index - 1) * 59, 5)
        };
        let count = (self.len - offset).min(REPORT_SIZE - header);
        out[header..header + count].copy_from_slice(&self.payload[offset..offset + count]);
        Some(out)
    }
}

pub struct Endpoint {
    next_channel: u32,
    active: bool,
    channel: u32,
    command: u8,
    expected: usize,
    received: usize,
    sequence: u8,
    last_packet_ms: u32,
    /// A complete CBOR request is parked in `buffer`, waiting for the
    /// evidence in this mask (WAIT_TOUCH, WAIT_UV); 0 when not parked.
    waiting: u8,
    evidence: Evidence,
    wait_started_ms: u32,
    last_keepalive_ms: u32,
    /// A request held by the log (WAIT_TIME) runs again at this time.
    resume_at_ms: u32,
    /// The clock at the last poll or receive.
    now_ms: u32,
    /// A parked request ended without a final answer: the status it was
    /// answered with (timeout or cancel), until taken; 0 if none.
    ended: u8,
    buffer: [u8; MAX_MESSAGE],
}

impl Default for Endpoint {
    fn default() -> Self {
        Self::new()
    }
}
impl Endpoint {
    pub const fn new() -> Self {
        Self {
            next_channel: 1,
            active: false,
            channel: 0,
            command: 0,
            expected: 0,
            received: 0,
            sequence: 0,
            last_packet_ms: 0,
            waiting: 0,
            evidence: Evidence {
                touched: false,
                uv: None,
            },
            wait_started_ms: 0,
            last_keepalive_ms: 0,
            resume_at_ms: 0,
            now_ms: 0,
            ended: 0,
            buffer: [0; MAX_MESSAGE],
        }
    }

    /// Call on USB reset/disconnection or an RX/TX queue failure. Existing CIDs expire.
    pub fn reset(&mut self) {
        let ended = if self.waiting != 0 {
            CTAP_KEEPALIVE_CANCEL
        } else {
            self.ended
        };
        *self = Self::new();
        self.ended = ended;
    }

    /// The status a parked request was ended with, without a final answer
    /// from the authenticator: USER_ACTION_TIMEOUT (0x2f) or KEEPALIVE_CANCEL
    /// (0x2d, also for INIT or a reset abandoning it). Taken once; check after
    /// every call that can end a request, before sending its response.
    pub fn take_ended(&mut self) -> Option<u8> {
        let ended = core::mem::take(&mut self.ended);
        (ended != 0).then_some(ended)
    }
    fn clear_transaction(&mut self) {
        self.active = false;
        self.waiting = 0;
        self.evidence = Evidence::default();
        self.buffer.fill(0);
        self.expected = 0;
        self.received = 0;
    }
    fn allocated(&self, channel: u32) -> bool {
        channel != 0 && channel < self.next_channel
    }

    /// Must be polled before receive(), at least once per TIMEOUT_MS interval.
    /// Wrapping milliseconds are supported (normal elapsed intervals < 2^31).
    /// While a request waits for touch, this also emits keepalives and the
    /// final timeout, so poll at least every KEEPALIVE_INTERVAL_MS.
    pub fn poll(&mut self, now_ms: u32) -> Option<Response> {
        self.now_ms = now_ms;
        if self.active && now_ms.wrapping_sub(self.last_packet_ms) >= TIMEOUT_MS {
            let response = Response::error(self.channel, MSG_TIMEOUT);
            self.clear_transaction();
            Some(response)
        } else if self.waiting != 0 && now_ms.wrapping_sub(self.wait_started_ms) >= TOUCH_TIMEOUT_MS
        {
            let response = Response::new(self.channel, CBOR, &[CTAP_USER_ACTION_TIMEOUT]);
            self.ended = CTAP_USER_ACTION_TIMEOUT;
            self.clear_transaction();
            Some(response)
        } else if self.waiting != 0
            && now_ms.wrapping_sub(self.last_keepalive_ms) >= KEEPALIVE_INTERVAL_MS
        {
            self.last_keepalive_ms = now_ms;
            Some(self.keepalive())
        } else {
            None
        }
    }

    /// "User presence needed" while a touch is outstanding; otherwise the
    /// request only waits for user verification, which is "processing".
    fn keepalive(&self) -> Response {
        let status = if self.waiting & WAIT_TOUCH != 0 {
            KEEPALIVE_UP_NEEDED
        } else {
            KEEPALIVE_PROCESSING
        };
        Response::new(self.channel, KEEPALIVE, &[status])
    }

    /// A request is being received, or is parked (for a press, a phone
    /// answer or the log's hold): a key slot change must wait.
    pub fn busy(&self) -> bool {
        self.active || self.waiting != 0
    }

    /// True while a parked request still needs a physical touch.
    pub fn waiting_for_touch(&self) -> bool {
        self.waiting & WAIT_TOUCH != 0
    }

    /// True while a parked request still needs built-in user verification.
    pub fn waiting_for_uv(&self) -> bool {
        self.waiting & WAIT_UV != 0
    }

    /// Runs a request the log held (NEED_WAIT) again once its time is up.
    /// Call after [`Endpoint::poll`], with the same clock.
    pub fn poll_held(&mut self, ctap: &mut impl Ctap, now_ms: u32) -> Option<Response> {
        self.now_ms = now_ms;
        if self.waiting & WAIT_TIME == 0 || (now_ms.wrapping_sub(self.resume_at_ms) as i32) < 0 {
            return None;
        }
        self.waiting &= !WAIT_TIME;
        Some(self.resume(ctap))
    }

    /// Ends a parked request as its host's CANCEL would (KEEPALIVE_CANCEL),
    /// reported through [`Endpoint::take_ended`]. For a press that another
    /// request could own as well: it is given to neither.
    pub fn cancel_parked(&mut self) -> Option<Response> {
        if self.waiting == 0 {
            return None;
        }
        let response = Response::new(self.channel, CBOR, &[CTAP_KEEPALIVE_CANCEL]);
        self.ended = CTAP_KEEPALIVE_CANCEL;
        self.clear_transaction();
        Some(response)
    }

    /// Report a physical button press. Only a press while a request is
    /// waiting for one counts; presses at any other time are discarded,
    /// never remembered.
    pub fn touch(&mut self, ctap: &mut impl Ctap) -> Option<Response> {
        if self.waiting & WAIT_TOUCH == 0 {
            return None;
        }
        self.evidence.touched = true;
        Some(self.resume(ctap))
    }

    /// Report the outcome of built-in user verification (e.g. the phone's
    /// approve/deny). Ignored unless a request is waiting for it.
    pub fn uv_result(&mut self, ctap: &mut impl Ctap, approved: bool) -> Option<Response> {
        if self.waiting & WAIT_UV == 0 {
            return None;
        }
        self.evidence.uv = Some(approved);
        Some(self.resume(ctap))
    }

    /// Re-runs the parked request with the evidence gathered so far. It
    /// stays parked if it still needs evidence it has not been given.
    fn resume(&mut self, ctap: &mut impl Ctap) -> Response {
        let response = self.run(ctap);
        let mut provided = 0;
        if self.evidence.touched {
            provided |= WAIT_TOUCH;
        }
        if self.evidence.uv.is_some() {
            provided |= WAIT_UV;
        }
        let wanted = wanted(response.payload());
        if wanted != 0 && wanted & !provided != 0 {
            self.waiting = wanted & !provided;
            self.resume_at_ms = self.now_ms.wrapping_add(wait_of(response.payload()));
            return self.keepalive();
        }
        self.clear_transaction();
        if wanted != 0 {
            // Asked again for evidence it already has: an internal error.
            return Response::new(response.channel, CBOR, &[CTAP_OTHER]);
        }
        response
    }

    fn run(&mut self, ctap: &mut impl Ctap) -> Response {
        let mut out = [0u8; MAX_MESSAGE];
        let len = ctap.ctap(&self.buffer[..self.expected], self.evidence, &mut out);
        let response = if len == 0 || len > MAX_MESSAGE {
            Response::new(self.channel, CBOR, &[CTAP_OTHER])
        } else {
            Response::new(self.channel, CBOR, &out[..len])
        };
        out.fill(0);
        response
    }

    /// [`Endpoint::receive_with`] using [`LabCtap`].
    pub fn receive(&mut self, packet: &[u8; REPORT_SIZE], now_ms: u32) -> Option<Response> {
        self.receive_with(packet, now_ms, &mut LabCtap)
    }

    /// Exactly one complete HID report, without a Report ID prefix.
    pub fn receive_with(
        &mut self,
        packet: &[u8; REPORT_SIZE],
        now_ms: u32,
        ctap: &mut impl Ctap,
    ) -> Option<Response> {
        let channel = u32::from_be_bytes(packet[..4].try_into().unwrap());
        let initialization = packet[4] & 0x80 != 0;
        let command = packet[4] & 0x7f;
        // CANCEL has no response of its own. It ends a request that is waiting
        // for touch on the same channel; that request then fails with
        // KEEPALIVE_CANCEL. Anything else is ignored.
        if initialization && command == CANCEL {
            if self.waiting != 0 && channel == self.channel {
                let response = Response::new(channel, CBOR, &[CTAP_KEEPALIVE_CANCEL]);
                self.ended = CTAP_KEEPALIVE_CANCEL;
                self.clear_transaction();
                return Some(response);
            }
            return None;
        }
        if channel == 0 || (!self.allocated(channel) && channel != BROADCAST) {
            return Some(Response::error(channel, INVALID_CHANNEL));
        }
        if channel == BROADCAST && (!initialization || command != INIT) {
            return Some(Response::error(channel, INVALID_CHANNEL));
        }
        if (self.active || self.waiting != 0) && channel != self.channel {
            return Some(Response::error(channel, CHANNEL_BUSY));
        }
        if initialization {
            let len = u16::from_be_bytes([packet[5], packet[6]]) as usize;
            if command == INIT {
                if len != 8 {
                    return Some(Response::error(channel, INVALID_LEN));
                }
                if self.waiting != 0 {
                    self.ended = CTAP_KEEPALIVE_CANCEL;
                }
                self.clear_transaction();
                let allocated = if channel == BROADCAST {
                    if self.next_channel == BROADCAST {
                        return Some(Response::error(channel, CHANNEL_BUSY));
                    }
                    let id = self.next_channel;
                    self.next_channel += 1;
                    id
                } else {
                    channel
                };
                let mut response = [0; 17];
                response[..8].copy_from_slice(&packet[7..15]);
                response[8..12].copy_from_slice(&allocated.to_be_bytes());
                response[12] = 2; // CTAPHID protocol version
                response[13..16].copy_from_slice(&[0, 1, 0]); // lab firmware 0.1.0
                response[16] = 0x04 | 0x08; // CBOR supported; CTAP1/U2F MSG not implemented
                return Some(Response::new(channel, INIT, &response));
            }
            // Only INIT may interrupt an assembly on the same channel.
            if self.active {
                return None;
            }
            if self.waiting != 0 {
                return Some(Response::error(channel, CHANNEL_BUSY));
            }
            if len > MAX_MESSAGE {
                return Some(Response::error(channel, INVALID_LEN));
            }
            if command != PING && command != CBOR {
                return Some(Response::error(channel, INVALID_CMD));
            }
            if command == CBOR && len == 0 {
                return Some(Response::error(channel, INVALID_LEN));
            }
            self.active = true;
            self.channel = channel;
            self.command = command;
            self.expected = len;
            self.received = len.min(57);
            self.sequence = 0;
            self.buffer[..self.received].copy_from_slice(&packet[7..7 + self.received]);
        } else {
            if !self.active {
                return None;
            } // Stray continuation: specification says ignore.
            if packet[4] != self.sequence {
                self.clear_transaction();
                return Some(Response::error(channel, INVALID_SEQ));
            }
            let count = (self.expected - self.received).min(59);
            self.buffer[self.received..self.received + count]
                .copy_from_slice(&packet[5..5 + count]);
            self.received += count;
            self.sequence += 1;
        }
        self.last_packet_ms = now_ms;
        if self.received != self.expected {
            return None;
        }
        let response = if self.command == PING {
            Response::new(channel, PING, &self.buffer[..self.expected])
        } else {
            self.evidence = Evidence::default();
            let response = self.run(ctap);
            let wanted = wanted(response.payload());
            if wanted != 0 {
                // Park the request; the buffer is kept until the evidence,
                // CANCEL, INIT, timeout, or reset.
                self.active = false;
                self.waiting = wanted;
                self.resume_at_ms = now_ms.wrapping_add(wait_of(response.payload()));
                self.wait_started_ms = now_ms;
                self.last_keepalive_ms = now_ms;
                return Some(self.keepalive());
            }
            response
        };
        self.clear_transaction();
        Some(response)
    }
}

// LabCtap's GetInfo. CTAP status 0 followed by canonical CBOR: versions, a
// zero AAGUID (the transport lab is no model), options, maxMsgSize. Not a
// conformant authenticator.
// No clientPin, UV, resident-key, attestation, or production certification claim.
const GET_INFO: &[u8] = &[
    0x00, 0xa4, 0x01, 0x81, 0x68, b'F', b'I', b'D', b'O', b'_', b'2', b'_', b'0', 0x03, 0x50, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
    0xa4, 0x62, b'r', b'k', 0xf4, 0x62, b'u', b'p', 0xf4, 0x62, b'u', b'v', 0xf4, 0x64, b'p', b'l',
    b'a', b't', 0xf4, 0x05, 0x19, 0x04, 0x00,
];
