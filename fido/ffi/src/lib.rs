// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Zephyr adapter. All calls MUST be serialized by the single FIDO worker.
//!
//! The firmware links exactly one Rust static library, so the transport and
//! the authenticator are exported from here (two staticlibs would each carry
//! a panic handler and runtime and could not be linked together).
//!
//! The firmware provides, in C: a CSPRNG (`hidhop_fido_random`), a small
//! key-value store for the PIN record and discoverable credentials
//! (`hidhop_fido_store_*`, keys are 16-bit IDs), the key slot table and the
//! slot roots (`hidhop_fido_slots_*`, `hidhop_fido_root_*`,
//! `hidhop_fido_save_root`: read at power-up straight into the
//! authenticator, written when a root is made), and the sign-in log
//! (`hidhop_fido_log_*`, docs/AUDIT-LOG-TOUCHLESS.md).
#![cfg_attr(target_os = "none", no_std)]
use hidhop_authenticator::{
    aaguid, slots::TABLE_LEN, Authenticator, LogAct, LogDecision, LogRequest, Logged, Platform,
    SlotOp, SlotResult, Store, StoreError, Stored,
};
use hidhop_fido_protocol::{Ctap, Endpoint, Evidence, Response, MAX_REPORTS, REPORT_SIZE};

#[cfg(feature = "host-sim")]
mod sim;
// A phone's own word is not user verification: the entry points that let it
// count exist for host tests only and are never built into firmware.
#[cfg(all(feature = "test-phone-uv", target_os = "none"))]
compile_error!("test-phone-uv is for host tests only, never for firmware");

// The authenticator's park statuses are the ones the transport waits on.
const _: () = assert!(
    hidhop_authenticator::NEED_TOUCH == hidhop_fido_protocol::NEED_TOUCH
        && hidhop_authenticator::NEED_UV == hidhop_fido_protocol::NEED_UV
        && hidhop_authenticator::NEED_UV_AND_TOUCH == hidhop_fido_protocol::NEED_UV_AND_TOUCH
        && hidhop_authenticator::NEED_WAIT == hidhop_fido_protocol::NEED_WAIT
        && hidhop_authenticator::MAX_MESSAGE == hidhop_fido_protocol::MAX_MESSAGE
);

static mut ENDPOINT: Endpoint = Endpoint::new();
static mut KEYS: Keys = Keys {
    authenticator: Authenticator::new(),
    now: 0,
    uv_available: false,
};

/// Store read result meaning "no such record".
pub const STORE_NOT_FOUND: i32 = -2; // -ENOENT

/// Sign-in log results (the firmware's store uses the same values).
pub const LOG_OK: i32 = 0;
pub const LOG_WAIT: i32 = 1;
pub const LOG_REFUSED: i32 = 2;
pub const LOG_SESSION_ENDED: i32 = 3;
/// The longest hold a request may be given; a longer one is a refusal.
pub const LOG_HOLD_MAX_MS: u32 = 2000;
/// An act as passed to the log: op, result, slot, flags, auth, signed bits,
/// then the 32-byte SHA-256 of the RP ID (zero if none).
pub const LOG_ACT_LEN: usize = 38;
/// A request without an act: kind, result, has-RP, token, signed bits, ended
/// (it timed out or was cancelled, so it cannot be held), then the 32-byte
/// SHA-256 of the RP ID (zero if none).
pub const LOG_REQUEST_LEN: usize = 38;

extern "C" {
    /// Fills `len` bytes from the device CSPRNG; returns 0 on success.
    fn hidhop_fido_random(out: *mut u8, len: usize) -> i32;
    /// Copies record `key` into `buf` (capacity `cap`). Returns its length,
    /// STORE_NOT_FOUND if absent, or another negative errno on failure
    /// (including a record longer than `cap`).
    fn hidhop_fido_store_read(key: u16, buf: *mut u8, cap: usize) -> i32;
    /// Replaces record `key` with `len` bytes; returns 0 on success.
    fn hidhop_fido_store_write(key: u16, data: *const u8, len: usize) -> i32;
    /// Deletes record `key`; returns 0 on success or if it did not exist.
    fn hidhop_fido_store_erase(key: u16) -> i32;
    /// Copies the key slot table into `buf` (capacity `cap`). Returns its
    /// length, STORE_NOT_FOUND if absent, or another negative errno.
    fn hidhop_fido_slots_read(buf: *mut u8, cap: usize) -> i32;
    /// Replaces the key slot table with `len` bytes; 0 on success.
    fn hidhop_fido_slots_write(data: *const u8, len: usize) -> i32;
    /// Copies the 32-byte root of `slot` into `out`. Returns 32,
    /// STORE_NOT_FOUND if absent, or another negative errno (including a
    /// stored value of another length). Keeps no copy.
    fn hidhop_fido_root_read(slot: u8, out: *mut u8) -> i32;
    /// Persists the 32-byte root of `slot`; 0 on success.
    fn hidhop_fido_save_root(slot: u8, root: *const u8) -> i32;
    /// Deletes the root of `slot`; 0 on success or if it did not exist.
    fn hidhop_fido_root_erase(slot: u8) -> i32;
    /// Which model this build presents (`aaguid::MODEL_*`); fixed per build.
    fn hidhop_fido_model() -> u8;
    /// Records an act (`LOG_ACT_LEN` bytes) before it takes effect; with
    /// `session` it is the record that opens a signing session. Returns
    /// LOG_OK or LOG_SESSION_ENDED (the ring came round to the open session's
    /// record) with `*seq` set, or a negative errno with nothing written.
    fn hidhop_fido_log_act(
        act: *const u8,
        len: usize,
        session: bool,
        now: u32,
        seq: *mut u32,
    ) -> i32;
    /// Before each signature of the open signing session; LOG_OK to sign.
    fn hidhop_fido_log_session_sign(now: u32) -> i32;
    /// The open signing session ended (2 closed, 3 expired).
    fn hidhop_fido_log_session_close(state: u8, now: u32);
    /// Before each further assertion of the sign-in recorded as `seq`.
    fn hidhop_fido_log_more(seq: u32, now: u32) -> i32;
    /// What record `seq` described failed: it shows `result` instead.
    fn hidhop_fido_log_set_result(seq: u32, result: u8, now: u32);
    /// A request without an act (`LOG_REQUEST_LEN` bytes), before it writes,
    /// signs or answers anything. LOG_OK: go on. LOG_WAIT: hold it for
    /// `*wait_ms`, then run it again. LOG_REFUSED: answer OPERATION_DENIED.
    /// Negative: the log could not be written, the request fails.
    fn hidhop_fido_log_request(request: *const u8, len: usize, now: u32, wait_ms: *mut u32) -> i32;
    /// What a PIN token request led to, after hidhop_fido_log_request let it
    /// go. LOG_OK, or a negative errno: the request fails (no token).
    fn hidhop_fido_log_outcome(kind: u8, result: u8, now: u32) -> i32;
}

/// The authenticator plus the platform state the firmware reports to it.
struct Keys {
    authenticator: Authenticator,
    /// Milliseconds since boot, from the latest receive/poll call.
    now: u32,
    /// A built-in user verification method (a paired phone) is reachable.
    uv_available: bool,
}

struct Firmware {
    now: u32,
    uv_available: bool,
}

impl Platform for Firmware {
    fn random(&mut self, out: &mut [u8]) -> bool {
        // SAFETY: `out` is a valid writable buffer of `out.len()` bytes.
        unsafe { hidhop_fido_random(out.as_mut_ptr(), out.len()) == 0 }
    }
    fn now_ms(&self) -> u32 {
        self.now
    }
    fn uv_available(&self) -> bool {
        self.uv_available
    }
    fn aaguid(&self) -> [u8; 16] {
        // SAFETY: plain value call.
        *aaguid::for_model(unsafe { hidhop_fido_model() })
    }
    fn load_slots(&mut self, out: &mut [u8; TABLE_LEN]) -> Stored {
        // SAFETY: `out` is valid for writes of TABLE_LEN bytes.
        match unsafe { hidhop_fido_slots_read(out.as_mut_ptr(), out.len()) } {
            STORE_NOT_FOUND => Stored::Absent,
            n if n == TABLE_LEN as i32 => Stored::Found,
            _ => Stored::Unreadable,
        }
    }
    fn save_slots(&mut self, table: &[u8; TABLE_LEN]) -> bool {
        // SAFETY: `table` points to TABLE_LEN readable bytes.
        unsafe { hidhop_fido_slots_write(table.as_ptr(), table.len()) == 0 }
    }
    fn load_root(&mut self, slot: u8, out: &mut [u8; 32]) -> Stored {
        // SAFETY: `out` is valid for writes of 32 bytes.
        match unsafe { hidhop_fido_root_read(slot, out.as_mut_ptr()) } {
            STORE_NOT_FOUND => Stored::Absent,
            32 => Stored::Found,
            _ => Stored::Unreadable,
        }
    }
    fn save_root(&mut self, slot: u8, root: &[u8; 32]) -> bool {
        // SAFETY: `root` points to 32 readable bytes for the call's duration.
        unsafe { hidhop_fido_save_root(slot, root.as_ptr()) == 0 }
    }
    fn erase_root(&mut self, slot: u8) -> bool {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_root_erase(slot) == 0 }
    }
    fn log_act(&mut self, act: &LogAct) -> Option<Logged> {
        self.write_act(act, false)
    }
    fn log_session_open(&mut self, act: &LogAct) -> Option<Logged> {
        self.write_act(act, true)
    }
    fn log_session_sign(&mut self) -> bool {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_log_session_sign(self.now) == LOG_OK }
    }
    fn log_session_close(&mut self, state: u8) {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_log_session_close(state, self.now) }
    }
    fn log_more(&mut self, seq: u32) -> bool {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_log_more(seq, self.now) == LOG_OK }
    }
    fn log_set_result(&mut self, seq: u32, result: u8) {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_log_set_result(seq, result, self.now) }
    }
    fn log_request(&mut self, request: &LogRequest) -> LogDecision {
        let mut bytes = [0u8; LOG_REQUEST_LEN];
        bytes[0] = request.kind;
        bytes[1] = request.result;
        bytes[2] = u8::from(request.rp_id_hash.is_some());
        bytes[3] = u8::from(request.token);
        bytes[4] = request.signed;
        bytes[5] = u8::from(request.ended);
        if let Some(rp) = request.rp_id_hash {
            bytes[6..].copy_from_slice(&rp);
        }
        let mut wait_ms = 0u32;
        // SAFETY: `bytes` is LOG_REQUEST_LEN readable bytes and `wait_ms` a
        // writable u32, both live for the call; the callee only reads `bytes`.
        let rc =
            unsafe { hidhop_fido_log_request(bytes.as_ptr(), bytes.len(), self.now, &mut wait_ms) };
        match rc {
            LOG_OK => LogDecision::Go,
            LOG_WAIT if wait_ms <= LOG_HOLD_MAX_MS => LogDecision::Wait(wait_ms as u16),
            LOG_WAIT | LOG_REFUSED => LogDecision::Refused,
            _ => LogDecision::Failed,
        }
    }
    fn log_outcome(&mut self, kind: u8, result: u8) -> bool {
        // SAFETY: plain value call.
        unsafe { hidhop_fido_log_outcome(kind, result, self.now) == LOG_OK }
    }
}

impl Firmware {
    fn write_act(&mut self, act: &LogAct, session: bool) -> Option<Logged> {
        let mut bytes = [0u8; LOG_ACT_LEN];
        bytes[..6].copy_from_slice(&[
            act.op, act.result, act.slot, act.flags, act.auth, act.signed,
        ]);
        bytes[6..].copy_from_slice(&act.rp_id_hash);
        let mut seq = 0u32;
        // SAFETY: `bytes` is LOG_ACT_LEN readable bytes and `seq` a writable
        // u32, both live for the call; the callee only reads `bytes`.
        let rc = unsafe {
            hidhop_fido_log_act(bytes.as_ptr(), bytes.len(), session, self.now, &mut seq)
        };
        match rc {
            LOG_OK | LOG_SESSION_ENDED => Some(Logged {
                seq,
                session_ended: rc == LOG_SESSION_ENDED,
            }),
            _ => None,
        }
    }
}

struct FlashStore;

impl Store for FlashStore {
    fn read(&mut self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, StoreError> {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
        let n = unsafe { hidhop_fido_store_read(key, buf.as_mut_ptr(), buf.len()) };
        match n {
            STORE_NOT_FOUND => Ok(None),
            n if n >= 0 && n as usize <= buf.len() => Ok(Some(n as usize)),
            _ => Err(StoreError),
        }
    }
    fn write(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError> {
        // SAFETY: `data` is valid for reads of `data.len()` bytes.
        match unsafe { hidhop_fido_store_write(key, data.as_ptr(), data.len()) } {
            0 => Ok(()),
            _ => Err(StoreError),
        }
    }
    fn erase(&mut self, key: u16) -> Result<(), StoreError> {
        // SAFETY: plain value call.
        match unsafe { hidhop_fido_store_erase(key) } {
            0 => Ok(()),
            _ => Err(StoreError),
        }
    }
}

impl Ctap for Keys {
    fn ctap(&mut self, request: &[u8], evidence: Evidence, out: &mut [u8]) -> usize {
        let mut platform = Firmware {
            now: self.now,
            uv_available: self.uv_available,
        };
        self.authenticator.process(
            &mut platform,
            &mut FlashStore,
            request,
            evidence.touched,
            evidence.uv,
            out,
        )
    }
}

unsafe fn write_response(response: Option<Response>, output: *mut u8) -> usize {
    let Some(response) = response else {
        return 0;
    };
    let count = response.report_count();
    for index in 0..count {
        let report = response.report(index).unwrap();
        core::ptr::copy_nonoverlapping(
            report.as_ptr(),
            output.add(index * REPORT_SIZE),
            REPORT_SIZE,
        );
    }
    count
}

/// Logs a parked request the transport has just ended without a final
/// answer (timeout, cancel), before that answer goes out.
fn log_ended(endpoint: &mut Endpoint, keys: &mut Keys) {
    if let Some(status) = endpoint.take_ended() {
        let mut platform = Firmware {
            now: keys.now,
            uv_available: keys.uv_available,
        };
        keys.authenticator.ended(&mut platform, status);
    }
}

unsafe fn state() -> (&'static mut Endpoint, &'static mut Keys) {
    (
        &mut *core::ptr::addr_of_mut!(ENDPOINT),
        &mut *core::ptr::addr_of_mut!(KEYS),
    )
}

/// `now` is milliseconds since boot; the authenticator also uses it for the
/// power-up window of authenticatorReset and for token lifetimes.
/// # Safety
/// Only the FIDO worker may call these functions. `report` points to 64 readable
/// bytes; `output` points to at least MAX_REPORTS * 64 writable, non-overlapping bytes.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_receive(
    report: *const u8,
    now: u32,
    output: *mut u8,
) -> usize {
    if report.is_null() || output.is_null() {
        return 0;
    }
    let packet = &*report.cast::<[u8; REPORT_SIZE]>();
    let (endpoint, keys) = state();
    keys.now = now;
    let response = endpoint.receive_with(packet, now, keys);
    log_ended(endpoint, keys);
    write_response(response, output)
}

/// A CTAP request from the paired phone over Bluetooth. Only PIN management
/// is accepted (see `Authenticator::process_phone`); anything else is answered
/// with OPERATION_DENIED. Returns the response length (status byte + CBOR).
/// Setting or changing the PIN answers NEED_TOUCH (0x2f) until it is called
/// again with `touched`: the firmware sets it only for a press of the stick's
/// button made while this request waited for one.
/// # Safety
/// Only the FIDO worker may call this. `request` points to `len` readable
/// bytes; `output` points to `cap` writable, non-overlapping bytes.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_phone_ctap(
    request: *const u8,
    len: usize,
    now: u32,
    touched: bool,
    output: *mut u8,
    cap: usize,
) -> usize {
    if request.is_null() || output.is_null() || cap == 0 {
        return 0;
    }
    let request = core::slice::from_raw_parts(request, len);
    let out = core::slice::from_raw_parts_mut(output, cap);
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator
        .process_phone(&mut platform, &mut FlashStore, request, touched, out)
}

/// One continuous-signing session message (see the authenticator's
/// `process_session`). `dongle_unix_s` is the dongle's phone-anchored clock in
/// Unix seconds, 0 when unknown. Returns the response length.
/// # Safety
/// Only the FIDO worker may call this. `request` points to `len` readable
/// bytes; `output` points to `cap` (>= 128) writable, non-overlapping bytes.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session(
    request: *const u8,
    len: usize,
    now: u32,
    dongle_unix_s: u64,
    output: *mut u8,
    cap: usize,
) -> usize {
    if request.is_null() || output.is_null() || cap < 128 {
        return 0;
    }
    let request = core::slice::from_raw_parts(request, len);
    let out = core::slice::from_raw_parts_mut(output, cap);
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator
        .process_session(&mut platform, request, dongle_unix_s, out)
}

/// A button press with no FIDO request waiting: closes any signing session.
/// # Safety
/// Only the FIDO worker may call this.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session_button(now: u32) {
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator.close_session_by_user(&mut platform);
}

/// The session's transport went away (the serial port's host dropped DTR, or
/// the USB bus was reset, disconnected or suspended): closes any signing
/// session, logged as closed, and forgets a pending presence record.
/// # Safety
/// Only the FIDO worker may call this.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session_disconnect(now: u32) {
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator
        .close_session_on_disconnect(&mut platform);
}

/// Housekeeping for signing sessions: closes an expired session and forgets
/// a stale presence record. Call often (every worker loop).
/// # Safety
/// Only the FIDO worker may call this.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session_tick(now: u32) {
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator.session_tick(&mut platform);
}

/// Precompute one signature half for the open signing session, if the pool
/// isn't full. Expensive (one scalar multiplication): call only when the
/// worker is otherwise idle. Returns true if it did work.
/// # Safety
/// Only the FIDO worker may call this.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session_precompute(now: u32) -> bool {
    let (_, keys) = state();
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator.session_precompute(&mut platform)
}

/// True while a signing session is open (drives the LED).
/// # Safety
/// Only the FIDO worker may call this.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_session_active(now: u32) -> bool {
    (&*core::ptr::addr_of!(KEYS))
        .authenticator
        .session_active(now)
}

/// Also runs again a request the sign-in log held for a moment, once its
/// time is up.
/// # Safety
/// Same serialization and output buffer contract as hidhop_fido_receive.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_poll(now: u32, output: *mut u8) -> usize {
    if output.is_null() {
        return 0;
    }
    let (endpoint, keys) = state();
    keys.now = now;
    let response = endpoint.poll(now).or_else(|| endpoint.poll_held(keys, now));
    log_ended(endpoint, keys);
    write_response(response, output)
}

/// A physical button press. Completes a request waiting for user presence;
/// returns 0 reports (and has no effect) when nothing is waiting for one.
/// # Safety
/// Same serialization and output buffer contract as hidhop_fido_receive.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_touch(output: *mut u8) -> usize {
    if output.is_null() {
        return 0;
    }
    let (endpoint, keys) = state();
    write_response(endpoint.touch(keys), output)
}

/// Ends the request waiting for a press or a phone answer, as cancelled (it
/// is logged as such): a press that the phone's request could own as well
/// is given to neither. Returns 0 reports when nothing waits.
/// # Safety
/// Same serialization and output buffer contract as hidhop_fido_receive.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_cancel(output: *mut u8) -> usize {
    if output.is_null() {
        return 0;
    }
    let (endpoint, keys) = state();
    let response = endpoint.cancel_parked();
    log_ended(endpoint, keys);
    write_response(response, output)
}

/// The result of built-in user verification (the phone approved or denied
/// the request named by hidhop_fido_uv_prompt). Returns 0 reports and has
/// no effect unless a request is waiting for verification.
/// # Safety
/// Same serialization and output buffer contract as hidhop_fido_receive.
#[cfg(feature = "test-phone-uv")]
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_uv_result(approved: bool, output: *mut u8) -> usize {
    if output.is_null() {
        return 0;
    }
    let (endpoint, keys) = state();
    write_response(endpoint.uv_result(keys, approved), output)
}

/// True while a request waits for a button press (drives the LED prompt).
/// # Safety
/// Must be called only by the FIDO worker.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_waiting() -> bool {
    (&*core::ptr::addr_of!(ENDPOINT)).waiting_for_touch()
}

/// True while a request waits for built-in user verification: the firmware
/// should ask the paired phone, showing hidhop_fido_uv_prompt.
/// # Safety
/// Must be called only by the FIDO worker.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_waiting_for_uv() -> bool {
    (&*core::ptr::addr_of!(ENDPOINT)).waiting_for_uv()
}

/// True while a request is being received or is parked (for a press, the
/// phone's verification or the sign-in log's hold): a key slot op from the
/// phone may not begin (src/fido_slots.c).
/// # Safety
/// Must be called only by the FIDO worker.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_busy() -> bool {
    (&*core::ptr::addr_of!(ENDPOINT)).busy()
}

/// Copies the RP ID of the request awaiting verification (UTF-8, at most 64
/// bytes, not NUL-terminated) into `out`; returns its length.
/// # Safety
/// Must be called only by the FIDO worker; `out` points to `cap` writable bytes.
#[cfg(feature = "test-phone-uv")]
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_uv_prompt(out: *mut u8, cap: usize) -> usize {
    if out.is_null() {
        return 0;
    }
    let prompt = (&*core::ptr::addr_of!(KEYS)).authenticator.uv_prompt();
    let len = prompt.len().min(cap);
    core::ptr::copy_nonoverlapping(prompt.as_ptr(), out, len);
    len
}

/// Whether built-in user verification can be offered now (a phone is paired
/// and connected). GetInfo reports `uv` accordingly.
/// # Safety
/// Must be called only by the FIDO worker.
#[cfg(feature = "test-phone-uv")]
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_set_uv_available(available: bool) {
    (&mut *core::ptr::addr_of_mut!(KEYS)).uv_available = available;
}

/// Resets the USB transport only (bus reset, queue failure). Authenticator
/// state such as an issued PIN token lasts until power is removed.
/// # Safety
/// Must be called only by the FIDO worker, with no other FFI call active.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_reset() {
    let (endpoint, keys) = state();
    endpoint.reset();
    log_ended(endpoint, keys);
}

/// Loads the key slots at power-up (the slot table, each root straight into
/// the authenticator, and whatever a power loss left unfinished). Call once,
/// after the sign-in log is ready and before any other FIDO call. False: the
/// key store could not be used, and FIDO2 makes and signs nothing until
/// authenticatorReset.
/// # Safety
/// Must be called only by the FIDO worker, with no other FFI call active.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_boot(now: u32) -> bool {
    let keys = &mut *core::ptr::addr_of_mut!(KEYS);
    keys.now = now;
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    keys.authenticator.boot(&mut platform, &mut FlashStore)
}

/// The key store failed at power-up (or a reset failed part way): FIDO2
/// makes and signs nothing.
/// # Safety
/// Must be called only by the FIDO worker.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_storage_error() -> bool {
    (*core::ptr::addr_of!(KEYS)).authenticator.storage_error()
}

/// Key slot changes from the phone (src/fido_slots.c): the op codes are the
/// phone protocol's (GENERATE 0x13, ERASE 0x20, SELECT 0x30).
fn slot_op(op: u8) -> Option<SlotOp> {
    match op {
        0x13 => Some(SlotOp::Generate),
        0x20 => Some(SlotOp::Erase),
        0x30 => Some(SlotOp::Select),
        _ => None,
    }
}

/// Results of hidhop_fido_slot_apply.
pub const SLOT_DONE: u8 = 0;
pub const SLOT_WRONG_STATE: u8 = 1;
pub const SLOT_BUSY: u8 = 2;
pub const SLOT_NOT_RECORDED: u8 = 3;
pub const SLOT_FAILED: u8 = 4;

/// Whether slot op `op` could be applied to `slot` now, as far as the slots
/// go (the phone protocol asks when the phone begins an op).
/// # Safety
/// Must be called only by the FIDO worker.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_slot_allowed(op: u8, slot: u8) -> bool {
    let keys = &*core::ptr::addr_of!(KEYS);
    slot_op(op).is_some_and(|op| keys.authenticator.slot_allowed(op, slot))
}

/// Applies a slot op the owner approved with a press of the stick: the
/// record first, then the change. `contribution` is null or 32 readable
/// bytes (GENERATE only). `phone_busy`: a phone request is waiting or being
/// served; a FIDO request the transport is receiving or holding refuses the
/// op as well. Returns SLOT_*.
/// # Safety
/// Must be called only by the FIDO worker, with no other FFI call active.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_slot_apply(
    op: u8,
    slot: u8,
    contribution: *const u8,
    phone_busy: bool,
    now: u32,
) -> u8 {
    let Some(op) = slot_op(op) else {
        return SLOT_WRONG_STATE;
    };
    let (endpoint, keys) = state();
    keys.now = now;
    let busy = phone_busy || endpoint.busy();
    let contribution = contribution.cast::<[u8; 32]>().as_ref();
    let mut platform = Firmware {
        now,
        uv_available: keys.uv_available,
    };
    match keys.authenticator.slot_apply(
        &mut platform,
        &mut FlashStore,
        op,
        slot,
        contribution,
        busy,
    ) {
        SlotResult::Done => SLOT_DONE,
        SlotResult::WrongState => SLOT_WRONG_STATE,
        SlotResult::Busy => SLOT_BUSY,
        SlotResult::NotRecorded => SLOT_NOT_RECORDED,
        SlotResult::Failed => SLOT_FAILED,
    }
}

/// The slots for the phone's info read: `out` gets 3 bytes, the occupied
/// slots, the active one (255 if none) and 1 if the key store failed.
/// # Safety
/// Must be called only by the FIDO worker; `out` points to 3 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_slot_state(out: *mut u8) {
    if out.is_null() {
        return;
    }
    let keys = &*core::ptr::addr_of!(KEYS);
    let (occupied, active) = keys.authenticator.slots();
    *out = occupied;
    *out.add(1) = active;
    *out.add(2) = u8::from(keys.authenticator.storage_error());
}

#[no_mangle]
pub extern "C" fn hidhop_fido_max_reports() -> usize {
    MAX_REPORTS
}

/// Size of the largest store record, so the firmware can size its buffers.
#[no_mangle]
pub extern "C" fn hidhop_fido_store_record_max() -> usize {
    hidhop_authenticator::RECORD_LEN
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    extern "C" {
        fn hidhop_fido_panic() -> !;
    }
    unsafe { hidhop_fido_panic() }
}
