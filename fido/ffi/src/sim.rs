// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Host simulation of the firmware callbacks, for interoperability tests
//! that load this crate as a shared library (feature `host-sim`). Storage is
//! RAM; randomness is a deterministic generator. Never built for firmware.

use hidhop_authenticator::{slots::TABLE_LEN, Authenticator, MemoryStore, Store, SLOTS};
use hidhop_fido_protocol::Endpoint;

static mut STORE: MemoryStore = MemoryStore::new();
static mut ROOTS: [Option<[u8; 32]>; SLOTS] = [None; SLOTS];
static mut TABLE: Option<[u8; TABLE_LEN]> = None;
static mut RNG: u64 = 0x9e37_79b9_7f4a_7c15;
static mut ROOT_SAVES: u32 = 0;

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_random(out: *mut u8, len: usize) -> i32 {
    let state = &mut *core::ptr::addr_of_mut!(RNG);
    for i in 0..len {
        // xorshift64*: test determinism only, not a CSPRNG.
        *state ^= *state >> 12;
        *state ^= *state << 25;
        *state ^= *state >> 27;
        *out.add(i) = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }
    0
}

fn store() -> &'static mut MemoryStore {
    // SAFETY: the simulation is driven from one thread, like the firmware worker.
    unsafe { &mut *core::ptr::addr_of_mut!(STORE) }
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_store_read(key: u16, buf: *mut u8, cap: usize) -> i32 {
    let buf = core::slice::from_raw_parts_mut(buf, cap);
    match store().read(key, buf) {
        Ok(Some(n)) => n as i32,
        Ok(None) => crate::STORE_NOT_FOUND,
        Err(_) => -5,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_store_write(key: u16, data: *const u8, len: usize) -> i32 {
    match store().write(key, core::slice::from_raw_parts(data, len)) {
        Ok(()) => 0,
        Err(_) => -5,
    }
}

#[no_mangle]
pub extern "C" fn hidhop_fido_store_erase(key: u16) -> i32 {
    match store().erase(key) {
        Ok(()) => 0,
        Err(_) => -5,
    }
}

/// The sign-in log, simulated: every act and request is let through and
/// counted (the firmware's store and its limits are tested in C, by
/// scripts/check_fido_log.sh).
static mut LOG_ACTS: usize = 0;
static mut LOG_REQUESTS: usize = 0;
static mut LOG_SEQ: u32 = 0;

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_log_act(
    act: *const u8,
    len: usize,
    _session: bool,
    _now: u32,
    seq: *mut u32,
) -> i32 {
    if act.is_null() || len != crate::LOG_ACT_LEN || seq.is_null() {
        return -22;
    }
    *core::ptr::addr_of_mut!(LOG_ACTS) += 1;
    let next = &mut *core::ptr::addr_of_mut!(LOG_SEQ);
    *next += 1;
    *seq = *next;
    crate::LOG_OK
}

#[no_mangle]
pub extern "C" fn hidhop_fido_log_session_sign(_now: u32) -> i32 {
    crate::LOG_OK
}

#[no_mangle]
pub extern "C" fn hidhop_fido_log_session_close(_state: u8, _now: u32) {}

#[no_mangle]
pub extern "C" fn hidhop_fido_log_more(_seq: u32, _now: u32) -> i32 {
    crate::LOG_OK
}

#[no_mangle]
pub extern "C" fn hidhop_fido_log_set_result(_seq: u32, _result: u8, _now: u32) {}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_log_request(
    request: *const u8,
    len: usize,
    _now: u32,
    wait_ms: *mut u32,
) -> i32 {
    if request.is_null() || len != crate::LOG_REQUEST_LEN || wait_ms.is_null() {
        return -22;
    }
    *core::ptr::addr_of_mut!(LOG_REQUESTS) += 1;
    crate::LOG_OK
}

#[no_mangle]
pub extern "C" fn hidhop_fido_log_outcome(_kind: u8, _result: u8, _now: u32) -> i32 {
    crate::LOG_OK
}

/// Number of acts recorded since the last wipe.
#[no_mangle]
pub extern "C" fn hidhop_sim_log_acts() -> usize {
    // SAFETY: single-threaded simulation.
    unsafe { *core::ptr::addr_of!(LOG_ACTS) }
}

/// Number of requests without an act since the last wipe.
#[no_mangle]
pub extern "C" fn hidhop_sim_log_requests() -> usize {
    // SAFETY: single-threaded simulation.
    unsafe { *core::ptr::addr_of!(LOG_REQUESTS) }
}

/// The simulation presents what a release build presents.
#[no_mangle]
pub extern "C" fn hidhop_fido_model() -> u8 {
    hidhop_authenticator::aaguid::MODEL_FLASH_KEYS
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_slots_read(buf: *mut u8, cap: usize) -> i32 {
    match *core::ptr::addr_of!(TABLE) {
        None => crate::STORE_NOT_FOUND,
        Some(_) if cap < TABLE_LEN => -28,
        Some(table) => {
            core::ptr::copy_nonoverlapping(table.as_ptr(), buf, TABLE_LEN);
            TABLE_LEN as i32
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_slots_write(data: *const u8, len: usize) -> i32 {
    if len != TABLE_LEN {
        return -22;
    }
    *core::ptr::addr_of_mut!(TABLE) = Some(*data.cast::<[u8; TABLE_LEN]>());
    0
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_root_read(slot: u8, out: *mut u8) -> i32 {
    match (*core::ptr::addr_of!(ROOTS)).get(slot as usize) {
        None => -22,
        Some(None) => crate::STORE_NOT_FOUND,
        Some(Some(root)) => {
            core::ptr::copy_nonoverlapping(root.as_ptr(), out, 32);
            32
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_save_root(slot: u8, root: *const u8) -> i32 {
    if slot as usize >= SLOTS {
        return -22;
    }
    (*core::ptr::addr_of_mut!(ROOTS))[slot as usize] = Some(*root.cast::<[u8; 32]>());
    *core::ptr::addr_of_mut!(ROOT_SAVES) += 1;
    0
}

#[no_mangle]
pub unsafe extern "C" fn hidhop_fido_root_erase(slot: u8) -> i32 {
    if slot as usize >= SLOTS {
        return -22;
    }
    (*core::ptr::addr_of_mut!(ROOTS))[slot as usize] = None;
    0
}

/// Simulates power-up: RAM state is lost, the store, the slot table and the
/// saved roots remain. `root` (32 bytes) replaces slot 0's root unless null.
#[no_mangle]
pub unsafe extern "C" fn hidhop_sim_boot(root: *const u8) -> bool {
    if !root.is_null() {
        hidhop_fido_save_root(0, root);
    }
    *core::ptr::addr_of_mut!(crate::ENDPOINT) = Endpoint::new();
    let keys = &mut *core::ptr::addr_of_mut!(crate::KEYS);
    keys.authenticator = Authenticator::new();
    keys.now = 0;
    keys.uv_available = false;
    crate::hidhop_fido_boot(0)
}

/// Erases the simulated store, table and roots (a factory-fresh device).
#[no_mangle]
pub unsafe extern "C" fn hidhop_sim_wipe() {
    *core::ptr::addr_of_mut!(STORE) = MemoryStore::new();
    *core::ptr::addr_of_mut!(ROOTS) = [None; SLOTS];
    *core::ptr::addr_of_mut!(TABLE) = None;
    *core::ptr::addr_of_mut!(ROOT_SAVES) = 0;
    *core::ptr::addr_of_mut!(LOG_ACTS) = 0;
    *core::ptr::addr_of_mut!(LOG_REQUESTS) = 0;
    *core::ptr::addr_of_mut!(LOG_SEQ) = 0;
}

/// Number of root saves (authenticatorReset) since the last wipe.
#[no_mangle]
pub extern "C" fn hidhop_sim_root_saves() -> u32 {
    // SAFETY: single-threaded simulation.
    unsafe { *core::ptr::addr_of!(ROOT_SAVES) }
}

/// Number of records in the simulated store.
#[no_mangle]
pub extern "C" fn hidhop_sim_records() -> usize {
    store().len()
}
