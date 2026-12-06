/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef HIDHOP_FIDO2_USB_H
#define HIDHOP_FIDO2_USB_H
#include <zephyr/usb/usb_device.h>
int fido2_usb_init(void);
void fido2_usb_status(enum usb_dc_status_code status, const uint8_t *param);
/* True while a FIDO request waits for a button press; the press belongs to FIDO. */
bool fido2_usb_waiting_for_touch(void);
/* For the light: a computer's request waits for the press; or only the
 * phone's own request does, so a press goes to the phone. */
bool fido2_usb_touch_for_host(void);
bool fido2_usb_touch_for_phone(void);
/* For the light: the phone's key slot erase waits for its long hold (it
 * also counts in fido2_usb_touch_for_phone, which single-LED boards show). */
bool fido2_usb_touch_for_erase(void);
/* A key slot op from the phone is deciding or waiting for its press, or its
 * wait ended less than 3 s ago: a press going down now must not count
 * towards the pairing hold. */
bool fido2_usb_slot_wait_recent(void);
/* The key slot limit or the 4103 count holds something. Both are kept in
 * RAM only, so a restart would clear them: the restart a session can order
 * over Bluetooth is refused meanwhile, and only removing power clears them. */
bool fido2_usb_slot_counts_held(void);
/* Button presses seen by the FIDO worker since boot (diagnostics). */
uint32_t fido2_usb_press_count(void);
/* The sign-in log (docs/AUDIT-LOG-TOUCHLESS.md), readable over BLE. A
 * record is 60 bytes (47 if older firmware wrote it); its first 47 bytes
 * keep the earlier layout. */
#define FIDO2_LOG_RECORD_LEN 47
#define FIDO2_LOG_RECORD_MAX 60
/* Until the log has been read at power-up, or for good if it could not be,
 * every read below answers false: never an empty log. */
bool fido2_usb_log_ready(void);
bool fido2_usb_log_stats(uint32_t *next_seq, uint16_t *boot, uint16_t *count);
/* Before a software restart: writes what the log holds only in RAM. */
void fido2_usb_log_flush(void);
/* Record by index from the oldest into FIDO2_LOG_RECORD_MAX bytes; *len set. */
bool fido2_usb_log_read(unsigned index, uint8_t *rec, size_t *len);
/* The first FIDO2_LOG_RECORD_LEN bytes of the newest record, false if none. */
bool fido2_usb_log_latest(uint8_t *rec);
/* Called (on the FIDO worker thread) after each new record is stored. Keep
 * it short: hand off to a work queue. */
typedef void (*fido2_log_listener_t)(void);
void fido2_usb_set_log_listener(fido2_log_listener_t listener);
/* The new format (section 4 of the design): every write the phone may want.
 * `what` is FIDO2_LOG_EV_*, `id` the record's sequence number or the burst's
 * index. Called on the FIDO worker thread with the log locked: copy and hand
 * off, never call back into the log. */
#define FIDO2_LOG_EV_RECORD 1
#define FIDO2_LOG_EV_BURST_BEGIN 2
#define FIDO2_LOG_EV_BURST 3
#define FIDO2_LOG_EV_SITES 4
typedef void (*fido2_log_event_listener_t)(uint8_t what, uint32_t id);
void fido2_usb_set_log_event_listener(fido2_log_event_listener_t listener);
struct fido2_log_stats {
    uint32_t next_seq;
    uint16_t boot;
    uint16_t count;
    uint32_t update;
    uint32_t requests_total;
    uint32_t silent_total;
    uint32_t bursts_total;
    uint8_t open_burst; /* 0xff if none */
    uint8_t epochs;     /* stretches written by other firmware, every one found (max 255) */
    uint8_t log_id[8];  /* random, new when the log is created or erased */
};
bool fido2_usb_log_stats_full(struct fido2_log_stats *out);
/* The record numbered `seq`; false if it is no longer (or not yet) kept. */
bool fido2_usb_log_read_seq(uint32_t seq, uint8_t *rec, size_t *len);
/* Up to `cap` sequence numbers from `from_seq` on whose update counter is
 * above `since`; *next_from is where to continue, UINT32_MAX when done. */
unsigned fido2_usb_log_updated_since(uint32_t since, uint32_t from_seq, uint32_t *seqs,
                                     unsigned cap, uint32_t *next_from);
#define FIDO2_LOG_BURST_LEN 104
#define FIDO2_LOG_BURSTS 16
#define FIDO2_LOG_SITE_LEN 36
#define FIDO2_LOG_SITES 8
bool fido2_usb_log_burst_read(unsigned index, uint8_t *rec);
bool fido2_usb_log_site_read(unsigned index, unsigned entry, uint8_t *site, uint8_t *entries);
/* PIN management from the paired phone (CTAP clientPIN over Bluetooth).
 * Hand over one complete CTAP request; false if one is already in flight or
 * it is too long. The FIDO worker runs it and calls the listener (on the
 * worker thread) with the response; call fido2_usb_phone_done() once the
 * response has been copied or sent to free the slot. Setting or changing
 * the PIN waits up to 30 s for a press on the stick first (the light asks
 * for it); without one the answer is CTAP2_ERR_USER_ACTION_TIMEOUT, and
 * CTAP2_ERR_USER_ACTION_PENDING if a USB request already waits for a press. */
#define FIDO2_PHONE_MAX_REQUEST 512
#define FIDO2_PHONE_MAX_RESPONSE 256
typedef void (*fido2_phone_listener_t)(const uint8_t *resp, size_t len);
void fido2_usb_set_phone_listener(fido2_phone_listener_t listener);
/* Called on the FIDO worker, once per request, when the phone's request
 * starts waiting for a press on the stick (its answer comes later through
 * the listener above). */
typedef void (*fido2_phone_press_listener_t)(void);
void fido2_usb_set_phone_press_listener(fido2_phone_press_listener_t listener);
bool fido2_usb_phone_request(const uint8_t *req, size_t len);
void fido2_usb_phone_done(void);
/* Continuous request signing (docs/continuous-signing-design.md). Hand over
 * one complete session message; the listener gets the response on the worker
 * thread; call fido2_usb_session_done() after sending it. */
#define FIDO2_SESSION_MAX_REQUEST 1100
typedef void (*fido2_session_listener_t)(const uint8_t *resp, size_t len);
void fido2_usb_set_session_listener(fido2_session_listener_t listener);
bool fido2_usb_session_request(const uint8_t *req, size_t len);
void fido2_usb_session_done(void);
bool fido2_usb_session_active(void);
/* The session's transport went away (the serial port's host dropped DTR or
 * set a new line coding; the USB bus was reset, disconnected or suspended):
 * the FIDO worker ends any signing session before it serves another session
 * message. Callable from any context (it only sets atomics); call it before
 * queueing anything received after the event. */
void fido2_usb_session_end(void);
/* False if the transport ended after the request now being answered was
 * queued: its reply must be dropped, not sent to whoever holds the port now.
 * Check it just before sending the reply. */
bool fido2_usb_session_reply_current(void);
/* How many transport ends there have been (fido2_usb_session_end calls),
 * for code that holds data from before an end and must drop it after one.
 * Wraps; compare for equality only. Callable from any context. */
uint32_t fido2_usb_transport_ends(void);
/* Wall-clock anchors: a phone writes its clock; the dongle pins it to
 * (boot, uptime_ms) so every log record of that power session can be dated.
 * An implausible time (before 2024) is ignored but the state is still returned. */
#define FIDO2_TIME_ANCHOR_LEN 12 /* boot u16, uptime_ms u32, unix_s u32, unix_ms u16 */
bool fido2_usb_time_sync(uint32_t unix_s, uint16_t unix_ms,
                         uint16_t *boot, uint32_t *uptime_ms, uint8_t *anchors);
/* Anchor by index, 0 = newest boot. False if out of range. */
bool fido2_usb_time_anchor(unsigned index, uint8_t *out);
#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
#include <stdint.h>
/* Development builds only: treat as a physical button press. */
void fido2_usb_dev_touch(void);
/* Receives the inner JSON fields for one log line during a dump. */
typedef void (*fido2_log_emit_t)(const char *data);
/* Streams every record, oldest first, then every burst, to `emit`. */
void fido2_usb_log_dump(fido2_log_emit_t emit);
/* Empties the ring and the bursts; the sequence, the update counter and the
 * totals are kept. */
void fido2_usb_log_clear(void);
#endif
#endif
