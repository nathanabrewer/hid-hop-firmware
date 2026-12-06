/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/* USB FIDO2 authenticator (development grade).
 *
 * Credentials are non-resident: each credential ID is derived from a 32-byte
 * device root kept in the settings store (plain internal flash, no secure
 * element, no readback protection). Signature counter is always zero.
 * Suitable for development and as a secondary factor only. */
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/usb/usb_device.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/usb/class/usb_hid.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/sys/byteorder.h>
#include <string.h>
#include "fido2_usb.h"
#include "fido_log_store.h"
#include "fido_slots.h"
#include "fido_slots_gatt.h"
#include "random_compat.h"

LOG_MODULE_REGISTER(fido2_usb, LOG_LEVEL_INF);
#define REPORT_SIZE 64
#define MAX_REPORTS 18
BUILD_ASSERT(CONFIG_HID_INTERRUPT_EP_MPS == REPORT_SIZE);
BUILD_ASSERT(CONFIG_USB_HID_DEVICE_COUNT == 4);

#define KEY_SLOTS 8
#define ROOT_SIZE 32

/* The only Rust callers are in worker(). No BLE/mesh/serial entry point exists. */
extern size_t hidhop_fido_receive(const uint8_t *, uint32_t, uint8_t *);
extern size_t hidhop_fido_poll(uint32_t, uint8_t *);
extern size_t hidhop_fido_touch(uint8_t *);
extern size_t hidhop_fido_cancel(uint8_t *);
extern bool hidhop_fido_waiting(void);
extern void hidhop_fido_reset(void);
extern bool hidhop_fido_waiting_for_uv(void);
extern size_t hidhop_fido_session(const uint8_t *, size_t, uint32_t, uint8_t *, size_t);
extern void hidhop_fido_session_button(uint32_t);
extern bool hidhop_fido_session_active(uint32_t);
extern void hidhop_fido_session_tick(uint32_t);
extern bool hidhop_fido_session_precompute(uint32_t);
extern void hidhop_fido_session_disconnect(uint32_t);
extern size_t hidhop_fido_phone_ctap(const uint8_t *, size_t, uint32_t, bool, uint8_t *, size_t);
extern size_t hidhop_fido_max_reports(void);
extern bool hidhop_fido_boot(uint32_t);
/* Key slots from the phone: one call site each, in serve_slots() and
 * read_slots() (scripts/check_fido_slots.sh checks this). */
extern bool hidhop_fido_busy(void);
extern bool hidhop_fido_slot_allowed(uint8_t, uint8_t);
extern uint8_t hidhop_fido_slot_apply(uint8_t, uint8_t, const uint8_t *, bool, uint32_t);
extern void hidhop_fido_slot_state(uint8_t *);

static const uint8_t descriptor[] = {
    0x06, 0xd0, 0xf1, /* FIDO usage page */
    0x09, 0x01, 0xa1, 0x01,
    0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00,
    0x75, 0x08, 0x95, REPORT_SIZE, 0x81, 0x02,
    0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00,
    0x75, 0x08, 0x95, REPORT_SIZE, 0x91, 0x02, 0xc0,
};
static const struct device *hid;
K_MSGQ_DEFINE(rx, REPORT_SIZE, 8, 4);
K_SEM_DEFINE(tx_ready, 1, 1);
/* P-256 signing and CBOR encoding run on this stack. */
K_THREAD_STACK_DEFINE(worker_stack, 16384);
static struct k_thread worker_thread;
static atomic_t configured;
static atomic_t reset_pending;
static atomic_t touch_pending;
static atomic_t waiting_for_touch;
/* Who that press would go to, for the light: a computer's request, or only
 * the phone's own (docs/STATUS-LIGHT.md). */
static atomic_t touch_for_host;
static atomic_t touch_for_phone;
static atomic_t touch_for_erase;
/* A phone request (setting or changing the PIN) waits for a press; worker only. */
static bool phone_parked;
/* A key slot op from the phone waits for its press (an erase: its hold), as
 * of the worker's last serve_slots(); worker only. */
static bool slot_wait;
static bool slot_wait_erase;
/* A key slot change is between WAIT_TOUCH and APPLYING: the phone's own
 * request for a press is refused before it waits; worker only. A change
 * becomes live only on the worker, so this is never late in that
 * direction. */
static bool slot_change_live;
/* The power-up check of the newest key slot record could not be done or
 * written: no key slot change begins this power-up; worker only. */
static bool slot_log_unchecked = true;
/* The check was not made because the key store had failed; it is made once
 * the store reads again (after a reset in this power-up). Worker only. */
static bool slot_check_skipped;
static uint8_t output[MAX_REPORTS * REPORT_SIZE];
/* The Nordic USB driver retains the caller's buffer until int_in_ready.
 * Keep it separate from Rust's response buffer, which the next call rewrites. */
static uint8_t tx_report[REPORT_SIZE];

void hidhop_fido_panic(void) { k_panic(); }

int hidhop_fido_random(uint8_t *out, size_t len) { return sys_csrand_get(out, len); }

/* The model this build presents in its AAGUID (the numbers and values are in
 * fido/authenticator/src/aaguid.rs). It names how the credential keys are
 * held: every board derives them from a root in the chip's flash today. A
 * development build, where a serial command can count as a press, presents
 * no model, so that no allow-list can take it for one. Chosen from the build
 * options only; there is no setting for an arbitrary value. */
uint8_t hidhop_fido_model(void)
{
#if defined(CONFIG_HIDHOP_FIDO2_DEV_TOUCH)
    return 0; /* MODEL_NONE */
#else
    return 1; /* MODEL_FLASH_KEYS */
#endif
}

/* Persistent authenticator state lives in the settings store (NVS), one
 * entry per key: "fido/s/<key hex>". NVS replaces an entry atomically, which
 * the authenticator relies on for the PIN retry counter. */
static void store_name(char *out, size_t cap, uint16_t key)
{
    snprintk(out, cap, "fido/s/%04x", key);
}

struct store_read_ctx { uint8_t *buf; size_t cap; int result; };

static int store_read_cb(const char *key, size_t len, settings_read_cb read_cb,
                         void *cb_arg, void *param)
{
    struct store_read_ctx *ctx = param;
    if (key && key[0]) { return 0; } /* only the exact entry, not children */
    if (len > ctx->cap) { ctx->result = -ENOSPC; return 1; }
    ssize_t got = read_cb(cb_arg, ctx->buf, len);
    ctx->result = got == (ssize_t)len ? (int)len : -EIO;
    return 1;
}

/* Reads the settings entry `name` into `buf`: its length, -ENOENT if absent,
 * or another negative errno (including an entry longer than `cap`). */
static int settings_read_exact(const char *name, uint8_t *buf, size_t cap)
{
    struct store_read_ctx ctx = { .buf = buf, .cap = cap, .result = -ENOENT };
    int err = settings_load_subtree_direct(name, store_read_cb, &ctx);
    return err ? err : ctx.result;
}

int hidhop_fido_store_read(uint16_t key, uint8_t *buf, size_t cap)
{
    char name[16];
    store_name(name, sizeof(name), key);
    return settings_read_exact(name, buf, cap);
}

int hidhop_fido_store_write(uint16_t key, const uint8_t *data, size_t len)
{
    char name[16];
    store_name(name, sizeof(name), key);
    return settings_save_one(name, data, len);
}

int hidhop_fido_store_erase(uint16_t key)
{
    char name[16];
    store_name(name, sizeof(name), key);
    int err = settings_delete(name);
    return err == -ENOENT ? 0 : err;
}

/* The key slot table ("fido/slots") and one root per slot ("fido/root<n>").
 * The authenticator decides what they mean (fido/authenticator/src/boot.rs);
 * this file only stores them. A root is read straight into the
 * authenticator's own memory: no copy stays here. */
int hidhop_fido_slots_read(uint8_t *buf, size_t cap)
{
    return settings_read_exact("fido/slots", buf, cap);
}

int hidhop_fido_slots_write(const uint8_t *data, size_t len)
{
    return settings_save_one("fido/slots", data, len);
}

static void root_name(char *out, size_t cap, uint8_t slot)
{
    snprintk(out, cap, "fido/root%u", slot);
}

int hidhop_fido_root_read(uint8_t slot, uint8_t *out)
{
    char name[16];
    if (slot >= KEY_SLOTS || !out) { return -EINVAL; }
    root_name(name, sizeof(name), slot);
    int len = settings_read_exact(name, out, ROOT_SIZE);
    if (len >= 0 && len != ROOT_SIZE) {
        memset(out, 0, ROOT_SIZE);
        return -EINVAL;
    }
    return len;
}

int hidhop_fido_save_root(uint8_t slot, const uint8_t *root)
{
    char name[16];
    if (slot >= KEY_SLOTS || !root) { return -EINVAL; }
    root_name(name, sizeof(name), slot);
    return settings_save_one(name, root, ROOT_SIZE);
}

int hidhop_fido_root_erase(uint8_t slot)
{
    char name[16];
    if (slot >= KEY_SLOTS) { return -EINVAL; }
    root_name(name, sizeof(name), slot);
    int err = settings_delete(name);
    return err == -ENOENT ? 0 : err;
}

/* The sign-in log (docs/AUDIT-LOG-TOUCHLESS.md). The store itself is plain
 * C, src/fido_log_store.c, tested on the host by scripts/check_fido_log.sh;
 * this file gives it the settings store and calls it for the authenticator
 * (hidhop_fido_log_*, on the FIDO worker), the phone (BLE thread) and the
 * serial console. Every call holds fido_log_lock. If the store cannot be
 * read at power-up, every request that needs the log fails: nothing is
 * signed or stored without its record. */
#define FIDO_LOG_ACT_LEN 38     /* LOG_ACT_LEN of fido/ffi */
#define FIDO_LOG_REQUEST_LEN 38 /* LOG_REQUEST_LEN of fido/ffi */
/* No open burst until fls_init has read one. */
static struct fls log_store = { .open = 0xFF };
static bool log_ready; /* under fido_log_lock */
static uint32_t log_pushed_next; /* records numbered below this were announced */
static fido2_log_listener_t log_listener;
static fido2_log_event_listener_t log_event_listener;
static void time_anchor_load(void);
K_MUTEX_DEFINE(fido_log_lock);

struct log_load_ctx { void *buf; size_t cap; int result; };

static int log_load_cb(const char *key, size_t len, settings_read_cb read_cb,
                       void *cb_arg, void *param)
{
    struct log_load_ctx *ctx = param;
    if (key && key[0]) { return 0; } /* a deeper key, not this one */
    size_t n = MIN(len, ctx->cap);
    if (n > 0) {
        ssize_t got = read_cb(cb_arg, ctx->buf, n);
        if (got != (ssize_t)n) {
            ctx->result = got < 0 ? (int)got : -EIO;
            return 1;
        }
    }
    ctx->result = (int)len;
    return 1;
}

static int log_io_save(void *ctx, const char *name, const void *data, size_t len)
{
    ARG_UNUSED(ctx);
    return settings_save_one(name, data, len);
}

static int log_io_load(void *ctx, const char *name, void *buf, size_t cap)
{
    ARG_UNUSED(ctx);
    struct log_load_ctx c = { .buf = buf, .cap = cap, .result = 0 };
    int err = settings_load_subtree_direct(name, log_load_cb, &c);
    return err ? err : c.result;
}

static int log_io_del(void *ctx, const char *name)
{
    ARG_UNUSED(ctx);
    return settings_delete(name);
}

/* Today's phone protocol announces new records only; an update in place
 * (a result, a count) is not pushed to it (section 4). */
static void log_io_event(void *ctx, enum fls_event what, uint32_t id)
{
    ARG_UNUSED(ctx);
    if (log_event_listener) { log_event_listener((uint8_t)what, id); }
    if (what == FLS_EV_RECORD && id >= log_pushed_next) {
        log_pushed_next = id + 1U;
        if (log_listener) { log_listener(); }
    }
}

static int log_io_random(void *ctx, uint8_t *out, size_t len)
{
    ARG_UNUSED(ctx);
    return sys_csrand_get(out, len);
}

static const struct fls_io log_io = {
    .save = log_io_save, .load = log_io_load, .del = log_io_del, .event = log_io_event,
    .random = log_io_random,
};

/* Reads the log's state; writes nothing, except the log's identity the
 * first time (the boot number goes to flash with the first write of this
 * power-up). Call after settings_subsys_init(). */
static void log_init(void)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int err = fls_init(&log_store, &log_io);
    log_ready = err == 0;
    struct fls_stats st;
    fls_stats(&log_store, &st);
    log_pushed_next = st.next_seq;
    k_mutex_unlock(&fido_log_lock);
    if (err) { LOG_ERR("FIDO: sign-in log unreadable (%d); requests that need it fail", err); }
    time_anchor_load();
}

static void log_act_of(const uint8_t *w, struct fls_act *a)
{
    a->op = w[0];
    a->result = w[1];
    a->slot = w[2];
    a->flags = w[3];
    a->auth = w[4];
    a->signed_bits = w[5];
    memcpy(a->site, &w[6], sizeof(a->site));
}

int hidhop_fido_log_act(const uint8_t *act, size_t len, bool session, uint32_t now, uint32_t *seq)
{
    if (!act || len != FIDO_LOG_ACT_LEN || !seq) { return -EINVAL; }
    struct fls_act a;
    log_act_of(act, &a);
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int rc = -EIO;
    if (log_ready) {
        rc = session ? fls_session_open(&log_store, &a, now, seq)
                     : fls_act(&log_store, &a, now, seq);
    }
    k_mutex_unlock(&fido_log_lock);
    if (rc < 0) { LOG_WRN("FIDO: sign-in log write failed (%d); request refused", rc); }
    return rc;
}

int hidhop_fido_log_session_sign(uint32_t now)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int rc = log_ready ? fls_session_sign(&log_store, now) : -EIO;
    k_mutex_unlock(&fido_log_lock);
    return rc;
}

void hidhop_fido_log_session_close(uint8_t state, uint32_t now)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    if (log_ready) { (void)fls_session_close(&log_store, state, now); }
    k_mutex_unlock(&fido_log_lock);
}

int hidhop_fido_log_more(uint32_t seq, uint32_t now)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int rc = log_ready ? fls_more(&log_store, seq, now) : -EIO;
    k_mutex_unlock(&fido_log_lock);
    return rc;
}

void hidhop_fido_log_set_result(uint32_t seq, uint8_t result, uint32_t now)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    if (log_ready) { (void)fls_set_result(&log_store, seq, result, now); }
    k_mutex_unlock(&fido_log_lock);
}

int hidhop_fido_log_request(const uint8_t *request, size_t len, uint32_t now, uint32_t *wait_ms)
{
    if (!request || len != FIDO_LOG_REQUEST_LEN || !wait_ms) { return -EINVAL; }
    struct fls_req r = {
        .kind = request[0],
        .result = request[1],
        .has_site = request[2] != 0,
        .token = request[3] != 0,
        .signed_bits = request[4],
        .ended = request[5] != 0,
    };
    memcpy(r.site, &request[6], sizeof(r.site));
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int rc = log_ready ? fls_request(&log_store, &r, now, wait_ms) : -EIO;
    k_mutex_unlock(&fido_log_lock);
    return rc;
}

int hidhop_fido_log_outcome(uint8_t kind, uint8_t result, uint32_t now)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int rc = log_ready ? fls_outcome(&log_store, kind, result, now) : -EIO;
    k_mutex_unlock(&fido_log_lock);
    if (rc < 0) { LOG_WRN("FIDO: sign-in log write failed (%d); request refused", rc); }
    return rc;
}

/* Wall-clock anchors. The dongle has no RTC, so a connected phone writes its
 * clock in; each anchor pins (boot, uptime_ms) to a Unix time. Because every
 * log record carries (boot, uptime_ms), one anchor anywhere in a power session
 * dates every record of that session, including those signed before the phone
 * arrived. The newest anchor per boot is kept for the last FIDO_TIME_ANCHORS
 * boots, newest first, in one settings blob so any phone can date the log. */
#define FIDO_TIME_ANCHORS 16
#define FIDO_TIME_PERSIST_MS (10U * 60U * 1000U) /* re-persist a boot's anchor at most every 10 min */
#define FIDO_TIME_MIN_UNIX 1704067200U            /* 2024-01-01: rejects an unset phone clock */

struct fido_time_anchor {
    uint16_t boot;
    uint32_t uptime_ms;
    uint32_t unix_s;
    uint16_t unix_ms;
} __packed;
static struct fido_time_anchor time_anchors[FIDO_TIME_ANCHORS];
static uint8_t time_anchor_count;
static uint32_t time_persisted_uptime;
static bool time_persisted_this_boot;

static int time_anchor_read_cb(const char *key, size_t len, settings_read_cb read_cb,
                               void *cb_arg, void *param)
{
    ARG_UNUSED(param);
    if (key && key[0]) { return 0; }
    if (len % sizeof(struct fido_time_anchor) == 0 && len <= sizeof(time_anchors) &&
        read_cb(cb_arg, time_anchors, len) == (ssize_t)len) {
        time_anchor_count = (uint8_t)(len / sizeof(struct fido_time_anchor));
    }
    return 1;
}

static void time_anchor_load(void)
{
    time_anchor_count = 0;
    settings_load_subtree_direct("fido/tanch", time_anchor_read_cb, NULL);
}

bool fido2_usb_time_sync(uint32_t unix_s, uint16_t unix_ms,
                         uint16_t *boot, uint32_t *uptime_ms, uint8_t *anchors)
{
    uint32_t now = k_uptime_get_32();
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    if (!log_ready) {
        /* This power-up's boot number is not known yet. */
        k_mutex_unlock(&fido_log_lock);
        return false;
    }
    uint16_t boot_now = fls_boot(&log_store);
    if (unix_s >= FIDO_TIME_MIN_UNIX && unix_ms < 1000) {
        struct fido_time_anchor a = {
            .boot = boot_now, .uptime_ms = now, .unix_s = unix_s, .unix_ms = unix_ms,
        };
        bool same_boot = time_anchor_count > 0 && time_anchors[0].boot == a.boot;
        if (!same_boot) {
            uint8_t keep = MIN(time_anchor_count, FIDO_TIME_ANCHORS - 1);
            memmove(&time_anchors[1], &time_anchors[0], keep * sizeof(a));
            time_anchor_count = keep + 1;
        }
        time_anchors[0] = a;
        /* Flash wear: the first anchor of a boot is written at once, later
         * refreshes (which only trim clock drift) at most every 10 minutes. */
        if (!time_persisted_this_boot || now - time_persisted_uptime >= FIDO_TIME_PERSIST_MS) {
            /* An anchor names this power-up's boot number, so that number
             * goes to flash first: a power-up that never got there would
             * hand the same number to the next one. */
            if (log_ready && fls_ensure_boot(&log_store) == 0 &&
                !settings_save_one("fido/tanch", time_anchors, time_anchor_count * sizeof(a))) {
                time_persisted_this_boot = true;
                time_persisted_uptime = now;
            }
        }
    }
    if (boot) { *boot = boot_now; }
    if (anchors) { *anchors = time_anchor_count; }
    k_mutex_unlock(&fido_log_lock);
    if (uptime_ms) { *uptime_ms = now; }
    return true;
}

bool fido2_usb_time_anchor(unsigned index, uint8_t *out)
{
    bool ok = false;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    if (log_ready && index < time_anchor_count) {
        const struct fido_time_anchor *a = &time_anchors[index];
        sys_put_le16(a->boot, &out[0]);
        sys_put_le32(a->uptime_ms, &out[2]);
        sys_put_le32(a->unix_s, &out[6]);
        sys_put_le16(a->unix_ms, &out[10]);
        ok = true;
    }
    k_mutex_unlock(&fido_log_lock);
    return ok;
}

void fido2_usb_set_log_listener(fido2_log_listener_t listener)
{
    log_listener = listener;
}

BUILD_ASSERT(FIDO2_LOG_EV_RECORD == FLS_EV_RECORD && FIDO2_LOG_EV_BURST_BEGIN == FLS_EV_BURST_BEGIN &&
             FIDO2_LOG_EV_BURST == FLS_EV_BURST && FIDO2_LOG_EV_SITES == FLS_EV_SITES);
BUILD_ASSERT(FIDO2_LOG_BURST_LEN == FLS_BURST_LEN && FIDO2_LOG_BURSTS == FLS_BURST_SLOTS &&
             FIDO2_LOG_SITE_LEN == FLS_SITE_LEN && FIDO2_LOG_SITES == FLS_SITES &&
             FIDO2_LOG_RECORD_MAX == FLS_REC_LEN);

void fido2_usb_set_log_event_listener(fido2_log_event_listener_t listener)
{
    log_event_listener = listener;
}

bool fido2_usb_log_ready(void)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ready = log_ready;
    k_mutex_unlock(&fido_log_lock);
    return ready;
}

void fido2_usb_log_flush(void)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int err = log_ready ? fls_flush(&log_store, k_uptime_get_32()) : 0;
    k_mutex_unlock(&fido_log_lock);
    if (err) { LOG_WRN("FIDO: sign-in log flush failed (%d)", err); }
}

bool fido2_usb_log_stats_full(struct fido2_log_stats *out)
{
    struct fls_stats st;
    uint32_t from[FLS_EPOCHS], to[FLS_EPOCHS];
    uint8_t merged = 0;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ready = log_ready;
    fls_stats(&log_store, &st);
    unsigned epochs = fls_epochs(&log_store, from, to, &merged);
    k_mutex_unlock(&fido_log_lock);
    if (!ready) { return false; }
    out->next_seq = st.next_seq;
    out->boot = st.boot;
    out->count = st.count;
    out->update = st.update;
    out->requests_total = st.requests_total;
    out->silent_total = st.silent_total;
    out->bursts_total = st.bursts_total;
    out->open_burst = st.open_burst;
    /* Every stretch found, merged ones included, so the count rises with
     * each new one even after the four kept ranges are full. */
    unsigned seen = epochs + merged;
    out->epochs = (uint8_t)(seen > UINT8_MAX ? UINT8_MAX : seen);
    memcpy(out->log_id, st.log_id, sizeof(out->log_id));
    return true;
}

/* The ring holds consecutive numbers, the oldest at index 0. */
static bool log_read_seq_locked(uint32_t seq, uint8_t *rec, size_t *len)
{
    if (!log_ready) { return false; }
    struct fls_stats st;
    fls_stats(&log_store, &st);
    uint32_t oldest = st.next_seq - st.count;
    if (seq - oldest >= st.count) { return false; } /* also below the oldest */
    /* The ring is expected to be consecutive; the record's own number
     * decides. */
    return fls_read(&log_store, seq - oldest, rec, len) &&
           sys_get_le32(&rec[FLS_R_SEQ]) == seq;
}

bool fido2_usb_log_read_seq(uint32_t seq, uint8_t *rec, size_t *len)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ok = log_read_seq_locked(seq, rec, len);
    k_mutex_unlock(&fido_log_lock);
    return ok;
}

/* One record per lock, so a FIDO request never waits on a whole scan. */
unsigned fido2_usb_log_updated_since(uint32_t since, uint32_t from_seq, uint32_t *seqs,
                                     unsigned cap, uint32_t *next_from)
{
    unsigned found = 0;
    *next_from = UINT32_MAX;
    struct fls_stats st;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ready = log_ready;
    fls_stats(&log_store, &st);
    k_mutex_unlock(&fido_log_lock);
    if (!ready) { return 0; }
    uint32_t oldest = st.next_seq - st.count;
    if (from_seq >= st.next_seq) { return 0; } /* past the newest: nothing left */
    for (uint32_t seq = MAX(from_seq, oldest); seq != st.next_seq; seq++) {
        if (found == cap) {
            *next_from = seq;
            break;
        }
        uint8_t rec[FLS_REC_LEN];
        size_t len = 0;
        k_mutex_lock(&fido_log_lock, K_FOREVER);
        bool ok = log_read_seq_locked(seq, rec, &len);
        k_mutex_unlock(&fido_log_lock);
        if (ok && len == FLS_REC_LEN && sys_get_le32(&rec[FLS_R_UPDATE]) > since) {
            seqs[found++] = seq;
        }
    }
    return found;
}

bool fido2_usb_log_burst_read(unsigned index, uint8_t *rec)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ok = log_ready && fls_burst_read(&log_store, index, rec);
    k_mutex_unlock(&fido_log_lock);
    return ok;
}

bool fido2_usb_log_site_read(unsigned index, unsigned entry, uint8_t *site, uint8_t *entries)
{
    static uint8_t sites[FLS_SITES_LEN]; /* under fido_log_lock */
    *entries = 0;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ok = log_ready && fls_sites_read(&log_store, index, sites, entries);
    if (ok && entry < *entries) {
        memcpy(site, &sites[entry * FLS_SITE_LEN], FLS_SITE_LEN);
    }
    k_mutex_unlock(&fido_log_lock);
    return ok && entry < *entries;
}

/* The first FIDO2_LOG_RECORD_LEN bytes of the newest record, for the push
 * to a subscribed phone (today's push carries exactly that many). */
bool fido2_usb_log_latest(uint8_t *rec)
{
    uint8_t full[FIDO2_LOG_RECORD_MAX];
    size_t len = 0;
    struct fls_stats st;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    fls_stats(&log_store, &st);
    bool ok = log_ready && st.count > 0 && fls_read(&log_store, st.count - 1U, full, &len);
    k_mutex_unlock(&fido_log_lock);
    if (ok) { memcpy(rec, full, FIDO2_LOG_RECORD_LEN); }
    return ok;
}

/* Ring statistics (any pointer may be NULL). Available to BLE and serial. */
bool fido2_usb_log_stats(uint32_t *next_seq, uint16_t *boot, uint16_t *count)
{
    struct fls_stats st;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ready = log_ready;
    fls_stats(&log_store, &st);
    k_mutex_unlock(&fido_log_lock);
    if (!ready) { return false; }
    if (next_seq) { *next_seq = st.next_seq; }
    if (boot) { *boot = st.boot; }
    if (count) { *count = st.count; }
    return true;
}

/* The record at `index` counting from the oldest (0 = oldest), into a
 * FIDO2_LOG_RECORD_MAX buffer; *len is 60, or 47 for a record written by
 * older firmware. False if there is none. BLE and serial. */
bool fido2_usb_log_read(unsigned index, uint8_t *rec, size_t *len)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    bool ok = log_ready && fls_read(&log_store, index, rec, len);
    k_mutex_unlock(&fido_log_lock);
    return ok;
}

#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
/* Dev-serial dump: every record, oldest first, then every burst. `emit`
 * receives the inner JSON fields of one line. */
void fido2_usb_log_dump(fido2_log_emit_t emit)
{
    if (!emit) { return; }
    char data[224];
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    struct fls_stats st;
    fls_stats(&log_store, &st);
    if (!log_ready) { st.count = 0; }
    for (unsigned i = 0; i < st.count; i++) {
        uint8_t rec[FIDO2_LOG_RECORD_MAX];
        size_t len = 0;
        if (!fls_read(&log_store, i, rec, &len)) { continue; }
        char rp8[17];
        for (int j = 0; j < 8; j++) { snprintk(rp8 + j * 2, 3, "%02x", rec[FLS_R_SITE + j]); }
        int n = snprintk(data, sizeof(data),
                         "\"v\":%u,\"seq\":%u,\"boot\":%u,\"uptime_ms\":%u,\"op\":%u,"
                         "\"result\":%u,\"slot\":%u,\"flags\":%u,\"rp8\":\"%s\"",
                         rec[FLS_R_VERSION], (unsigned)sys_get_le32(&rec[FLS_R_SEQ]),
                         (unsigned)sys_get_le16(&rec[FLS_R_BOOT]),
                         (unsigned)sys_get_le32(&rec[FLS_R_UPTIME]), rec[FLS_R_OP],
                         rec[FLS_R_RESULT], rec[FLS_R_SLOT], rec[FLS_R_FLAGS], rp8);
        if (len == FLS_REC_LEN && n > 0 && (size_t)n < sizeof(data)) {
            snprintk(data + n, sizeof(data) - (size_t)n,
                     ",\"update\":%u,\"auth\":%u,\"signed\":%u,\"session\":%u,"
                     "\"checks\":%u,\"silent\":%u,\"count\":%u",
                     (unsigned)sys_get_le32(&rec[FLS_R_UPDATE]), rec[FLS_R_AUTH],
                     rec[FLS_R_SIGNED], rec[FLS_R_SESSION], rec[FLS_R_CHECKS],
                     rec[FLS_R_SILENT], (unsigned)sys_get_le32(&rec[FLS_R_COUNT]));
        }
        emit(data);
    }
    for (unsigned i = 0; log_ready && i < FLS_BURST_SLOTS; i++) {
        uint8_t b[FLS_BURST_LEN];
        if (!fls_burst_read(&log_store, i, b)) { continue; }
        snprintk(data, sizeof(data),
                 "\"burst\":%u,\"after_seq\":%u,\"answered\":%u,\"refused\":%u,"
                 "\"pin_requests\":%u,\"steps\":[%u,%u],\"power_cycles\":%u,"
                 "\"ops\":%u,\"result\":%u,\"closed\":%u,\"sites\":%u",
                 i, (unsigned)sys_get_le32(&b[FLS_B_AFTER_SEQ]),
                 (unsigned)sys_get_le32(&b[FLS_B_ANSWERED]),
                 (unsigned)sys_get_le16(&b[FLS_B_REFUSED]),
                 (unsigned)sys_get_le16(&b[FLS_B_PIN_REQS]), b[FLS_B_STEP_SILENT],
                 b[FLS_B_STEP_PIN], (unsigned)sys_get_le16(&b[FLS_B_POWER_CYCLES]),
                 (unsigned)sys_get_le16(&b[FLS_B_OPS]), b[FLS_B_RESULT], b[FLS_B_CLOSED],
                 b[FLS_B_SITES]);
        emit(data);
    }
    k_mutex_unlock(&fido_log_lock);
}

/* Empties the ring and the bursts. The sequence, the update counter and the
 * totals are kept, so a phone can still tell a clear from records lost. */
void fido2_usb_log_clear(void)
{
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int err = log_ready ? fls_clear(&log_store) : -EIO;
    k_mutex_unlock(&fido_log_lock);
    if (err) { LOG_WRN("FIDO: sign-in log clear failed (%d)", err); }
}
#endif /* CONFIG_HIDHOP_FIDO2_DEV_TOUCH */

/* User presence: the board button, sampled by the worker every loop
 * (<= 20 ms). Reading the pin directly keeps the FIDO path independent of
 * other button consumers. The Raytac dongle's button is on P1.06 (alias
 * sw1 here); boards with a single button use sw0. Only presses seen while
 * a request is already waiting count (see worker()). */
#if DT_NODE_EXISTS(DT_ALIAS(sw1))
#define FIDO_BUTTON_NODE DT_ALIAS(sw1)
#elif DT_NODE_EXISTS(DT_ALIAS(sw0))
#define FIDO_BUTTON_NODE DT_ALIAS(sw0)
#endif
#ifdef FIDO_BUTTON_NODE
static const struct gpio_dt_spec fido_button = GPIO_DT_SPEC_GET(FIDO_BUTTON_NODE, gpios);
#endif
/* The button's debounced level: what every press decision here sees. */
static bool button_was_down;
#ifdef FIDO_BUTTON_NODE
static struct fs_debounce button_debounce;
#endif
static atomic_t press_count;

static void sample_button(void)
{
#ifdef FIDO_BUTTON_NODE
    /* Debounced, so a contact that bounces as it opens gives no second
     * down edge: a press used up in a dwell stays used up. */
    bool down = fs_debounce(&button_debounce, gpio_pin_get_dt(&fido_button) > 0,
                            k_uptime_get_32());
    if (down && !button_was_down) {
        atomic_inc(&press_count);
        atomic_set(&touch_pending, 1);
        /* A press no FIDO request waits for ends a continuous-signing
         * session, also while a key slot op waits: the person may be
         * pressing to stop the signing, and applying a change closes the
         * session anyway. */
        if (!hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv() && !phone_parked) {
            hidhop_fido_session_button(k_uptime_get_32());
        }
    }
    button_was_down = down;
#endif
}

uint32_t fido2_usb_press_count(void) { return (uint32_t)atomic_get(&press_count); }

bool fido2_usb_waiting_for_touch(void) { return atomic_get(&waiting_for_touch); }
bool fido2_usb_touch_for_host(void) { return atomic_get(&touch_for_host); }
bool fido2_usb_touch_for_phone(void) { return atomic_get(&touch_for_phone); }
bool fido2_usb_touch_for_erase(void) { return atomic_get(&touch_for_erase); }
bool fido2_usb_slot_wait_recent(void) { return fido_slots_pairing_blocked(); }
bool fido2_usb_slot_counts_held(void) { return fido_slots_counts_held(); }

/* A key slot op's wait is the phone's: it takes the phone's look, and an
 * erase its own (docs/STATUS-LIGHT.md). Any wait keeps the pairing hold
 * from taking the press (main.c), which matters for an erase's 3 s hold. */
static void set_touch_wanted(bool host)
{
    atomic_set(&touch_for_host, host);
    atomic_set(&touch_for_phone, (phone_parked || slot_wait) && !host);
    atomic_set(&touch_for_erase, slot_wait && slot_wait_erase && !host);
    atomic_set(&waiting_for_touch, host || phone_parked || slot_wait);
}
#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
void fido2_usb_dev_touch(void) { atomic_set(&touch_pending, 1); }
#endif

static void received(const uint8_t *bytes, size_t length)
{
    if (!atomic_get(&configured) || length != REPORT_SIZE) { return; }
    if (k_msgq_put(&rx, bytes, K_NO_WAIT)) { atomic_set(&reset_pending, 1); }
}
static void out_ready(const struct device *dev)
{
    uint8_t report[REPORT_SIZE]; uint32_t count = 0;
    if (!hid_int_ep_read(dev, report, sizeof(report), &count)) { received(report, count); }
}
static int set_report(const struct device *dev, struct usb_setup_packet *setup,
                      int32_t *length, uint8_t **bytes)
{
    ARG_UNUSED(dev);
    if (setup->wValue != 0x0200 || *length != REPORT_SIZE || !*bytes) { return -EINVAL; }
    received(*bytes, *length); return 0;
}
static void in_ready(const struct device *dev) { ARG_UNUSED(dev); k_sem_give(&tx_ready); }
static const struct hid_ops operations = {
    .int_out_ready = out_ready, .int_in_ready = in_ready, .set_report = set_report,
};

void fido2_usb_status(enum usb_dc_status_code status, const uint8_t *param)
{
    ARG_UNUSED(param);
    if (status == USB_DC_CONFIGURED) {
        k_sem_give(&tx_ready);
        atomic_set(&reset_pending, 1); atomic_set(&configured, 1);
    } else if (status == USB_DC_RESET || status == USB_DC_DISCONNECTED || status == USB_DC_ERROR) {
        atomic_clear(&configured); atomic_set(&reset_pending, 1);
    }
    /* With power kept (a host restart, a powered hub, a KVM switch, a
     * sleeping host), the next to talk to the stick may be someone else: the
     * signing session ends (see fido2_usb_session_end). A fast user switch
     * on the host changes none of these, and the first user's program may
     * keep the port open; the session's handle is what keeps anyone else
     * from using it. */
    if (status == USB_DC_RESET || status == USB_DC_DISCONNECTED || status == USB_DC_SUSPEND) {
        fido2_usb_session_end();
    }
}
static bool transmit(size_t count)
{
    if (count > MAX_REPORTS) { k_panic(); }
    for (size_t i = 0; i < count; i++) {
        if (!atomic_get(&configured) || atomic_get(&reset_pending) ||
            k_sem_take(&tx_ready, K_MSEC(250))) { return false; }
        if (!atomic_get(&configured) || atomic_get(&reset_pending)) {
            k_sem_give(&tx_ready); return false;
        }
        memcpy(tx_report, output + i * REPORT_SIZE, REPORT_SIZE);
        if (hid_int_ep_write(hid, tx_report, REPORT_SIZE, NULL)) {
            k_sem_give(&tx_ready); return false;
        }
    }
    return true;
}
/* One phone CTAP request at a time (PIN management over Bluetooth). The BLE
 * thread hands it over here; the FIDO worker, which alone may touch the
 * authenticator, runs it and passes the response to the listener. The slot
 * stays busy until the listener's owner calls fido2_usb_phone_done(). */
static uint8_t phone_req[FIDO2_PHONE_MAX_REQUEST];
static size_t phone_req_len;
static uint8_t phone_resp[FIDO2_PHONE_MAX_RESPONSE];
static atomic_t phone_state; /* 0 idle, 1 request queued, 2 response out */
static fido2_phone_listener_t phone_listener;
static fido2_phone_press_listener_t phone_press_listener;
/* Setting or changing the PIN from the phone waits for a press on the stick
 * (the phone's unlocked session alone is not an act). The request stays in
 * phone_req meanwhile; worker only. */
#define PHONE_NEED_TOUCH 0x2f           /* the authenticator's NEED_TOUCH */
#define PHONE_USER_ACTION_TIMEOUT 0x2f  /* CTAP2_ERR_USER_ACTION_TIMEOUT */
#define PHONE_USER_ACTION_PENDING 0x23  /* CTAP2_ERR_USER_ACTION_PENDING */
#define PHONE_TOUCH_TIMEOUT_MS 30000U
static uint32_t phone_parked_ms;

void fido2_usb_set_phone_listener(fido2_phone_listener_t listener) { phone_listener = listener; }
void fido2_usb_set_phone_press_listener(fido2_phone_press_listener_t listener)
{
    phone_press_listener = listener;
}

bool fido2_usb_phone_request(const uint8_t *req, size_t len)
{
    if (!req || len == 0 || len > sizeof(phone_req) || !phone_listener) { return false; }
    if (!atomic_cas(&phone_state, 0, 3)) { return false; } /* 3: being filled */
    memcpy(phone_req, req, len);
    phone_req_len = len;
    atomic_set(&phone_state, 1);
    return true;
}

void fido2_usb_phone_done(void) { atomic_set(&phone_state, 0); }

/* Continuous-signing session messages (prototype transport: USB serial).
 * Same one-slot hand-off as the phone path: the requester queues, the FIDO
 * worker runs it, the listener gets the response on the worker thread. */
static uint8_t sess_req[FIDO2_SESSION_MAX_REQUEST];
static size_t sess_req_len;
static uint8_t sess_resp[256];
static atomic_t sess_state; /* 0 idle, 3 filling, 1 queued, 2 response out */
static fido2_session_listener_t sess_listener;
static atomic_t sess_live;  /* mirror of "a session is open", for the LED */
static uint32_t sess_last_activity; /* uptime of the last session message */
/* Set from the serial and USB contexts when the session's transport went
 * away; the worker, which alone may call into the authenticator, ends the
 * session before it serves another session message. */
static atomic_t sess_end_pending;
/* A reply belongs to whoever held the port when its request was queued. The
 * port can change hands while the worker is inside a signature (up to about
 * 170 ms with an empty pool), and the reply would then go to the next
 * holder. So every transport end counts here (sess_ends, bumped in
 * fido2_usb_session_end, which every end calls), the count is noted when a
 * request is queued (sess_req_ends, written before the slot is marked
 * queued), and a reply is dropped, not sent, if the count has moved since.
 * Each value is one atomic word and only equality is compared, so a
 * wrap-around is harmless. */
static atomic_t sess_ends;
static atomic_t sess_req_ends;

void fido2_usb_set_session_listener(fido2_session_listener_t listener) { sess_listener = listener; }
bool fido2_usb_session_active(void) { return atomic_get(&sess_live) != 0; }

bool fido2_usb_session_request(const uint8_t *req, size_t len)
{
    if (!req || len == 0 || len > sizeof(sess_req) || !sess_listener) { return false; }
    if (!atomic_cas(&sess_state, 0, 3)) { return false; }
    memcpy(sess_req, req, len);
    sess_req_len = len;
    atomic_set(&sess_req_ends, atomic_get(&sess_ends));
    atomic_set(&sess_state, 1);
    return true;
}

void fido2_usb_session_done(void) { atomic_set(&sess_state, 0); }

void fido2_usb_session_end(void)
{
    atomic_inc(&sess_ends);
    atomic_set(&sess_end_pending, 1);
}

bool fido2_usb_session_reply_current(void)
{
    return atomic_get(&sess_ends) == atomic_get(&sess_req_ends);
}

uint32_t fido2_usb_transport_ends(void) { return (uint32_t)atomic_get(&sess_ends); }

static void end_session_if_asked(void)
{
    if (atomic_cas(&sess_end_pending, 1, 0)) {
        hidhop_fido_session_disconnect(k_uptime_get_32());
    }
}

static void serve_session(void)
{
    end_session_if_asked();
    /* Close an expired session promptly (uptime is a wrapping u32). */
    hidhop_fido_session_tick(k_uptime_get_32());
    atomic_set(&sess_live, hidhop_fido_session_active(k_uptime_get_32()));
    if (atomic_get(&sess_state) != 1) { return; }
    /* Again, now that a message is queued: the serial side asks for the end
     * before it queues anything that came after the drop, so this sees it. */
    end_session_if_asked();
    sess_last_activity = k_uptime_get_32();
    size_t n = hidhop_fido_session(sess_req, sess_req_len, k_uptime_get_32(),
                                   sess_resp, sizeof(sess_resp));
    memset(sess_req, 0, sizeof(sess_req));
    atomic_set(&sess_state, 2);
    /* The serial side checks again just before it sends (see sess_ends). */
    if (n == 0 || !sess_listener || !fido2_usb_session_reply_current()) {
        memset(sess_resp, 0, sizeof(sess_resp));
        atomic_set(&sess_state, 0);
        return;
    }
    sess_listener(sess_resp, n);
    /* The listener copied it; the reply may hold a session's handle. */
    memset(sess_resp, 0, sizeof(sess_resp));
}

/* Precompute one signature half for the signing session, only when the
 * worker is truly idle: no session traffic for 100 ms (so a burst of
 * requests isn't delayed by it), no USB report queued, nothing waiting for a
 * touch or verification, and no phone request in flight. One per loop. */
static void precompute_when_idle(void)
{
    uint32_t now = k_uptime_get_32();
    if (!atomic_get(&sess_live) || now - sess_last_activity < 100 ||
        atomic_get(&sess_state) != 0 || atomic_get(&phone_state) != 0 ||
        k_msgq_num_used_get(&rx) != 0 || hidhop_fido_waiting() || hidhop_fido_waiting_for_uv()) {
        return;
    }
    (void)hidhop_fido_session_precompute(now);
}

static void phone_answer(const uint8_t *resp, size_t n)
{
    memset(phone_req, 0, sizeof(phone_req)); /* held encrypted PIN material */
    phone_parked = false;
    atomic_set(&phone_state, 2);
    if (n == 0 || !phone_listener) { atomic_set(&phone_state, 0); return; }
    phone_listener(resp, n);
}

static void phone_answer_status(uint8_t status)
{
    memset(phone_resp, 0, sizeof(phone_resp));
    phone_resp[0] = status;
    phone_answer(phone_resp, 1);
}

/* The phone's request, and the press it may wait for. Only a press made
 * while it waits counts, and only when no USB request also waits for one:
 * a press that could belong to either is given to neither, and the phone
 * is told to try again. */
static void serve_phone(void)
{
    uint32_t now = k_uptime_get_32();
    if (phone_parked) {
        if (atomic_cas(&touch_pending, 1, 0)) {
            if (hidhop_fido_waiting()) {
                /* Either could own this press: it approves neither, and
                 * both end (the USB request as cancelled, counted). */
                phone_answer_status(PHONE_USER_ACTION_PENDING);
                if (!transmit(hidhop_fido_cancel(output))) { atomic_set(&reset_pending, 1); }
                return;
            }
            phone_answer(phone_resp, hidhop_fido_phone_ctap(phone_req, phone_req_len, now, true,
                                                            phone_resp, sizeof(phone_resp)));
        } else if (now - phone_parked_ms >= PHONE_TOUCH_TIMEOUT_MS) {
            phone_answer_status(PHONE_USER_ACTION_TIMEOUT);
        }
        return;
    }
    if (atomic_get(&phone_state) != 1) { return; }
    size_t n = hidhop_fido_phone_ctap(phone_req, phone_req_len, now, false,
                                      phone_resp, sizeof(phone_resp));
    if (n == 1 && phone_resp[0] == PHONE_NEED_TOUCH) {
        /* A computer's request, or a key slot change from WAIT_TOUCH to
         * APPLYING, already owns the press: refused before it waits, so it
         * never queues behind the change or takes its press. */
        if (hidhop_fido_waiting() || slot_change_live) {
            phone_answer_status(PHONE_USER_ACTION_PENDING);
            return;
        }
        /* Presses made before the request arrived do not count. */
        atomic_set(&touch_pending, 0);
        phone_parked = true;
        phone_parked_ms = now;
        if (phone_press_listener) { phone_press_listener(); }
        return;
    }
    phone_answer(phone_resp, n);
}

/* Key slots from the phone. The protocol's state machine is
 * src/fido_slots.c, its Bluetooth service src/fido_slots_gatt.c; this is
 * where it meets the button and the authenticator, on the one thread that
 * may touch either. Nothing here is reachable from the serial console or
 * the mesh. */

/* The last FIDO wait for a press (a computer's request or the phone's own)
 * ended at press_wait_ended_ms: for the quiet time after it, in which a
 * BEGIN is refused, so a sign-in's press cannot be taken for the op's.
 * Worker only. */
static bool press_wait_seen;
static bool press_wait_ended;
static uint32_t press_wait_ended_ms;

/* Called after each step that can start or end such a wait. A wait noticed
 * late makes the quiet time end later, never earlier. */
static void note_press_wait(void)
{
    uint32_t now = k_uptime_get_32();
    bool waiting = hidhop_fido_waiting() || phone_parked;

    if (press_wait_seen && !waiting) {
        press_wait_ended = true;
        press_wait_ended_ms = now;
    } else if (press_wait_ended && now - press_wait_ended_ms >= FS_QUIET_MS) {
        /* Long past: forgotten, so no wrapped clock can bring it back. */
        press_wait_ended = false;
    }
    press_wait_seen = waiting;
}

static bool button_down_now(void)
{
#ifdef FIDO_BUTTON_NODE
    return gpio_pin_get_dt(&fido_button) > 0;
#else
    return false;
#endif
}

/* The slots as the authenticator has them: occupied, active (255 if none)
 * and 1 if the key store failed. */
static void read_slots(uint8_t out[3])
{
    hidhop_fido_slot_state(out);
}

static void check_slot_record(void);

/* One turn of the key slot protocol. Runs right after sample_button() and
 * before the phone's request and USB, so a press made while an op waits is
 * the op's, or nobody's. */
static void serve_slots(void)
{
    struct fs_tick in = { 0 };
    struct fs_apply apply = { 0 };
    uint8_t slots_now[3];
    uint8_t op = 0U;
    uint8_t slot = 0U;

    read_slots(slots_now);
    if (slot_check_skipped && slots_now[2] == 0U) {
        /* The key store reads again (a reset in this power-up): the table
         * is final now, so the check skipped at power-up is made. */
        check_slot_record();
        read_slots(slots_now);
    }
    in.button = button_was_down;
    in.other_wait = hidhop_fido_waiting() || phone_parked;
    in.fido_busy = hidhop_fido_busy() || hidhop_fido_waiting() || hidhop_fido_waiting_for_uv();
    in.conflict = in.other_wait || in.fido_busy || atomic_get(&phone_state) != 0;
    in.wait_ended = press_wait_ended;
    in.wait_ended_at = press_wait_ended_ms;
    in.log_unchecked = slot_log_unchecked;
    in.occupied = slots_now[0];
    in.active = slots_now[1];
    in.storage_error = slots_now[2];

    struct fs *s = fido_slots_lock();
    if (fs_begin_pending(s, &op, &slot)) {
        /* Claim the press before deciding: from here on a press is the
         * op's (main.c's pairing hold leaves it alone), and the level read
         * after the claim makes a press already under way count as held,
         * so it cannot approve the op. */
        atomic_set(&waiting_for_touch, 1);
        in.button = button_was_down || button_down_now();
        in.begin_allowed = hidhop_fido_slot_allowed(op, slot);
    }
    fido_slots_owner_gates(s, &in.owner);
    in.now = k_uptime_get_32();
    unsigned todo = fs_worker(s, &in, &apply);
    fs_press_wanted(s, &slot_wait, &slot_wait_erase);
    slot_change_live = fs_change_live(s);
    fido_slots_note_pairing(in.now);
    fido_slots_unlock();

    if ((todo & FS_DO_DROP_PRESS) != 0U) {
        atomic_set(&touch_pending, 0);
    }
    if ((todo & FS_DO_END_OTHERS) != 0U) {
        /* A press while both waited approves neither, and both end. */
        if (phone_parked) {
            phone_answer_status(PHONE_USER_ACTION_PENDING);
        }
        if (hidhop_fido_waiting() && !transmit(hidhop_fido_cancel(output))) {
            atomic_set(&reset_pending, 1);
        }
    }
    if ((todo & FS_DO_BEGIN_DECIDED) != 0U) {
        fido_slots_begin_decided();
    }
    if ((todo & FS_DO_APPLY) != 0U) {
        /* The flash writes happen here, with the slots lock released: the
         * Bluetooth handlers meanwhile see APPLYING. */
        uint8_t result = hidhop_fido_slot_apply(
            apply.op, apply.slot, apply.has_contribution ? apply.contribution : NULL,
            phone_parked || atomic_get(&phone_state) != 0, k_uptime_get_32());
        read_slots(slots_now);
        s = fido_slots_lock();
        const uint32_t done_at = k_uptime_get_32();
        fs_applied(s, result, slots_now[0], slots_now[1], slots_now[2], done_at);
        slot_change_live = fs_change_live(s);
        fido_slots_note_pairing(done_at);
        fido_slots_unlock();
    }
    fs_zeroize(&apply, sizeof(apply));
}

/* At power-up, once the key slot table is final (after hidhop_fido_boot):
 * the newest key slot record a request wrote must agree with the table. A
 * "done" whose table is not the stick's (power was cut between the record
 * and the change) is rewritten as 0x7F; nothing is deleted on the strength
 * of it. If the log cannot be searched or the record rewritten, no key slot
 * change begins this power-up (the phone is told the storage failed); FIDO2
 * itself goes on, and the next power-up tries again. */
static void check_slot_record(void)
{
    uint8_t table[3];

    read_slots(table);
    slot_check_skipped = table[2] != 0U;
    if (slot_check_skipped) {
        /* The key store failed: a table that could not be read proves
         * nothing, and every BEGIN is refused for the failure anyway. The
         * check is made once the store reads again (serve_slots). */
        return;
    }
    uint32_t rewritten = UINT32_MAX;
    k_mutex_lock(&fido_log_lock, K_FOREVER);
    int err = log_ready ? fls_confirm_slot_record(&log_store, table[0], table[1],
                                                  k_uptime_get_32(), &rewritten)
                        : FLS_ERR_IO;
    k_mutex_unlock(&fido_log_lock);
    slot_log_unchecked = err != FLS_OK;
    if (err) {
        LOG_ERR("FIDO: key slot record check failed (%d); no slot change this power-up", err);
    } else if (rewritten != UINT32_MAX) {
        LOG_WRN("FIDO: key slot record %u did not take effect; marked so",
                (unsigned int)rewritten);
    }
}

/* Built-in user verification by a phone is not built (see main.c): nothing
 * here offers it to the authenticator or carries an answer, so it never
 * reports "uv" and no request waits for a phone's verification. */

static void worker(void *a, void *b, void *c)
{
    ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);
    uint8_t report[REPORT_SIZE];
    int err = settings_subsys_init();
    if (err) { LOG_ERR("FIDO: settings store unusable (%d)", err); }
    /* The log first: a cleanup at power-up is recorded before it deletes. */
    log_init();
    if (!hidhop_fido_boot(k_uptime_get_32())) {
        LOG_ERR("FIDO: key store unusable; FIDO2 makes and signs nothing until a reset");
    }
    check_slot_record();
    /* Before the loop, where the first BEGIN can be accepted. */
    fido_slots_seed();
#ifdef FIDO_BUTTON_NODE
    /* The DK button library configures this pin (input, pull-up, interrupt);
     * reconfiguring it here would disable that interrupt. Read only. */
    button_was_down = gpio_pin_get_dt(&fido_button) > 0;
    fs_debounce_init(&button_debounce, button_was_down, k_uptime_get_32());
#endif
    while (true) {
        if (atomic_cas(&reset_pending, 1, 0)) {
            hidhop_fido_reset(); k_msgq_purge(&rx);
            /* A protocol/queue reset must not release an in-flight DMA buffer.
             * Only USB completion or fresh bus configuration permits reuse. */
        }
        note_press_wait();
        int result = k_msgq_get(&rx, report, K_MSEC(20));
        sample_button();
        /* Key slots, the phone's request and the signing session do not need
         * USB: serve them before the USB checks. Slots first (see there). */
        serve_slots();
        serve_phone();
        note_press_wait();
        serve_session();
        if (!atomic_get(&configured) || atomic_get(&reset_pending)) {
            set_touch_wanted(false);
            continue;
        }
        if (!transmit(hidhop_fido_poll(k_uptime_get_32(), output))) {
            atomic_set(&reset_pending, 1); continue;
        }
        note_press_wait();
        /* Handle presses before the newly received report, so a press made
         * before a request arrived is discarded rather than applied to it. */
        if (atomic_cas(&touch_pending, 1, 0) && !transmit(hidhop_fido_touch(output))) {
            atomic_set(&reset_pending, 1); continue;
        }
        note_press_wait();
        if (!result && !transmit(hidhop_fido_receive(report, k_uptime_get_32(), output))) {
            atomic_set(&reset_pending, 1);
        }
        note_press_wait();
        precompute_when_idle();
        set_touch_wanted(hidhop_fido_waiting());
    }
}
int fido2_usb_init(void)
{
    hid = device_get_binding("HID_3");
    if (!hid || hidhop_fido_max_reports() != MAX_REPORTS) { return -ENODEV; }
    usb_hid_register_device(hid, descriptor, sizeof(descriptor), &operations);
    /* NCS 2.5's HID class has a global boot-protocol switch. FIDO must be
     * subclass 0/protocol 0; alter only this instance before usb_enable().
     * Keyboard/mouse descriptors and their boot protocol are preserved. */
    const struct usb_cfg_data *cfg = hid->config;
    struct usb_if_descriptor *interface = cfg->interface_descriptor;
    interface->bInterfaceSubClass = 0;
    interface->bInterfaceProtocol = 0;
    int err = usb_hid_init(hid);
    if (err) { return err; }
    k_thread_create(&worker_thread, worker_stack, K_THREAD_STACK_SIZEOF(worker_stack),
                    worker, NULL, NULL, NULL, K_PRIO_PREEMPT(8), 0, K_NO_WAIT);
    k_thread_name_set(&worker_thread, "fido");
    LOG_WRN("FIDO2 enabled: development key storage in internal flash");
    return 0;
}
