/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/* Exercise the actual C -> Rust static-library boundary, including guards. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern size_t hidhop_fido_receive(const uint8_t *, uint32_t, uint8_t *);
extern size_t hidhop_fido_poll(uint32_t, uint8_t *);
extern size_t hidhop_fido_touch(uint8_t *);
extern size_t hidhop_fido_cancel(uint8_t *);
extern size_t hidhop_fido_uv_result(bool, uint8_t *);
extern bool hidhop_fido_waiting(void);
extern bool hidhop_fido_waiting_for_uv(void);
extern bool hidhop_fido_busy(void);
extern size_t hidhop_fido_uv_prompt(uint8_t *, size_t);
extern void hidhop_fido_set_uv_available(bool);
extern void hidhop_fido_reset(void);
extern size_t hidhop_fido_max_reports(void);
extern size_t hidhop_fido_store_record_max(void);
extern bool hidhop_fido_boot(uint32_t);
extern bool hidhop_fido_storage_error(void);
extern bool hidhop_fido_slot_allowed(uint8_t, uint8_t);
extern uint8_t hidhop_fido_slot_apply(uint8_t, uint8_t, const uint8_t *, bool, uint32_t);
extern void hidhop_fido_slot_state(uint8_t *);

/* Host stand-in for the firmware CSPRNG; deterministic is fine for ABI tests. */
int hidhop_fido_random(uint8_t *out, size_t len)
{
    static uint8_t counter;
    for (size_t i = 0; i < len; i++) { out[i] = (uint8_t)(0xa5 ^ i ^ counter++); }
    return 0;
}

/* Host stand-in for the firmware key-value store. */
#define STORE_SLOTS 40
#define STORE_MAX 400
static struct { bool used; uint16_t key; size_t len; uint8_t data[STORE_MAX]; } store[STORE_SLOTS];
static int root_saves;

int hidhop_fido_store_read(uint16_t key, uint8_t *buf, size_t cap)
{
    for (size_t i = 0; i < STORE_SLOTS; i++) {
        if (store[i].used && store[i].key == key) {
            if (store[i].len > cap) { return -27; }
            memcpy(buf, store[i].data, store[i].len);
            return (int)store[i].len;
        }
    }
    return -2;
}
int hidhop_fido_store_write(uint16_t key, const uint8_t *data, size_t len)
{
    if (len > STORE_MAX) { return -27; }
    size_t free_slot = STORE_SLOTS;
    for (size_t i = 0; i < STORE_SLOTS; i++) {
        if (store[i].used && store[i].key == key) { free_slot = i; break; }
        if (!store[i].used && free_slot == STORE_SLOTS) { free_slot = i; }
    }
    if (free_slot == STORE_SLOTS) { return -28; }
    store[free_slot].used = true; store[free_slot].key = key; store[free_slot].len = len;
    memcpy(store[free_slot].data, data, len);
    return 0;
}
int hidhop_fido_store_erase(uint16_t key)
{
    for (size_t i = 0; i < STORE_SLOTS; i++) {
        if (store[i].used && store[i].key == key) { store[i].used = false; }
    }
    return 0;
}
/* Host stand-in for the build's model number (src/fido2_usb.c chooses it
 * from the build's options). */
static uint8_t model = 1;
uint8_t hidhop_fido_model(void) { return model; }
/* The "HID-HOP" AAGUID, CBOR-tagged as GetInfo carries it (key 3). */
static const uint8_t aaguid_hidhop[18] = {
    0x03, 0x50, 0x5a, 0xf7, 0xc7, 0x3c, 0x9a, 0xe0, 0x4a, 0xb3,
    0xa4, 0x5e, 0xfa, 0xb2, 0x12, 0x27, 0xba, 0x3b,
};
static const uint8_t aaguid_none[18] = {0x03, 0x50};

/* Host stand-ins for the slot table and the roots: root 0 only and no table,
 * as firmware before key slots left a stick. */
#define TABLE_LEN 9
static uint8_t table[TABLE_LEN];
static bool table_found;
static uint8_t roots[8][32];
static bool root_found[8];
static bool root_short; /* root reads return a value of the wrong length */
int hidhop_fido_slots_read(uint8_t *buf, size_t cap)
{
    if (!table_found) { return -2; }
    if (cap < TABLE_LEN) { return -28; }
    memcpy(buf, table, TABLE_LEN);
    return TABLE_LEN;
}
int hidhop_fido_slots_write(const uint8_t *data, size_t len)
{
    assert(len == TABLE_LEN);
    memcpy(table, data, len);
    table_found = true;
    return 0;
}
int hidhop_fido_root_read(uint8_t slot, uint8_t *out)
{
    assert(slot < 8);
    if (!root_found[slot]) { return -2; }
    if (root_short) { return 31; }
    memcpy(out, roots[slot], 32);
    return 32;
}
int hidhop_fido_save_root(uint8_t slot, const uint8_t *root)
{
    assert(slot < 8);
    memcpy(roots[slot], root, 32);
    root_found[slot] = true;
    root_saves++;
    return 0;
}
int hidhop_fido_root_erase(uint8_t slot)
{
    assert(slot < 8);
    root_found[slot] = false;
    return 0;
}

/* Host stand-ins for the firmware's sign-in log (src/fido_log_store.c is
 * tested on its own by scripts/check_fido_log.sh): keep the latest act and
 * request, and hold the next request once when asked to. */
#define LOG_ACT_LEN 38
#define LOG_REQUEST_LEN 38
static int log_acts, log_requests;
static uint32_t log_seq;
static uint8_t last_act[LOG_ACT_LEN], last_request[LOG_REQUEST_LEN];
static uint32_t log_wait_once; /* hold the next request this long (ms) */
int hidhop_fido_log_act(const uint8_t *act, size_t len, bool session, uint32_t at, uint32_t *seq)
{
    (void)session; (void)at;
    assert(len == LOG_ACT_LEN);
    memcpy(last_act, act, len);
    log_acts++;
    *seq = ++log_seq;
    return 0;
}
int hidhop_fido_log_session_sign(uint32_t at) { (void)at; return 0; }
void hidhop_fido_log_session_close(uint8_t state, uint32_t at) { (void)state; (void)at; }
int hidhop_fido_log_more(uint32_t seq, uint32_t at) { (void)seq; (void)at; return 0; }
void hidhop_fido_log_set_result(uint32_t seq, uint8_t result, uint32_t at)
{
    (void)seq; (void)result; (void)at;
}
int hidhop_fido_log_request(const uint8_t *request, size_t len, uint32_t at, uint32_t *wait_ms)
{
    (void)at;
    assert(len == LOG_REQUEST_LEN);
    memcpy(last_request, request, len);
    log_requests++;
    if (log_wait_once) {
        *wait_ms = log_wait_once;
        log_wait_once = 0;
        return 1;
    }
    return 0;
}
int hidhop_fido_log_outcome(uint8_t kind, uint8_t result, uint32_t at)
{
    (void)kind; (void)result; (void)at;
    return 0;
}

struct guarded_output { uint8_t before[16], bytes[18 * 64], after[16]; };
static struct guarded_output out;
static uint32_t now = 10;

static uint32_t allocate(void)
{
    uint8_t packet[64] = {255, 255, 255, 255, 0x86, 0, 8};
    memcpy(packet + 7, "ABI TEST", 8);
    assert(hidhop_fido_receive(packet, now++, out.bytes) == 1);
    assert(out.bytes[4] == 0x86 && out.bytes[6] == 17);
    assert(memcmp(out.bytes + 7, "ABI TEST", 8) == 0);
    uint32_t cid; memcpy(&cid, out.bytes + 15, 4);
    return cid;
}

/* Sends one CBOR request; returns the number of response reports. */
static size_t send_cbor(uint32_t cid, const uint8_t *data, size_t len)
{
    uint8_t packet[64] = {0};
    memcpy(packet, &cid, 4);
    packet[4] = 0x90; packet[5] = (uint8_t)(len >> 8); packet[6] = (uint8_t)len;
    size_t first = len < 57 ? len : 57;
    memcpy(packet + 7, data, first);
    size_t count = hidhop_fido_receive(packet, now++, out.bytes);
    for (size_t offset = first, seq = 0; offset < len; seq++) {
        memset(packet, 0, sizeof(packet)); memcpy(packet, &cid, 4);
        packet[4] = (uint8_t)seq;
        size_t chunk = len - offset < 59 ? len - offset : 59;
        memcpy(packet + 5, data + offset, chunk); offset += chunk;
        count = hidhop_fido_receive(packet, now++, out.bytes);
    }
    return count;
}

/* Reassembles a response in out.bytes; returns its payload length. */
static size_t payload(size_t reports, uint8_t command, uint8_t *dest)
{
    assert(reports >= 1 && out.bytes[4] == command);
    size_t len = ((size_t)out.bytes[5] << 8) | out.bytes[6];
    size_t copied = len < 57 ? len : 57;
    memcpy(dest, out.bytes + 7, copied);
    for (size_t i = 1; i < reports; i++) {
        size_t chunk = len - copied < 59 ? len - copied : 59;
        memcpy(dest + copied, out.bytes + i * 64 + 5, chunk); copied += chunk;
    }
    assert(copied == len);
    return len;
}

static bool contains(const uint8_t *data, size_t len, const uint8_t *needle, size_t n)
{
    for (size_t i = 0; i + n <= len; i++) { if (!memcmp(data + i, needle, n)) { return true; } }
    return false;
}

static void transport_guards(void)
{
    memset(&out, 0xa5, sizeof(out));
    assert(hidhop_fido_max_reports() == 18);
    hidhop_fido_reset();
    uint32_t cid = allocate();
    uint8_t packet[64];
    uint8_t expected[1024];
    for (size_t i = 0; i < sizeof(expected); i++) { expected[i] = (uint8_t)i; }
    memset(packet, 0, sizeof(packet)); memcpy(packet, &cid, 4);
    packet[4] = 0x81; packet[5] = 4;
    memcpy(packet + 7, expected, 57);
    assert(hidhop_fido_receive(packet, 1, out.bytes) == 0);
    size_t offset = 57, count = 0;
    for (uint8_t seq = 0; offset < sizeof(expected); seq++) {
        memset(packet, 0, sizeof(packet)); memcpy(packet, &cid, 4);
        packet[4] = seq;
        size_t remaining = sizeof(expected) - offset;
        size_t length = remaining < 59 ? remaining : 59;
        memcpy(packet + 5, expected + offset, length); offset += length;
        count = hidhop_fido_receive(packet, 2 + seq, out.bytes);
        assert(count == (offset == sizeof(expected) ? 18 : 0));
    }
    offset = 0;
    for (size_t i = 0; i < count; i++) {
        uint8_t *report = out.bytes + i * 64;
        assert(memcmp(report, &cid, 4) == 0);
        size_t header = i ? 5 : 7;
        size_t length = sizeof(expected) - offset;
        if (length > 64 - header) { length = 64 - header; }
        assert(memcmp(report + header, expected + offset, length) == 0);
        for (size_t j = header + length; j < 64; j++) { assert(report[j] == 0); }
        offset += length;
    }
    for (size_t i = 0; i < 16; i++) {
        assert(out.before[i] == 0xa5 && out.after[i] == 0xa5);
    }
    assert(hidhop_fido_poll(1000, out.bytes) == 0);
    assert(hidhop_fido_receive(NULL, 1000, out.bytes) == 0);
    assert(hidhop_fido_receive(packet, 1000, NULL) == 0);
    assert(hidhop_fido_poll(1000, NULL) == 0);
    assert(hidhop_fido_touch(NULL) == 0);
    assert(hidhop_fido_uv_result(true, NULL) == 0);
    assert(hidhop_fido_uv_prompt(NULL, 4) == 0);
    /* Before power-up the authenticator holds no key. */
    assert(hidhop_fido_storage_error());
    hidhop_fido_reset();
    packet[4] = 0x81; packet[5] = 0; packet[6] = 0;
    assert(hidhop_fido_receive(packet, 1001, out.bytes) == 1);
    assert(out.bytes[4] == 0xbf && out.bytes[7] == 0x0b);
    puts("C/Rust ABI and maximum-size response guards: passed");
}

static void authenticator_through_c(void)
{
    uint8_t data[1024];
    memset(roots[0], 0x42, 32);
    root_found[0] = true;
    assert(hidhop_fido_store_record_max() <= STORE_MAX);
    /* A root of the wrong length fails closed and writes nothing. */
    root_short = true;
    assert(!hidhop_fido_boot(1000) && hidhop_fido_storage_error());
    assert(!table_found && root_saves == 0);
    root_short = false;
    /* Root 0 and no table: the table is written, the root kept. */
    assert(hidhop_fido_boot(1000) && !hidhop_fido_storage_error());
    assert(table_found && table[0] == 1 && table[1] == 1 && table[2] == 0);
    assert(root_saves == 0);
    hidhop_fido_reset();
    uint32_t cid = allocate();

    /* Nothing waits: presses and phone results are discarded. */
    assert(!hidhop_fido_busy());
    assert(hidhop_fido_touch(out.bytes) == 0);
    assert(hidhop_fido_uv_result(true, out.bytes) == 0);

    /* authenticatorSelection parks for a touch. */
    const uint8_t selection[] = {0x0b};
    assert(send_cbor(cid, selection, 1) == 1);
    assert(out.bytes[4] == 0xbb && out.bytes[7] == 2); /* KEEPALIVE UPNEEDED */
    assert(hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv() && hidhop_fido_busy());
    assert(hidhop_fido_uv_result(true, out.bytes) == 0);
    assert(hidhop_fido_poll(now += 100, out.bytes) == 1 && out.bytes[4] == 0xbb);
    assert(hidhop_fido_touch(out.bytes) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0);
    assert(!hidhop_fido_waiting() && !hidhop_fido_busy());

    /* GetInfo reports "uv" only while the phone is available. */
    const uint8_t info[] = {0x04};
    const uint8_t uv_true[] = {0x62, 'u', 'v', 0xf5};
    size_t len = payload(send_cbor(cid, info, 1), 0x90, data);
    assert(data[0] == 0 && !contains(data, len, uv_true, 4));
    hidhop_fido_set_uv_available(true);
    len = payload(send_cbor(cid, info, 1), 0x90, data);
    assert(data[0] == 0 && contains(data, len, uv_true, 4));

    /* The AAGUID is the model's the C side names; any model number the
     * firmware does not know presents none, never a model's. */
    assert(contains(data, len, aaguid_hidhop, 18));
    const uint8_t models[] = {0, 2, 0x7f, 0xff};
    for (size_t i = 0; i < sizeof(models); i++) {
        model = models[i];
        len = payload(send_cbor(cid, info, 1), 0x90, data);
        assert(data[0] == 0 && contains(data, len, aaguid_none, 18));
        assert(!contains(data, len, aaguid_hidhop + 2, 16));
    }
    model = 1;

    /* MakeCredential with "uv": waits for the phone and the button. */
    uint8_t make[89] = {0x01, 0xa5, 0x01, 0x58, 0x20};
    memset(make + 5, 0x2a, 32);
    const uint8_t rest[] = {
        0x02, 0xa1, 0x62, 'i', 'd', 0x69, 'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 0xa1, 0x62, 'i', 'd', 0x41, 0x01,
        0x04, 0x81, 0xa2, 0x63, 'a', 'l', 'g', 0x26, 0x64, 't', 'y', 'p', 'e',
        0x6a, 'p', 'u', 'b', 'l', 'i', 'c', '-', 'k', 'e', 'y',
        0x07, 0xa1, 0x62, 'u', 'v', 0xf5,
    };
    assert(sizeof(rest) == sizeof(make) - 37);
    memcpy(make + 37, rest, sizeof(rest));
    int acts_before = log_acts;
    assert(send_cbor(cid, make, sizeof(make)) == 1);
    assert(out.bytes[4] == 0xbb && out.bytes[7] == 2);
    assert(hidhop_fido_waiting() && hidhop_fido_waiting_for_uv());
    uint8_t prompt[64];
    size_t prompt_len = hidhop_fido_uv_prompt(prompt, sizeof(prompt));
    assert(prompt_len == 9 && !memcmp(prompt, "a.example", 9));
    assert(hidhop_fido_uv_prompt(prompt, 3) == 3);
    assert(hidhop_fido_uv_result(true, out.bytes) == 1);
    assert(out.bytes[4] == 0xbb && out.bytes[7] == 2); /* still needs the button */
    assert(hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv());
    size_t reports = hidhop_fido_touch(out.bytes);
    len = payload(reports, 0x90, data);
    assert(len > 44 && data[0] == 0 && data[10] == 0xb6);
    assert(data[11 + 32] == 0x45); /* UP | UV | AT */
    assert(!memcmp(data + 11 + 37, aaguid_hidhop + 2, 16)); /* same AAGUID as GetInfo */

    /* Exactly one record for the whole parked MakeCredential, written before
     * the passkey: op register, result OK, slot 0, a press and a phone
     * approval, authorised by the phone, user present and verified signed,
     * then the RP ID's hash. Parks are not recorded. */
    assert(log_acts == acts_before + 1);
    assert(last_act[0] == 1 && last_act[1] == 0 && last_act[2] == 0);
    assert(last_act[3] == 0x03 && last_act[4] == 2 && last_act[5] == 0x03);
    static const uint8_t zero[32];
    assert(memcmp(last_act + 6, zero, 32) != 0);

    /* A denied phone request ends the operation (no PIN: OPERATION_DENIED). */
    acts_before = log_acts;
    assert(send_cbor(cid, make, sizeof(make)) == 1);
    assert(hidhop_fido_uv_result(false, out.bytes) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0x27);
    assert(!hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv());
    /* The denied outcome is still an act: one record with the error. */
    assert(log_acts == acts_before + 1 && last_act[0] == 1 && last_act[1] == 0x27);
    hidhop_fido_set_uv_available(false);
    puts("C/Rust ABI: touch, phone verification, GetInfo, AAGUID and MakeCredential: passed");
}

/* A request without an act that the log holds for a moment: the host sees
 * "processing" keepalives, and the answer once the hold is over. A hold
 * longer than two seconds is a refusal. */
static void log_hold_through_c(void)
{
    uint8_t data[1024];
    uint32_t cid = allocate();
    uint8_t get[48] = {
        0x02, 0xa2, 0x01, 0x69, 'b', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x02, 0x58, 0x20,
    };
    memset(get + 16, 0x11, 32);
    int requests_before = log_requests, acts_before = log_acts;
    log_wait_once = 150;
    assert(send_cbor(cid, get, sizeof(get)) == 1);
    uint32_t held = now - 1;
    assert(out.bytes[4] == 0xbb && out.bytes[7] == 1); /* KEEPALIVE PROCESSING */
    assert(!hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv());
    assert(hidhop_fido_busy()); /* a slot op may not begin during the log's hold */
    assert(hidhop_fido_touch(out.bytes) == 0); /* a press does not end a hold */
    assert(hidhop_fido_poll(held + 100, out.bytes) == 1 && out.bytes[4] == 0xbb);
    assert(out.bytes[7] == 1);
    assert(hidhop_fido_poll(held + 120, out.bytes) == 0);
    assert(log_requests == requests_before + 1);
    assert(hidhop_fido_poll(held + 150, out.bytes) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0x2e); /* NO_CREDENTIALS */
    assert(log_requests == requests_before + 2 && log_acts == acts_before);
    assert(last_request[0] == 2 && last_request[1] == 0x2e); /* no passkeys */
    assert(last_request[2] == 1 && last_request[3] == 0 && last_request[4] == 0);
    assert(last_request[5] == 0);
    assert(!hidhop_fido_busy());
    assert(hidhop_fido_poll(held + 300, out.bytes) == 0);

    /* A request parked for a press and then cancelled is counted before the
     * cancel is answered; it cannot be held. */
    const uint8_t selection[] = {0x0b};
    assert(send_cbor(cid, selection, 1) == 1 && out.bytes[4] == 0xbb);
    requests_before = log_requests;
    uint8_t cancel[64] = {0};
    memcpy(cancel, &cid, 4);
    cancel[4] = 0x91;
    assert(hidhop_fido_receive(cancel, now++, out.bytes) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0x2d);
    assert(log_requests == requests_before + 1);
    assert(last_request[0] == 11 && last_request[1] == 0x2d); /* cancelled */
    assert(last_request[2] == 0 && last_request[5] == 1);
    assert(!hidhop_fido_waiting());

    /* A press that the phone could own as well: the firmware cancels the
     * request, which is counted as cancelled the same way. */
    assert(hidhop_fido_cancel(NULL) == 0);
    assert(hidhop_fido_cancel(out.bytes) == 0); /* nothing waits */
    assert(send_cbor(cid, selection, 1) == 1 && out.bytes[4] == 0xbb);
    requests_before = log_requests;
    assert(hidhop_fido_cancel(out.bytes) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0x2d);
    assert(log_requests == requests_before + 1);
    assert(last_request[0] == 11 && last_request[1] == 0x2d && last_request[5] == 1);
    assert(!hidhop_fido_waiting());

    log_wait_once = 2001;
    now += 1000;
    assert(send_cbor(cid, get, sizeof(get)) == 1);
    assert(payload(1, 0x90, data) == 1 && data[0] == 0x27); /* OPERATION_DENIED */
    assert(!hidhop_fido_waiting());
    puts("C/Rust ABI: the sign-in log's hold and refusal: passed");
}

/* Key slot changes through C (src/fido_slots.c calls these on the worker). */
static void slots_through_c(void)
{
    uint8_t st[3];
    uint8_t contribution[32];
    memset(contribution, 0x11, sizeof(contribution));
    hidhop_fido_slot_state(st);
    assert(st[0] == 0x01 && st[1] == 0 && st[2] == 0);
    assert(hidhop_fido_slot_allowed(0x13, 1));
    assert(!hidhop_fido_slot_allowed(0x13, 0) && !hidhop_fido_slot_allowed(0x20, 0));
    assert(!hidhop_fido_slot_allowed(0x10, 1)); /* LOAD is no op here */
    int acts = log_acts;
    /* A phone request in flight refuses it, with nothing recorded. */
    assert(hidhop_fido_slot_apply(0x13, 1, contribution, true, 5000) == 2);
    assert(log_acts == acts);
    assert(hidhop_fido_slot_apply(0x13, 1, contribution, false, 5000) == 0);
    assert(log_acts == acts + 1 && last_act[0] == 11 && last_act[2] == 1);
    assert(last_act[3] == (0x01 | 0x04) && root_found[1]);
    assert(table[1] == 0x03 && table[2] == 0);
    assert(hidhop_fido_slot_apply(0x20, 0, NULL, false, 5000) == 1);
    assert(hidhop_fido_slot_apply(0x30, 1, contribution, false, 5000) == 1);
    assert(hidhop_fido_slot_apply(0x30, 1, NULL, false, 5000) == 0);
    hidhop_fido_slot_state(st);
    assert(st[0] == 0x03 && st[1] == 1 && table[2] == 1);
    assert(hidhop_fido_slot_apply(0x30, 0, NULL, false, 5000) == 0);
    assert(hidhop_fido_slot_apply(0x20, 1, NULL, false, 5000) == 0);
    assert(last_act[0] == 12 && !root_found[1] && table[1] == 0x01);
    puts("C/Rust ABI: key slot create, select and erase: passed");
}

int main(void)
{
    transport_guards();
    authenticator_through_c();
    log_hold_through_c();
    slots_through_c();
    return 0;
}
