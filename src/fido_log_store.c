/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP sign-in log store. See fido_log_store.h and
 * docs/AUDIT-LOG-TOUCHLESS.md; section numbers below refer to the note.
 *
 * How a failed write is kept harmless: every operation first works out the
 * new values in locals (or in `scratch`), writes them, and changes the RAM
 * state only once every write the request needs has succeeded. The one
 * exception is the update counter, which follows flash: it is raised as
 * soon as a record carrying the new value is on flash, so it never goes
 * down and never repeats a value the phone may have seen.
 */
#include "fido_log_store.h"

#include <string.h>

#define META_KEY "fido/logmeta"
#define META2_KEY "fido/logmeta2"
#define BMETA_KEY "fido/bmeta"
#define SILENT_KEY "fido/silent"
#define REC_PREFIX "fido/log/"
#define BURST_PREFIX "fido/burst/"
#define SITES_PREFIX "fido/bsites/"
#define NAME_LEN 24

#define META2_FORMAT 2U
#define META2_OLD_LEN 44U  /* logmeta2 before the log identity */
#define META2_LOG_ID 44U
#define BMETA_VERSION 1U
#define BURST_VERSION 1U
#define REC_VERSION 2U
#define REC_V1_VERSION 1U
#define NO_BURST 0xFFU
#define ANY_SEQ UINT32_MAX

#define BO_SILENT 0
#define BO_PIN 1
#define BO_NONE 2

/* The burst being changed by one request. One instance is enough: the
 * caller serialises every call. */
static struct fls_burst_state scratch;

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void inc16(uint8_t *p)
{
    uint16_t v = get16(p);
    if (v < UINT16_MAX) { put16(p, (uint16_t)(v + 1U)); }
}

static void inc32(uint8_t *p)
{
    uint32_t v = get32(p);
    if (v < UINT32_MAX) { put32(p, v + 1U); }
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) { acc |= p[i]; }
    return acc == 0;
}

/* "<prefix>NN" without the C library's formatted output. */
static void slot_name(char out[NAME_LEN], const char *prefix, unsigned slot)
{
    size_t n = strlen(prefix);
    memcpy(out, prefix, n);
    out[n] = (char)('0' + (slot / 10U) % 10U);
    out[n + 1] = (char)('0' + slot % 10U);
    out[n + 2] = '\0';
}

static int save(struct fls *s, const char *name, const void *data, size_t len)
{
    return s->io->save(s->io->ctx, name, data, len) == 0 ? 0 : FLS_ERR_IO;
}

static int load(const struct fls *s, const char *name, void *buf, size_t cap)
{
    int n = s->io->load(s->io->ctx, name, buf, cap);
    return n < 0 ? FLS_ERR_IO : n;
}

static void emit(struct fls *s, enum fls_event what, uint32_t id)
{
    if (s->io->event) { s->io->event(s->io->ctx, what, id); }
}

/* ---- metadata ---------------------------------------------------------- */

/* Today's "fido/logmeta", same layout and size, so that older firmware
 * carries the sequence on. A hint: the records are the truth (3.1). It is
 * also where the boot counter lives. */
static int write_meta(struct fls *s)
{
    uint8_t m[FLS_META_LEN] = {0};
    put32(&m[0], s->next_seq);
    put16(&m[4], s->boot);
    put16(&m[6], s->head);
    put16(&m[8], s->count);
    int err = save(s, META_KEY, m, sizeof(m));
    s->meta_dirty = err != 0;
    return err;
}

/* A new identity for the log, from the cryptographic random source. Never
 * derived from anything about the device, and made again on every erase,
 * so it says only "this log" and cannot follow the stick to a new owner. */
static int new_log_id(struct fls *s)
{
    if (!s->io->random || s->io->random(s->io->ctx, s->log_id, FLS_LOG_ID_LEN) != 0) {
        return FLS_ERR_IO;
    }
    s->meta2_dirty = true;
    return 0;
}

static int write_meta2(struct fls *s)
{
    uint8_t m[FLS_META2_LEN] = {0};
    m[0] = META2_FORMAT;
    m[1] = s->epochs;
    m[2] = s->merged;
    put32(&m[4], s->acts_from);
    put32(&m[8], s->update_floor);
    for (unsigned i = 0; i < FLS_EPOCHS; i++) {
        put32(&m[12 + i * 8], s->epoch_from[i]);
        put32(&m[16 + i * 8], s->epoch_to[i]);
    }
    memcpy(&m[META2_LOG_ID], s->log_id, FLS_LOG_ID_LEN);
    int err = save(s, META2_KEY, m, sizeof(m));
    if (!err) { s->meta2_dirty = false; }
    return err;
}

static int write_bmeta(struct fls *s, uint8_t open, uint16_t free_mask, uint32_t bursts_total,
                       uint8_t next_burst)
{
    uint8_t m[FLS_BMETA_LEN] = {0};
    m[0] = BMETA_VERSION;
    m[1] = open;
    put16(&m[2], free_mask);
    put32(&m[4], s->requests_total);
    put32(&m[8], bursts_total);
    m[12] = next_burst;
    return save(s, BMETA_KEY, m, sizeof(m));
}

static bool in_epoch(const struct fls *s, uint32_t seq)
{
    for (unsigned i = 0; i < s->epochs; i++) {
        if (seq >= s->epoch_from[i] && seq <= s->epoch_to[i]) { return true; }
    }
    return false;
}

/* Records A to B were written by other firmware. A fifth epoch merges the
 * two oldest, and `merged` counts how often that happened (3.1). */
static void add_epoch(struct fls *s, uint32_t from, uint32_t to)
{
    if (s->epochs == FLS_EPOCHS) {
        s->epoch_to[0] = s->epoch_to[1];
        for (unsigned i = 1; i + 1 < FLS_EPOCHS; i++) {
            s->epoch_from[i] = s->epoch_from[i + 1];
            s->epoch_to[i] = s->epoch_to[i + 1];
        }
        s->epochs--;
        if (s->merged < UINT8_MAX) { s->merged++; }
    }
    s->epoch_from[s->epochs] = from;
    s->epoch_to[s->epochs] = to;
    s->epochs++;
    s->meta2_dirty = true;
}

/* ---- records ----------------------------------------------------------- */

/* Ring slot of sequence number `seq`, or -1 if it has left the ring. */
static int rec_slot(const struct fls *s, uint32_t seq)
{
    if (seq >= s->next_seq || s->next_seq - seq > s->count) { return -1; }
    return (int)((s->head + FLS_RING_SLOTS - (s->next_seq - seq)) % FLS_RING_SLOTS);
}

/* Load a version 2 record; `seq` must match unless ANY_SEQ. */
static int rec_load(const struct fls *s, unsigned slot, uint32_t seq, uint8_t rec[FLS_REC_LEN])
{
    char name[NAME_LEN];
    slot_name(name, REC_PREFIX, slot);
    int n = load(s, name, rec, FLS_REC_LEN);
    if (n < 0) { return n; }
    if ((unsigned)n != FLS_REC_LEN || rec[FLS_R_VERSION] != REC_VERSION) { return FLS_ERR_GONE; }
    if (seq != ANY_SEQ && get32(&rec[FLS_R_SEQ]) != seq) { return FLS_ERR_GONE; }
    return 0;
}

/* The update counter never goes down, even when older firmware overwrites
 * the record that held its highest value: before a record takes a value
 * above the saved floor, the floor is saved FLS_UPDATE_LEASE values ahead
 * (one metadata write per lease). A failed write fails the record's write. */
static int reserve_update(struct fls *s, uint32_t update)
{
    if (update <= s->update_floor) { return 0; }
    const uint32_t old = s->update_floor;
    s->update_floor = update + FLS_UPDATE_LEASE - 1U;
    int err = write_meta2(s);
    if (err) { s->update_floor = old; }
    return err;
}

/* Write `want` over the record `orig` in place. Only the result byte and the
 * bytes from offset 47 on are taken from `want`, so an update can never
 * change a record's sequence, time, op or site (3.1). */
static int rec_update(struct fls *s, unsigned slot, const uint8_t orig[FLS_REC_LEN],
                      const uint8_t want[FLS_REC_LEN])
{
    uint8_t rec[FLS_REC_LEN];
    memcpy(rec, orig, FLS_REC_LEN);
    rec[FLS_R_RESULT] = want[FLS_R_RESULT];
    memcpy(&rec[FLS_R_AUTH], &want[FLS_R_AUTH], FLS_REC_LEN - FLS_R_AUTH);
    uint32_t update = s->update + 1U;
    put32(&rec[FLS_R_UPDATE], update);
    int err = reserve_update(s, update);
    if (err) { return err; }
    char name[NAME_LEN];
    slot_name(name, REC_PREFIX, slot);
    err = save(s, name, rec, FLS_REC_LEN);
    if (err) { return err; }
    s->update = update;
    emit(s, FLS_EV_RECORD, get32(&rec[FLS_R_SEQ]));
    return 0;
}

static int session_write(struct fls *s, uint32_t count, uint8_t state)
{
    int slot = rec_slot(s, s->session_seq);
    if (slot < 0) { return FLS_ERR_GONE; }
    uint8_t orig[FLS_REC_LEN];
    int err = rec_load(s, (unsigned)slot, s->session_seq, orig);
    if (err) { return err; }
    uint8_t want[FLS_REC_LEN];
    memcpy(want, orig, FLS_REC_LEN);
    want[FLS_R_SESSION] = state;
    put32(&want[FLS_R_COUNT], count);
    return rec_update(s, (unsigned)slot, orig, want);
}

/* Open sessions found at power-up ended by power loss. Best effort: the
 * marks are retried with every write until they are on flash. */
static void mark_power_loss(struct fls *s)
{
    for (unsigned slot = 0; slot < FLS_RING_SLOTS && s->power_loss; slot++) {
        uint64_t bit = (uint64_t)1 << slot;
        if (!(s->power_loss & bit)) { continue; }
        if (s->session_open && rec_slot(s, s->session_seq) == (int)slot) {
            s->power_loss &= ~bit;
            continue;
        }
        uint8_t orig[FLS_REC_LEN];
        int err = rec_load(s, slot, ANY_SEQ, orig);
        if (err == FLS_ERR_IO) { continue; }
        if (err || orig[FLS_R_SESSION] != FLS_SESS_OPEN) {
            s->power_loss &= ~bit;
            continue;
        }
        uint8_t want[FLS_REC_LEN];
        memcpy(want, orig, FLS_REC_LEN);
        want[FLS_R_SESSION] = FLS_SESS_POWER_LOSS;
        if (rec_update(s, slot, orig, want) == 0) { s->power_loss &= ~bit; }
    }
}

/* Before any write of a power-up: the boot counter first, so that it is on
 * flash before anything that carries it; then a pending epoch or format
 * change; then the marks for sessions that power loss ended (3.1). */
static int prelude(struct fls *s)
{
    if (!s->boot_written || s->meta_dirty) {
        int err = write_meta(s);
        if (err && !s->boot_written) { return err; }
        s->boot_written = true;
    }
    if (s->meta2_dirty) {
        int err = write_meta2(s);
        if (err) { return err; }
    }
    if (s->power_loss) { mark_power_loss(s); }
    return 0;
}

/* Append a record at the head. The record is the commit; the metadata after
 * it is a hint. */
static int append(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint8_t session,
                  uint8_t checks, uint8_t silent, uint32_t *seq)
{
    uint8_t rec[FLS_REC_LEN] = {0};
    rec[FLS_R_VERSION] = REC_VERSION;
    put32(&rec[FLS_R_SEQ], s->next_seq);
    put16(&rec[FLS_R_BOOT], s->boot);
    put32(&rec[FLS_R_UPTIME], now_ms);
    rec[FLS_R_OP] = a->op;
    rec[FLS_R_RESULT] = a->result;
    rec[FLS_R_SLOT] = a->slot;
    rec[FLS_R_FLAGS] = a->flags;
    memcpy(&rec[FLS_R_SITE], a->site, 32);
    uint32_t update = s->update + 1U;
    put32(&rec[FLS_R_UPDATE], update);
    rec[FLS_R_AUTH] = a->auth;
    rec[FLS_R_SIGNED] = a->signed_bits;
    rec[FLS_R_SESSION] = session;
    rec[FLS_R_CHECKS] = checks;
    rec[FLS_R_SILENT] = silent;
    int err = reserve_update(s, update);
    if (err) { return err; }
    char name[NAME_LEN];
    slot_name(name, REC_PREFIX, s->head);
    err = save(s, name, rec, sizeof(rec));
    if (err) { return err; }
    *seq = s->next_seq;
    s->power_loss &= ~((uint64_t)1 << s->head);
    s->next_seq++;
    s->update = update;
    s->head = (uint16_t)((s->head + 1U) % FLS_RING_SLOTS);
    if (s->count < FLS_RING_SLOTS) { s->count++; }
    (void)write_meta(s);
    emit(s, FLS_EV_RECORD, *seq);
    return 0;
}

/* ---- bursts ------------------------------------------------------------ */

static uint8_t clamp8(uint32_t v)
{
    return v > UINT8_MAX ? UINT8_MAX : (uint8_t)v;
}

static uint32_t burst_silent(const struct fls *s, const uint8_t *b)
{
    return s->silent_total - get32(&b[FLS_B_SILENT_AT_BEGIN]);
}

/* 3.4: an ordinary sign-in's checks are folded into its record instead of
 * keeping a burst slot, only when nothing about them is unusual. */
static bool foldable(const struct fls *s, const struct fls_act *a, uint32_t now_ms)
{
    const uint8_t *b = s->b.rec;
    const uint16_t allowed = (1U << FLS_K_NO_CREDS) | (1U << FLS_K_SILENT) |
                             (1U << FLS_K_PIN_TOKEN);
    if (a->op != FLS_OP_SIGN_IN) { return false; }
    if (get16(&b[FLS_B_OPS]) & (uint16_t)~allowed) { return false; }
    if (get16(&b[FLS_B_SITE_CHANGES]) != 0) { return false; }
    if (!all_zero(&b[FLS_B_FIRST_SITE], 32) && memcmp(&b[FLS_B_FIRST_SITE], a->site, 32) != 0) {
        return false;
    }
    if (get16(&b[FLS_B_POWER_CYCLES]) != 1 || get16(&b[FLS_B_FIRST_BOOT]) != s->boot) {
        return false;
    }
    uint32_t first = get32(&b[FLS_B_FIRST_UPTIME]);
    if (now_ms < first || now_ms - first > FLS_FOLD_WINDOW_MS) { return false; }
    /* A browser checks a few times before a sign-in; a long run of checks
     * keeps its own burst rather than a count that tops out at 255. */
    if (get32(&b[FLS_B_ANSWERED]) > FLS_FOLD_MAX) { return false; }
    /* The record keeps no bits for folded signatures, so a signature that
     * carried the user-verified bit keeps its burst and its list entry. */
    for (unsigned i = 0; i < b[FLS_B_SITES] && i < FLS_SITES; i++) {
        if (s->b.sites[i * FLS_SITE_LEN + FLS_S_FLAGS] != 0) { return false; }
    }
    return burst_silent(s, b) <= FLS_FREE_REQUESTS;
}

static void burst_name(char out[NAME_LEN], unsigned idx) { slot_name(out, BURST_PREFIX, idx); }
static void sites_name(char out[NAME_LEN], unsigned idx) { slot_name(out, SITES_PREFIX, idx); }

/* Item 6 of 3.3, and the close of a burst without a fold: best effort. */
static void flush_burst(struct fls *s, uint32_t now_ms)
{
    if (s->open == NO_BURST || prelude(s)) { return; }
    char name[NAME_LEN];
    if (s->b.sites_dirty) {
        sites_name(name, s->open);
        if (save(s, name, s->b.sites, FLS_SITES_LEN) == 0) {
            s->b.sites_dirty = false;
            emit(s, FLS_EV_SITES, s->open);
        }
    }
    burst_name(name, s->open);
    if (save(s, name, s->b.rec, FLS_BURST_LEN) == 0) {
        s->b.dirty = false;
        s->b.last_write_ms = now_ms;
        emit(s, FLS_EV_BURST, s->open);
    }
    s->bmeta_dirty = write_bmeta(s, s->open, s->free_mask, s->bursts_total, s->next_burst) != 0;
}

/* ---- acts -------------------------------------------------------------- */

static int act_append(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint8_t session,
                      uint32_t *seq)
{
    if (!a || !seq) { return FLS_ERR_INVAL; }
    int err = prelude(s);
    if (err) { return err; }

    /* The open burst ends with this act: folded into its record, or
     * written closed before it (3.3 item 7). */
    bool folded = false;
    uint8_t checks = 0;
    uint8_t silent = 0;
    if (s->open != NO_BURST) {
        if (foldable(s, a, now_ms)) {
            folded = true;
            uint32_t sigs = burst_silent(s, s->b.rec);
            uint32_t answered = get32(&s->b.rec[FLS_B_ANSWERED]);
            uint32_t pin = get16(&s->b.rec[FLS_B_PIN_REQS]);
            silent = clamp8(sigs);
            checks = clamp8(answered >= sigs + pin ? answered - sigs - pin : 0);
        } else {
            char name[NAME_LEN];
            /* The per-site counts are final now: the phone reads a closed
             * burst's list from flash. */
            if (s->b.sites_dirty) {
                sites_name(name, s->open);
                err = save(s, name, s->b.sites, FLS_SITES_LEN);
                if (err) { return err; }
                s->b.sites_dirty = false;
                emit(s, FLS_EV_SITES, s->open);
            }
            memcpy(scratch.rec, s->b.rec, FLS_BURST_LEN);
            scratch.rec[FLS_B_CLOSED] = 1;
            burst_name(name, s->open);
            err = save(s, name, scratch.rec, FLS_BURST_LEN);
            if (err) { return err; }
        }
    }

    /* A session whose record the ring has come round to ends here, with its
     * count written, before the slot is reused (3.1). */
    bool ring_ended = false;
    if (s->session_open && s->count == FLS_RING_SLOTS &&
        rec_slot(s, s->session_seq) == (int)s->head) {
        err = session_write(s, s->session_count, FLS_SESS_RING);
        if (err) { return err; }
        ring_ended = true;
    }

    err = append(s, a, now_ms, session, checks, silent, seq);
    if (err) { return err; }

    if (s->open != NO_BURST) {
        uint8_t idx = s->open;
        if (folded) {
            s->free_mask = (uint16_t)(s->free_mask | (1U << idx));
        } else {
            s->b.rec[FLS_B_CLOSED] = 1;
            emit(s, FLS_EV_BURST, idx);
        }
        s->open = NO_BURST;
        memset(&s->b, 0, sizeof(s->b));
        s->bmeta_dirty = write_bmeta(s, NO_BURST, s->free_mask, s->bursts_total, s->next_burst) != 0;
    }
    if (ring_ended) {
        s->session_open = false;
        return FLS_SESSION_ENDED;
    }
    return FLS_OK;
}

int fls_act(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint32_t *seq)
{
    return act_append(s, a, now_ms, FLS_SESS_NONE, seq);
}

int fls_set_result(struct fls *s, uint32_t seq, uint8_t result, uint32_t now_ms)
{
    (void)now_ms;
    int slot = rec_slot(s, seq);
    if (slot < 0) { return FLS_ERR_GONE; }
    int err = prelude(s);
    if (err) { return err; }
    uint8_t orig[FLS_REC_LEN];
    err = rec_load(s, (unsigned)slot, seq, orig);
    if (err) { return err; }
    uint8_t want[FLS_REC_LEN];
    memcpy(want, orig, FLS_REC_LEN);
    want[FLS_R_RESULT] = result;
    return rec_update(s, (unsigned)slot, orig, want);
}

int fls_more(struct fls *s, uint32_t seq, uint32_t now_ms)
{
    (void)now_ms;
    int slot = rec_slot(s, seq);
    if (slot < 0) { return FLS_ERR_GONE; }
    int err = prelude(s);
    if (err) { return err; }
    uint8_t orig[FLS_REC_LEN];
    err = rec_load(s, (unsigned)slot, seq, orig);
    if (err) { return err; }
    uint8_t want[FLS_REC_LEN];
    memcpy(want, orig, FLS_REC_LEN);
    inc32(&want[FLS_R_COUNT]);
    return rec_update(s, (unsigned)slot, orig, want);
}

int fls_session_open(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint32_t *seq)
{
    if (s->session_open) { return FLS_ERR_INVAL; }
    int rc = act_append(s, a, now_ms, FLS_SESS_OPEN, seq);
    if (rc < 0) { return rc; }
    s->session_open = true;
    s->session_seq = *seq;
    s->session_count = 0;
    s->session_written = 0;
    s->session_write_ms = now_ms;
    return FLS_OK;
}

int fls_session_sign(struct fls *s, uint32_t now_ms)
{
    if (!s->session_open) { return FLS_ERR_INVAL; }
    uint32_t count = s->session_count < UINT32_MAX ? s->session_count + 1U : UINT32_MAX;
    /* Written before signatures 1, 2, 4, 8, ...: a power cut then loses less
     * than half the count, however fast the signatures came. At most 32 such
     * writes in a session. Also at least once a minute while they come. */
    bool doubling = (count & (count - 1U)) == 0U;
    if (s->session_written == 0 || doubling || now_ms - s->session_write_ms >= FLS_FLUSH_MS) {
        int err = prelude(s);
        if (err) { return err; }
        err = session_write(s, count, FLS_SESS_OPEN);
        if (err) { return err; }
        s->session_written = count;
        s->session_write_ms = now_ms;
    }
    s->session_count = count;
    return FLS_OK;
}

int fls_session_close(struct fls *s, uint8_t state, uint32_t now_ms)
{
    (void)now_ms;
    if (!s->session_open || state == FLS_SESS_OPEN || state == FLS_SESS_NONE) {
        return FLS_ERR_INVAL;
    }
    /* The session ends whatever the write does; a close that is not on
     * flash shows as "ended by power loss" after the next power-up. */
    s->session_open = false;
    int err = prelude(s);
    if (err) { return err; }
    return session_write(s, s->session_count, state);
}

/* ---- requests without an act ------------------------------------------ */

static uint32_t backoff_wait_ms(uint8_t step)
{
    uint32_t sec = step >= FLS_BACKOFF_MAX_STEP ? FLS_GATE_CAP_S : (1U << step);
    return (sec > FLS_GATE_CAP_S ? FLS_GATE_CAP_S : sec) * 1000U;
}

static uint32_t gate_wait_ms(uint16_t n)
{
    if (n <= 1) { return 0; }
    uint32_t sec = n - 1U >= 6U ? FLS_GATE_CAP_S : (1U << (n - 1U));
    return (sec > FLS_GATE_CAP_S ? FLS_GATE_CAP_S : sec) * 1000U;
}

static int find_site(const uint8_t *sites, uint8_t entries, const uint8_t *site, uint8_t flags)
{
    for (uint8_t i = 0; i < entries; i++) {
        const uint8_t *e = &sites[i * FLS_SITE_LEN];
        if (e[FLS_S_FLAGS] == flags && memcmp(&e[FLS_S_SITE], site, 32) == 0) { return i; }
    }
    return -1;
}

static int refuse(struct fls *s, uint32_t now_ms)
{
    if (s->open != NO_BURST) {
        const uint16_t ops = get16(&s->b.rec[FLS_B_OPS]);
        const bool new_op = !(ops & (1U << FLS_K_REFUSED));
        inc16(&s->b.rec[FLS_B_REFUSED]);
        put16(&s->b.rec[FLS_B_OPS], (uint16_t)(ops | (1U << FLS_K_REFUSED)));
        s->b.dirty = true;
        /* The first refusal of a burst is a fact on flash at once (once per
         * burst); later ones are counted at the minute's flush. */
        if (new_op || (s->b.counted_this_power_up && now_ms - s->b.last_write_ms >= FLS_FLUSH_MS)) {
            flush_burst(s, now_ms);
        }
    }
    return FLS_REFUSED;
}

int fls_request(struct fls *s, const struct fls_req *r, uint32_t now_ms, uint32_t *wait_ms)
{
    if (!r || !wait_ms) { return FLS_ERR_INVAL; }
    *wait_ms = 0;
    const bool silent = r->kind == FLS_K_SILENT || r->kind == FLS_K_SILENT_TOKEN ||
                        r->kind == FLS_K_MORE;
    const bool token = r->token || r->kind == FLS_K_SILENT_TOKEN;
    const int bo = silent ? BO_SILENT : (r->kind == FLS_K_PIN_REQUEST ? BO_PIN : BO_NONE);
    if (silent && !r->has_site) { return FLS_ERR_INVAL; }

    /* Decide, writing nothing: begin a burst or continue it, the power-up
     * gate, the back-off, the ninth site. */
    const bool begin = s->open == NO_BURST;
    if (begin) {
        memset(&scratch, 0, sizeof(scratch));
        scratch.rec[FLS_B_VERSION] = BURST_VERSION;
        put32(&scratch.rec[FLS_B_AFTER_SEQ], s->next_seq);
        put32(&scratch.rec[FLS_B_SILENT_AT_BEGIN], s->silent_total);
        put16(&scratch.rec[FLS_B_FIRST_BOOT], s->boot);
        put32(&scratch.rec[FLS_B_FIRST_UPTIME], now_ms);
    } else {
        scratch = s->b;
    }
    uint8_t *b = scratch.rec;

    bool required = begin; /* a write the reply must wait for */
    uint32_t wait = 0;
    if (!scratch.counted_this_power_up) {
        const uint16_t cycles = get16(&b[FLS_B_POWER_CYCLES]);
        uint16_t n = begin ? 1U : (cycles == UINT16_MAX ? UINT16_MAX : (uint16_t)(cycles + 1U));
        uint32_t gate = gate_wait_ms(n);
        if (now_ms < gate) { wait = gate - now_ms; }
        required = true;
    }

    uint8_t step_old = 0;
    uint8_t step_new = 0;
    if (bo != BO_NONE) {
        const unsigned step_at = bo == BO_SILENT ? FLS_B_STEP_SILENT : FLS_B_STEP_PIN;
        step_old = b[step_at];
        step_new = step_old;
        /* The free requests already used are counted from what is on
         * flash, so a power cycle gives none back: the silent total is
         * written before every silent signature, and a free PIN token
         * request is written with the burst (below). */
        const uint32_t used = bo == BO_SILENT ? burst_silent(s, b) : get16(&b[FLS_B_PIN_REQS]);
        const uint32_t free_n = (bo == BO_SILENT && token) ? 0 : FLS_FREE_REQUESTS;
        if (step_old == 0 && used < free_n) {
            if (bo == BO_PIN) { required = true; }
            if (used + 1U == free_n) { step_new = 1; }
        } else {
            uint8_t eff = step_old == 0 ? 1 : step_old;
            uint32_t need = backoff_wait_ms(eff);
            uint32_t since = scratch.seen[bo] ? scratch.last_ms[bo] : 0;
            uint32_t elapsed = now_ms - since;
            if (elapsed < need) {
                uint32_t left = need - elapsed;
                if (left > wait) { wait = left; }
            }
            step_new = (uint8_t)(eff < FLS_BACKOFF_MAX_STEP ? eff + 1U : FLS_BACKOFF_MAX_STEP);
        }
        if (step_new != step_old) {
            b[step_at] = step_new;
            required = true;
        }
        scratch.seen[bo] = true;
        scratch.last_ms[bo] = now_ms;
    }

    if (wait > 0) {
        if (wait <= FLS_HOLD_MAX_MS && !r->ended) {
            *wait_ms = wait;
            return FLS_WAIT;
        }
        return refuse(s, now_ms);
    }

    int site_idx = -1;
    bool new_site = false;
    uint8_t site_flags = 0;
    if (silent) {
        site_flags = (uint8_t)(((r->signed_bits & FLS_SIGNED_UV) ? FLS_SITE_UV : 0U) |
                               (token ? FLS_SITE_TOKEN : 0U));
        site_idx = find_site(scratch.sites, b[FLS_B_SITES], r->site, site_flags);
        if (site_idx < 0) {
            /* A ninth distinct site waits for an act: no silent signature
             * leaves without its site on flash (3.2). */
            if (b[FLS_B_SITES] >= FLS_SITES) { return refuse(s, now_ms); }
            site_idx = b[FLS_B_SITES];
            uint8_t *e = &scratch.sites[(unsigned)site_idx * FLS_SITE_LEN];
            memset(e, 0, FLS_SITE_LEN);
            memcpy(&e[FLS_S_SITE], r->site, 32);
            e[FLS_S_FLAGS] = site_flags;
            b[FLS_B_SITES]++;
            new_site = true;
            required = true;
        }
        inc16(&scratch.sites[(unsigned)site_idx * FLS_SITE_LEN + FLS_S_COUNT]);
        if (!new_site) { scratch.sites_dirty = true; }
    }

    /* The request is allowed: count it. */
    if (!scratch.counted_this_power_up) {
        if (begin) {
            put16(&b[FLS_B_POWER_CYCLES], 1);
        } else {
            inc16(&b[FLS_B_POWER_CYCLES]);
        }
        scratch.counted_this_power_up = true;
    }
    inc32(&b[FLS_B_ANSWERED]);
    if (r->kind < 16) {
        const uint16_t ops = get16(&b[FLS_B_OPS]);
        /* A kind this burst has not seen is a fact on flash before the
         * reply (at most once per kind and burst, so the budget holds). */
        if (!(ops & (1U << r->kind))) { required = true; }
        put16(&b[FLS_B_OPS], (uint16_t)(ops | (1U << r->kind)));
    }
    if (r->kind == FLS_K_PIN_REQUEST) { inc16(&b[FLS_B_PIN_REQS]); }
    b[FLS_B_RESULT] = r->result;
    put16(&b[FLS_B_LATEST_BOOT], s->boot);
    put32(&b[FLS_B_LATEST_UPTIME], now_ms);
    if (r->has_site) {
        if (all_zero(&b[FLS_B_FIRST_SITE], 32)) {
            memcpy(&b[FLS_B_FIRST_SITE], r->site, 32);
        } else if (memcmp(&b[FLS_B_LATEST_SITE], r->site, 32) != 0) {
            inc16(&b[FLS_B_SITE_CHANGES]);
        }
        memcpy(&b[FLS_B_LATEST_SITE], r->site, 32);
    }
    const bool flush = !required && now_ms - scratch.last_write_ms >= FLS_FLUSH_MS;

    /* Write, in order, everything the reply must wait for. */
    int err = prelude(s);
    if (err) { return err; }
    uint8_t idx = s->open;
    uint16_t free_mask = s->free_mask;
    uint8_t next_burst = s->next_burst;
    uint32_t bursts_total = s->bursts_total;
    if (begin) {
        if (free_mask) {
            idx = 0;
            while (!(free_mask & (1U << idx))) { idx++; }
            free_mask = (uint16_t)(free_mask & ~(1U << idx));
        } else {
            idx = next_burst;
            next_burst = (uint8_t)((next_burst + 1U) % FLS_BURST_SLOTS);
        }
        bursts_total++;
    }
    char name[NAME_LEN];
    bool sites_wrote = false;
    if (begin) {
        /* The slot may hold an evicted or freed burst's list. It goes
         * first, then the new burst, then the new list: a power cut
         * between any two never shows one burst's sites under another's
         * record (a burst whose list is missing shows none). */
        sites_name(name, idx);
        if (s->io->del && s->io->del(s->io->ctx, name) != 0) { return FLS_ERR_IO; }
    } else if (new_site || (flush && scratch.sites_dirty)) {
        /* An open burst's list goes before the count that names it. */
        sites_name(name, idx);
        err = save(s, name, scratch.sites, FLS_SITES_LEN);
        if (err && new_site) { return err; }
        sites_wrote = err == 0;
    }
    bool wrote = false;
    if (required || flush) {
        burst_name(name, idx);
        err = save(s, name, b, FLS_BURST_LEN);
        if (err && required) { return err; }
        wrote = err == 0;
    }
    if (begin && new_site) {
        sites_name(name, idx);
        err = save(s, name, scratch.sites, FLS_SITES_LEN);
        if (err) { return err; }
        sites_wrote = true;
    }
    uint32_t requests_total = s->requests_total < UINT32_MAX ? s->requests_total + 1U : UINT32_MAX;
    uint32_t requests_before = s->requests_total;
    bool bmeta_ok = true;
    if (begin || flush) {
        s->requests_total = requests_total;
        bmeta_ok = write_bmeta(s, idx, free_mask, bursts_total, next_burst) == 0;
        s->requests_total = requests_before;
        if (!bmeta_ok && begin) { return FLS_ERR_IO; }
    }
    if (silent) {
        uint8_t t[4];
        put32(t, s->silent_total + 1U);
        err = save(s, SILENT_KEY, t, sizeof(t));
        if (err) { return err; }
    }

    /* Everything is on flash: the request goes ahead. */
    if (sites_wrote) { scratch.sites_dirty = false; }
    if (wrote) {
        scratch.dirty = false;
        scratch.last_write_ms = now_ms;
    } else {
        scratch.dirty = true;
    }
    s->b = scratch;
    s->open = idx;
    s->free_mask = free_mask;
    s->next_burst = next_burst;
    s->bursts_total = bursts_total;
    s->requests_total = requests_total;
    s->bmeta_dirty = !bmeta_ok || (s->bmeta_dirty && !begin && !flush);
    if (silent) { s->silent_total++; }
    if (begin) { emit(s, FLS_EV_BURST_BEGIN, idx); }
    if (sites_wrote) { emit(s, FLS_EV_SITES, idx); }
    if (wrote) { emit(s, FLS_EV_BURST, idx); }
    return FLS_OK;
}

int fls_outcome(struct fls *s, uint8_t kind, uint8_t result, uint32_t now_ms)
{
    if (s->open == NO_BURST || kind >= 16) { return FLS_OK; }
    uint8_t b[FLS_BURST_LEN];
    memcpy(b, s->b.rec, FLS_BURST_LEN);
    const uint16_t ops = get16(&b[FLS_B_OPS]);
    const bool new_op = !(ops & (1U << kind));
    put16(&b[FLS_B_OPS], (uint16_t)(ops | (1U << kind)));
    b[FLS_B_RESULT] = result;
    put16(&b[FLS_B_LATEST_BOOT], s->boot);
    put32(&b[FLS_B_LATEST_UPTIME], now_ms);
    if (new_op) {
        int err = prelude(s);
        if (err) { return err; }
        char name[NAME_LEN];
        burst_name(name, s->open);
        err = save(s, name, b, FLS_BURST_LEN);
        if (err) { return err; }
        memcpy(s->b.rec, b, FLS_BURST_LEN);
        s->b.dirty = false;
        s->b.last_write_ms = now_ms;
        emit(s, FLS_EV_BURST, s->open);
        return FLS_OK;
    }
    memcpy(s->b.rec, b, FLS_BURST_LEN);
    s->b.dirty = true;
    if (now_ms - s->b.last_write_ms >= FLS_FLUSH_MS) { flush_burst(s, now_ms); }
    return FLS_OK;
}

int fls_flush(struct fls *s, uint32_t now_ms)
{
    if (!s->io || s->open == NO_BURST || (!s->b.dirty && !s->b.sites_dirty && !s->bmeta_dirty)) {
        return FLS_OK;
    }
    flush_burst(s, now_ms);
    return s->b.dirty || s->b.sites_dirty || s->bmeta_dirty ? FLS_ERR_IO : FLS_OK;
}

/* ---- power-up ---------------------------------------------------------- */

int fls_init(struct fls *s, const struct fls_io *io)
{
    if (!s || !io || !io->save || !io->load) { return FLS_ERR_INVAL; }
    memset(s, 0, sizeof(*s));
    s->io = io;
    s->open = NO_BURST;

    uint8_t m[FLS_META2_LEN];
    uint32_t meta_seq = 0;
    uint16_t meta_boot = 0;
    int n = load(s, META_KEY, m, FLS_META_LEN);
    if (n < 0) { return n; }
    if ((unsigned)n == FLS_META_LEN) {
        meta_seq = get32(&m[0]);
        meta_boot = get16(&m[4]);
    }
    n = load(s, META2_KEY, m, FLS_META2_LEN);
    if (n < 0) { return n; }
    /* Fields are only ever appended to logmeta2: a longer one, from a later
     * build, keeps what this build knows. */
    const bool have_id = (unsigned)n >= FLS_META2_LEN && m[0] == META2_FORMAT;
    const bool have_meta2 = have_id || ((unsigned)n == META2_OLD_LEN && m[0] == META2_FORMAT);
    /* A log without an identity gets one now, written before this
     * power-up answers anything: a cut before the write would otherwise
     * show the phone two identities for one log. Once per log. */
    const bool new_id = !have_id;
    if (new_id) {
        int err = new_log_id(s);
        if (err) { return err; }
    } else {
        memcpy(s->log_id, &m[META2_LOG_ID], FLS_LOG_ID_LEN);
    }
    if (have_meta2) {
        s->epochs = m[1] > FLS_EPOCHS ? (uint8_t)FLS_EPOCHS : m[1];
        s->merged = m[2];
        s->acts_from = get32(&m[4]);
        s->update_floor = get32(&m[8]);
        for (unsigned i = 0; i < FLS_EPOCHS; i++) {
            s->epoch_from[i] = get32(&m[12 + i * 8]);
            s->epoch_to[i] = get32(&m[16 + i * 8]);
        }
    }

    /* The records are the truth: head, count, next number, update counter,
     * sessions left open, and records of other firmware (3.1). */
    bool any = false;
    uint32_t max_seq = 0;
    unsigned max_slot = 0;
    unsigned valid = 0;
    uint16_t max_boot = meta_boot;
    uint32_t max_update = 0;
    bool v1_new = false;
    uint32_t v1_from = UINT32_MAX;
    uint32_t v1_to = 0;
    for (unsigned slot = 0; slot < FLS_RING_SLOTS; slot++) {
        uint8_t rec[FLS_REC_LEN];
        char name[NAME_LEN];
        slot_name(name, REC_PREFIX, slot);
        n = load(s, name, rec, sizeof(rec));
        if (n < 0) { return n; }
        const bool v2 = (unsigned)n == FLS_REC_LEN && rec[0] == REC_VERSION;
        const bool v1 = (unsigned)n == FLS_REC_V1_LEN && rec[0] == REC_V1_VERSION;
        if (!v1 && !v2) { continue; }
        valid++;
        uint32_t seq = get32(&rec[FLS_R_SEQ]);
        if (!any || seq > max_seq) {
            max_seq = seq;
            max_slot = slot;
            any = true;
        }
        uint16_t boot = get16(&rec[FLS_R_BOOT]);
        if (boot > max_boot) { max_boot = boot; }
        if (v2) {
            uint32_t update = get32(&rec[FLS_R_UPDATE]);
            if (update > max_update) { max_update = update; }
            if (rec[FLS_R_SESSION] == FLS_SESS_OPEN) { s->power_loss |= (uint64_t)1 << slot; }
        } else if (have_meta2 && seq >= s->acts_from && !in_epoch(s, seq)) {
            v1_new = true;
            if (seq < v1_from) { v1_from = seq; }
            if (seq > v1_to) { v1_to = seq; }
        }
    }
    s->next_seq = meta_seq;
    if (any && max_seq + 1U > s->next_seq) { s->next_seq = max_seq + 1U; }
    s->head = any ? (uint16_t)((max_slot + 1U) % FLS_RING_SLOTS) : 0;
    s->count = (uint16_t)valid;
    s->update = max_update > s->update_floor ? max_update : s->update_floor;
    s->boot = max_boot < UINT16_MAX ? (uint16_t)(max_boot + 1U) : UINT16_MAX;
    if (!have_meta2) {
        s->acts_from = s->next_seq;
        s->meta2_dirty = true;
    }
    if (v1_new) { add_epoch(s, v1_from, v1_to); }

    /* Bursts: the totals, and the open burst, which carries on across power
     * cycles (3.2). */
    uint8_t t[4];
    n = load(s, SILENT_KEY, t, sizeof(t));
    if (n < 0) { return n; }
    if (n == 4) { s->silent_total = get32(t); }
    uint8_t bm[FLS_BMETA_LEN];
    n = load(s, BMETA_KEY, bm, sizeof(bm));
    if (n < 0) { return n; }
    if ((unsigned)n == FLS_BMETA_LEN && bm[0] == BMETA_VERSION) {
        s->open = bm[1] < FLS_BURST_SLOTS ? bm[1] : (uint8_t)NO_BURST;
        s->free_mask = get16(&bm[2]);
        s->requests_total = get32(&bm[4]);
        s->bursts_total = get32(&bm[8]);
        s->next_burst = bm[12] < FLS_BURST_SLOTS ? bm[12] : 0;
    }
    if (s->open != NO_BURST) {
        char name[NAME_LEN];
        burst_name(name, s->open);
        n = load(s, name, s->b.rec, FLS_BURST_LEN);
        if (n < 0) { return n; }
        if ((unsigned)n != FLS_BURST_LEN || s->b.rec[FLS_B_VERSION] != BURST_VERSION ||
            (s->b.rec[FLS_B_CLOSED] != 0 && get32(&s->b.rec[FLS_B_AFTER_SEQ]) != s->next_seq)) {
            /* The metadata points at a burst that an act closed. */
            s->open = NO_BURST;
            memset(&s->b, 0, sizeof(s->b));
        } else {
            /* Closed on flash, but the record of the act that closed it
             * never landed (power was cut between the two writes): a burst
             * ends only with a record of an act, so it carries on. */
            if (s->b.rec[FLS_B_CLOSED] != 0) {
                s->b.rec[FLS_B_CLOSED] = 0;
                s->b.dirty = true;
            }
            sites_name(name, s->open);
            n = load(s, name, s->b.sites, FLS_SITES_LEN);
            if (n < 0) { return n; }
            if (s->b.rec[FLS_B_SITES] > FLS_SITES) { s->b.rec[FLS_B_SITES] = (uint8_t)FLS_SITES; }
        }
    }
    if (new_id) {
        int err = write_meta2(s);
        if (err) { return err; }
    }
    return FLS_OK;
}

int fls_ensure_boot(struct fls *s)
{
    return prelude(s);
}

uint16_t fls_boot(const struct fls *s)
{
    return s->boot;
}

/* ---- reads ------------------------------------------------------------- */

void fls_stats(const struct fls *s, struct fls_stats *out)
{
    out->next_seq = s->next_seq;
    out->boot = s->boot;
    out->count = s->count;
    out->update = s->update;
    out->requests_total = s->requests_total;
    out->silent_total = s->silent_total;
    out->bursts_total = s->bursts_total;
    out->open_burst = s->open;
    memcpy(out->log_id, s->log_id, FLS_LOG_ID_LEN);
}

bool fls_read(const struct fls *s, unsigned index, uint8_t *rec, size_t *len)
{
    if (!s->io || index >= s->count) { return false; }
    unsigned oldest = (s->head + FLS_RING_SLOTS - s->count) % FLS_RING_SLOTS;
    char name[NAME_LEN];
    slot_name(name, REC_PREFIX, (oldest + index) % FLS_RING_SLOTS);
    int n = load(s, name, rec, FLS_REC_LEN);
    if ((unsigned)n == FLS_REC_LEN && rec[0] == REC_VERSION) {
        *len = FLS_REC_LEN;
        return true;
    }
    if ((unsigned)n == FLS_REC_V1_LEN && rec[0] == REC_V1_VERSION) {
        *len = FLS_REC_V1_LEN;
        return true;
    }
    return false;
}

unsigned fls_updated_since(const struct fls *s, uint32_t since, uint32_t *seqs, unsigned cap)
{
    unsigned found = 0;
    for (unsigned i = 0; i < s->count && found < cap; i++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(s, i, rec, &len) && len == FLS_REC_LEN &&
            get32(&rec[FLS_R_UPDATE]) > since) {
            seqs[found++] = get32(&rec[FLS_R_SEQ]);
        }
    }
    return found;
}

bool fls_burst_read(const struct fls *s, unsigned index, uint8_t *rec)
{
    if (!s->io || index >= FLS_BURST_SLOTS || (s->free_mask & (1U << index))) { return false; }
    if (index == s->open) {
        memcpy(rec, s->b.rec, FLS_BURST_LEN);
        return true;
    }
    char name[NAME_LEN];
    burst_name(name, index);
    int n = load(s, name, rec, FLS_BURST_LEN);
    return (unsigned)n == FLS_BURST_LEN && rec[FLS_B_VERSION] == BURST_VERSION;
}

bool fls_sites_read(const struct fls *s, unsigned index, uint8_t *sites, uint8_t *entries)
{
    uint8_t b[FLS_BURST_LEN];
    if (!fls_burst_read(s, index, b)) { return false; }
    *entries = b[FLS_B_SITES] > FLS_SITES ? (uint8_t)FLS_SITES : b[FLS_B_SITES];
    if (index == s->open) {
        memcpy(sites, s->b.sites, FLS_SITES_LEN);
        return true;
    }
    if (*entries == 0) {
        memset(sites, 0, FLS_SITES_LEN);
        return true;
    }
    char name[NAME_LEN];
    sites_name(name, index);
    int n = load(s, name, sites, FLS_SITES_LEN);
    return (unsigned)n == FLS_SITES_LEN;
}

unsigned fls_epochs(const struct fls *s, uint32_t *from, uint32_t *to, uint8_t *merged)
{
    for (unsigned i = 0; i < s->epochs; i++) {
        from[i] = s->epoch_from[i];
        to[i] = s->epoch_to[i];
    }
    *merged = s->merged;
    return s->epochs;
}

/* ---- key slot records at power-up --------------------------------------- */

static bool slot_op(uint8_t op)
{
    return op == FLS_OP_SLOT_CREATE || op == FLS_OP_SLOT_ERASE || op == FLS_OP_SLOT_SELECT;
}

int fls_newest_slot_record(const struct fls *s, struct fls_slot_record *out)
{
    if (!s || !s->io || !out) { return FLS_ERR_INVAL; }
    bool have_cand = false;
    bool have_reset = false;
    bool have_other = false;
    uint32_t reset_seq = 0;
    uint32_t other_seq = 0;
    struct fls_slot_record cand = {0};
    /* Stretches of other firmware, including those whose records have
     * left the ring. */
    for (unsigned i = 0; i < s->epochs; i++) {
        if (!have_other || s->epoch_to[i] > other_seq) {
            other_seq = s->epoch_to[i];
            have_other = true;
        }
    }
    /* Only the store's live window: the `count` places before the head,
     * where rec_slot (and so fls_set_result) finds a record by its number.
     * A record left outside it by a missing entry could not be rewritten,
     * and would refuse every key slot change until the ring came round. */
    for (unsigned back = 1; back <= s->count && back <= FLS_RING_SLOTS; back++) {
        const unsigned slot = (s->head + FLS_RING_SLOTS - back) % FLS_RING_SLOTS;
        const uint32_t place_seq = s->next_seq - back; /* the number rec_slot gives this place */
        uint8_t rec[FLS_REC_LEN];
        char name[NAME_LEN];
        slot_name(name, REC_PREFIX, slot);
        int n = load(s, name, rec, sizeof(rec));
        if (n < 0) { return n; }
        const bool v2 = (unsigned)n == FLS_REC_LEN && rec[0] == REC_VERSION;
        const bool v1 = (unsigned)n == FLS_REC_V1_LEN && rec[0] == REC_V1_VERSION;
        if (!v1 && !v2) { continue; } /* a missing entry: nothing to check there */
        const uint32_t seq = get32(&rec[FLS_R_SEQ]);
        if (v1 || in_epoch(s, seq) || seq != place_seq) {
            /* Other firmware's, or a record whose number is not its
             * place's: nothing at or before it is checked, so a record it
             * may stand for is never judged by an older one. */
            const uint32_t bound = seq > place_seq ? seq : place_seq;
            if (!have_other || bound > other_seq) {
                other_seq = bound;
                have_other = true;
            }
            continue;
        }
        const uint8_t op = rec[FLS_R_OP];
        if (op == FLS_OP_RESET) {
            if (!have_reset || seq > reset_seq) {
                reset_seq = seq;
                have_reset = true;
            }
        } else if (slot_op(op) && (rec[FLS_R_FLAGS] & FLS_FLAG_BOOT) == 0U) {
            if (!have_cand || seq > cand.seq) {
                cand.seq = seq;
                cand.op = op;
                cand.result = rec[FLS_R_RESULT];
                cand.layout = rec[FLS_R_SITE];
                cand.occupied = rec[FLS_R_SITE + 1];
                cand.active = rec[FLS_R_SITE + 2];
                have_cand = true;
            }
        }
    }
    if (!have_cand || cand.seq < s->acts_from || (have_reset && cand.seq <= reset_seq) ||
        (have_other && cand.seq <= other_seq)) {
        return 0;
    }
    *out = cand;
    return 1;
}

int fls_confirm_slot_record(struct fls *s, uint8_t occupied, uint8_t active, uint32_t now_ms,
                            uint32_t *rewritten)
{
    if (rewritten) { *rewritten = UINT32_MAX; }
    struct fls_slot_record r;
    int found = fls_newest_slot_record(s, &r);
    if (found <= 0) { return found; }
    /* A layout this firmware does not know is left as it is. */
    if (r.result != 0U || r.layout != FLS_SLOT_LAYOUT ||
        (r.occupied == occupied && r.active == active)) {
        return FLS_OK;
    }
    int err = fls_set_result(s, r.seq, FLS_RESULT_OTHER, now_ms);
    if (err) { return err; }
    if (rewritten) { *rewritten = r.seq; }
    return FLS_OK;
}

/* ---- development ------------------------------------------------------- */

int fls_clear(struct fls *s)
{
    if (!s->io->del) { return FLS_ERR_INVAL; }
    int err = prelude(s);
    if (err) { return err; }
    char name[NAME_LEN];
    for (unsigned i = 0; i < FLS_RING_SLOTS; i++) {
        slot_name(name, REC_PREFIX, i);
        (void)s->io->del(s->io->ctx, name);
    }
    for (unsigned i = 0; i < FLS_BURST_SLOTS; i++) {
        burst_name(name, i);
        (void)s->io->del(s->io->ctx, name);
        sites_name(name, i);
        (void)s->io->del(s->io->ctx, name);
    }
    s->head = 0;
    s->count = 0;
    s->power_loss = 0;
    s->session_open = false;
    s->acts_from = s->next_seq;
    s->update_floor = s->update;
    s->open = NO_BURST;
    s->free_mask = 0;
    s->next_burst = 0;
    memset(&s->b, 0, sizeof(s->b));
    /* An emptied log is a new log to the phone. */
    err = new_log_id(s);
    if (!err) { err = write_meta2(s); }
    int err2 = write_bmeta(s, NO_BURST, 0, s->bursts_total, 0);
    int err3 = write_meta(s);
    return err ? err : (err2 ? err2 : err3);
}
