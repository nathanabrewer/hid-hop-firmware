/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host model of the sign-in log store (src/fido_log_store.c), built and run
 * by scripts/check_fido_log.sh with the system compiler.
 *
 * The store runs against a fake settings store that keeps entries in RAM,
 * counts every write by key, fails a chosen write, or cuts the power at a
 * chosen write (before or after the write lands). A power cut ends the
 * run; the test then powers the store up again from what is on the fake
 * flash, as the device would. The cases are those of section 6 of
 * docs/AUDIT-LOG-TOUCHLESS.md and of the security review's list for the
 * code. Every site, PIN and request here is invented.
 */
#include "fido_log_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond) \
    do { \
        checks++; \
        if (!(cond)) { \
            failures++; \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        } \
    } while (0)

/* ---- fake settings store ---------------------------------------------- */

#define FAKE_ENTRIES 160
#define FAKE_MAX_LEN 300
#define ATE 8U /* bytes of NVS allocation entry per write */

enum key_kind { K_RING, K_META, K_META2, K_BURST, K_SITES, K_BMETA, K_SILENT, K_OTHER, K_KINDS };

struct entry {
    char name[24];
    uint8_t data[FAKE_MAX_LEN];
    size_t len;
    bool used;
};

struct phone;

struct fake {
    struct entry e[FAKE_ENTRIES];
    long attempts;      /* save calls this power-up */
    long fail_at;       /* this attempt returns an error, nothing lands */
    long cut_at;        /* power is cut at this attempt */
    bool cut_lands;     /* the cut attempt's write lands first */
    bool dead;          /* power is gone */
    bool loads_fail;    /* every read returns an error */
    unsigned long writes[K_KINDS];
    unsigned long bytes;
    struct phone *phone;
    struct fls *store;
};

static enum key_kind kind_of(const char *name)
{
    if (!strncmp(name, "fido/log/", 9)) { return K_RING; }
    if (!strcmp(name, "fido/logmeta")) { return K_META; }
    if (!strcmp(name, "fido/logmeta2")) { return K_META2; }
    if (!strncmp(name, "fido/burst/", 11)) { return K_BURST; }
    if (!strncmp(name, "fido/bsites/", 12)) { return K_SITES; }
    if (!strcmp(name, "fido/bmeta")) { return K_BMETA; }
    if (!strcmp(name, "fido/silent")) { return K_SILENT; }
    return K_OTHER;
}

static struct entry *find(struct fake *f, const char *name)
{
    for (unsigned i = 0; i < FAKE_ENTRIES; i++) {
        if (f->e[i].used && !strcmp(f->e[i].name, name)) { return &f->e[i]; }
    }
    return NULL;
}

static void put(struct fake *f, const char *name, const void *data, size_t len)
{
    struct entry *e = find(f, name);
    for (unsigned i = 0; !e && i < FAKE_ENTRIES; i++) {
        if (!f->e[i].used) {
            e = &f->e[i];
            e->used = true;
            snprintf(e->name, sizeof(e->name), "%s", name);
        }
    }
    if (!e || len > FAKE_MAX_LEN) {
        printf("fake store full\n");
        exit(2);
    }
    memcpy(e->data, data, len);
    e->len = len;
}

static int fake_save(void *ctx, const char *name, const void *data, size_t len)
{
    struct fake *f = ctx;
    long n = f->attempts++;
    if (f->dead) { return -5; }
    if (n == f->cut_at) {
        if (f->cut_lands) {
            put(f, name, data, len);
            f->writes[kind_of(name)]++;
        }
        f->dead = true;
        return -5;
    }
    if (n == f->fail_at) { return -5; }
    put(f, name, data, len);
    f->writes[kind_of(name)]++;
    f->bytes += len + ATE;
    return 0;
}

static int fake_load(void *ctx, const char *name, void *buf, size_t cap)
{
    struct fake *f = ctx;
    if (f->loads_fail) { return -5; }
    struct entry *e = find(f, name);
    if (!e) { return 0; }
    memcpy(buf, e->data, e->len < cap ? e->len : cap);
    return (int)e->len;
}

/* A delete is a write to flash too: it can be cut or fail. */
static int fake_del(void *ctx, const char *name)
{
    struct fake *f = ctx;
    long n = f->attempts++;
    if (f->dead) { return -5; }
    struct entry *e = find(f, name);
    if (n == f->cut_at) {
        if (f->cut_lands && e) { e->used = false; }
        f->dead = true;
        return -5;
    }
    if (n == f->fail_at) { return -5; }
    if (e) {
        e->used = false;
        f->bytes += ATE;
    }
    return 0;
}

static unsigned long total_writes(const struct fake *f)
{
    unsigned long t = 0;
    for (unsigned k = 0; k < K_KINDS; k++) { t += f->writes[k]; }
    return t;
}

/* ---- the phone: keeps every record it was shown ------------------------ */

#define PHONE_MAX 512

struct phone {
    bool held[PHONE_MAX];
    uint8_t rec[PHONE_MAX][FLS_REC_LEN];
    uint32_t last_update;  /* highest update counter seen */
    unsigned pushes;
};

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static void phone_take(struct phone *p, const uint8_t *rec)
{
    uint32_t seq = get32(&rec[FLS_R_SEQ]);
    if (seq >= PHONE_MAX) { return; }
    uint32_t upd = get32(&rec[FLS_R_UPDATE]);
    if (!p->held[seq] || get32(&p->rec[seq][FLS_R_UPDATE]) < upd) {
        memcpy(p->rec[seq], rec, FLS_REC_LEN);
        p->held[seq] = true;
    }
    if (upd > p->last_update) { p->last_update = upd; }
}

/* A push carries the whole record (a phone that announced the new format). */
static void fake_event(void *ctx, enum fls_event what, uint32_t id)
{
    struct fake *f = ctx;
    if (what != FLS_EV_RECORD || !f->phone || !f->store) { return; }
    for (unsigned i = 0; i < f->store->count; i++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(f->store, i, rec, &len) && len == FLS_REC_LEN && get32(&rec[FLS_R_SEQ]) == id) {
            phone_take(f->phone, rec);
            f->phone->pushes++;
        }
    }
}

/* A sync without pushes: the stats, then the records updated since the last
 * counter seen, then any record not yet held. */
static void phone_sync(struct phone *p, struct fls *s)
{
    struct fls_stats st;
    fls_stats(s, &st);
    if (st.update > p->last_update) {
        uint32_t seqs[FLS_RING_SLOTS];
        unsigned n = fls_updated_since(s, p->last_update, seqs, FLS_RING_SLOTS);
        for (unsigned i = 0; i < n; i++) {
            for (unsigned j = 0; j < s->count; j++) {
                uint8_t rec[FLS_REC_LEN];
                size_t len;
                if (fls_read(s, j, rec, &len) && len == FLS_REC_LEN && get32(&rec[FLS_R_SEQ]) == seqs[i]) {
                    phone_take(p, rec);
                }
            }
        }
    }
    for (unsigned j = 0; j < s->count; j++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(s, j, rec, &len) && len == FLS_REC_LEN) { phone_take(p, rec); }
    }
}

/* Every record in the ring is held by the phone exactly as it is. */
static bool phone_matches(const struct phone *p, struct fls *s)
{
    for (unsigned j = 0; j < s->count; j++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (!fls_read(s, j, rec, &len) || len != FLS_REC_LEN) { continue; }
        uint32_t seq = get32(&rec[FLS_R_SEQ]);
        if (seq >= PHONE_MAX || !p->held[seq] || memcmp(p->rec[seq], rec, FLS_REC_LEN) != 0) {
            return false;
        }
    }
    return true;
}

/* ---- a device: the fake flash, the store and its clock ---------------- */

/* Not random, but never the same twice, which is what the tests need; it
 * can be made to fail. */
static bool random_fails;
static int fake_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    static uint32_t state = 0x9e3779b9U;
    if (random_fails) { return -5; }
    for (size_t i = 0; i < len; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = (uint8_t)state;
    }
    return 0;
}

struct dev {
    struct fake f;
    struct fls_io io;
    struct fls s;
    uint32_t now;
};

static void dev_new(struct dev *d)
{
    memset(d, 0, sizeof(*d));
    d->f.fail_at = -1;
    d->f.cut_at = -1;
    d->io.save = fake_save;
    d->io.load = fake_load;
    d->io.del = fake_del;
    d->io.event = fake_event;
    d->io.random = fake_random;
    d->io.ctx = &d->f;
    d->f.store = &d->s;
}

/* Power up from what is on flash. The clock starts again at 0. */
static void dev_power_up(struct dev *d)
{
    d->f.dead = false;
    d->f.attempts = 0;
    d->f.fail_at = -1;
    d->f.cut_at = -1;
    d->now = 0;
    int rc = fls_init(&d->s, &d->io);
    if (rc) {
        printf("fls_init failed (%d)\n", rc);
        exit(2);
    }
}

static void site_of(uint8_t out[32], unsigned n)
{
    for (unsigned i = 0; i < 32; i++) { out[i] = (uint8_t)(0x40U + n * 7U + i); }
}

static struct fls_act act_of(uint8_t op, unsigned site)
{
    struct fls_act a;
    memset(&a, 0, sizeof(a));
    a.op = op;
    a.slot = 0;
    a.flags = FLS_SIGNED_UP;
    a.auth = FLS_AUTH_PRESS;
    a.signed_bits = FLS_SIGNED_UP;
    site_of(a.site, site);
    return a;
}

static struct fls_req req_of(uint8_t kind, unsigned site)
{
    struct fls_req r;
    memset(&r, 0, sizeof(r));
    r.kind = kind;
    if (site) {
        r.has_site = true;
        site_of(r.site, site);
    }
    if (kind == FLS_K_SILENT_TOKEN) { r.signed_bits = FLS_SIGNED_UV; }
    return r;
}

/* A request, holding it while the store asks for a short wait (as the
 * transport does with keepalives). */
static int request_held(struct dev *d, struct fls_req r)
{
    for (int tries = 0; tries < 4; tries++) {
        uint32_t wait = 0;
        int rc = fls_request(&d->s, &r, d->now, &wait);
        if (rc != FLS_WAIT) { return rc; }
        if (wait == 0 || wait > FLS_HOLD_MAX_MS) { return -100; }
        d->now += wait;
    }
    return -101;
}

static bool ring_has(struct fls *s, uint32_t seq, uint8_t op, unsigned site)
{
    uint8_t want[32];
    site_of(want, site);
    for (unsigned j = 0; j < s->count; j++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(s, j, rec, &len) && get32(&rec[FLS_R_SEQ]) == seq) {
            return rec[FLS_R_OP] == op && !memcmp(&rec[FLS_R_SITE], want, 32);
        }
    }
    return false;
}

/* Is `site` (with these list flags) in the site list of any burst? */
static bool site_listed(struct fls *s, unsigned site, uint8_t flags)
{
    uint8_t want[32];
    site_of(want, site);
    for (unsigned i = 0; i < FLS_BURST_SLOTS; i++) {
        uint8_t sites[FLS_SITES_LEN];
        uint8_t n = 0;
        if (!fls_sites_read(s, i, sites, &n)) { continue; }
        for (unsigned k = 0; k < n; k++) {
            const uint8_t *e = &sites[k * FLS_SITE_LEN];
            if (!memcmp(&e[FLS_S_SITE], want, 32) && e[FLS_S_FLAGS] == flags) { return true; }
        }
    }
    return false;
}

/* Or folded into the record of a sign-in to that site (3.4): only
 * signatures without the user-verified bit or a token are ever folded. */
static bool site_folded(struct fls *s, unsigned site)
{
    uint8_t want[32];
    site_of(want, site);
    for (unsigned j = 0; j < s->count; j++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(s, j, rec, &len) && len == FLS_REC_LEN && rec[FLS_R_OP] == FLS_OP_SIGN_IN &&
            rec[FLS_R_SILENT] > 0 && !memcmp(&rec[FLS_R_SITE], want, 32)) {
            return true;
        }
    }
    return false;
}

/* ---- tests ------------------------------------------------------------- */

static void test_ring_and_recovery(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    CHECK(d.s.boot == 1);
    /* A new log writes its identity once, and nothing else, at power-up. */
    CHECK(total_writes(&d.f) == 1 && d.f.writes[K_META2] == 1);

    uint32_t seq[5];
    for (unsigned i = 0; i < 5; i++) {
        struct fls_act a = act_of(FLS_OP_SIGN_IN, i + 1);
        d.now += 1000;
        CHECK(fls_act(&d.s, &a, d.now, &seq[i]) == FLS_OK);
        CHECK(seq[i] == i);
    }
    CHECK(fls_more(&d.s, seq[2], d.now) == FLS_OK);
    CHECK(fls_more(&d.s, seq[2], d.now) == FLS_OK);
    struct fls_stats st;
    fls_stats(&d.s, &st);
    CHECK(st.next_seq == 5 && st.count == 5 && st.update == 7);

    /* The metadata is a hint: spoil it, and power up again. */
    uint8_t stale[FLS_META_LEN] = {0};
    stale[4] = 1; /* boot 1, sequence 0, head 0, count 0 */
    put(&d.f, "fido/logmeta", stale, sizeof(stale));
    dev_power_up(&d);
    fls_stats(&d.s, &st);
    /* The counter resumes at its saved floor, never below the ring's. */
    CHECK(st.next_seq == 5 && st.count == 5 && st.update >= 7 && st.boot == 2);
    uint8_t rec[FLS_REC_LEN];
    size_t len;
    CHECK(fls_read(&d.s, 2, rec, &len) && len == FLS_REC_LEN && get32(&rec[FLS_R_COUNT]) == 2);

    /* A power-up with no write leaves no trace and costs no write... */
    unsigned long before = total_writes(&d.f);
    dev_power_up(&d);
    dev_power_up(&d);
    CHECK(total_writes(&d.f) == before);
    CHECK(d.s.boot == 2);
    /* ...and the boot counter goes on flash before the first record. */
    struct fls_act a = act_of(FLS_OP_REGISTER, 9);
    uint32_t s6;
    CHECK(fls_act(&d.s, &a, 10, &s6) == FLS_OK && s6 == 5);
    struct entry *m = find(&d.f, "fido/logmeta");
    CHECK(m && get16(&m->data[4]) == 2);
    CHECK(fls_read(&d.s, 5, rec, &len) && get16(&rec[FLS_R_BOOT]) == 2);

    /* An update in place can change only the result and bytes 47 on. */
    uint8_t before_rec[FLS_REC_LEN];
    CHECK(fls_read(&d.s, 5, before_rec, &len));
    CHECK(fls_set_result(&d.s, 5, 0x2f, 20) == FLS_OK);
    CHECK(fls_read(&d.s, 5, rec, &len));
    CHECK(rec[FLS_R_RESULT] == 0x2f);
    CHECK(!memcmp(rec, before_rec, FLS_R_RESULT));
    CHECK(!memcmp(&rec[FLS_R_RESULT + 1], &before_rec[FLS_R_RESULT + 1], FLS_R_UPDATE - FLS_R_RESULT - 1));
    CHECK(get32(&rec[FLS_R_UPDATE]) > get32(&before_rec[FLS_R_UPDATE]));
    CHECK(fls_more(&d.s, 99, 20) == FLS_ERR_GONE);
}

/* The phone's clock anchor writes the boot counter first if nothing else
 * has in this power-up, so the anchor carries a number that is on flash. */
static void test_anchor_first(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    CHECK(fls_ensure_boot(&d.s) == 0);
    struct entry *m = find(&d.f, "fido/logmeta");
    CHECK(m && get16(&m->data[4]) == 1);
    unsigned long w = total_writes(&d.f);
    CHECK(fls_ensure_boot(&d.s) == 0);
    CHECK(total_writes(&d.f) == w);
    dev_power_up(&d);
    CHECK(d.s.boot == 2);
    d.f.fail_at = 0;
    CHECK(fls_ensure_boot(&d.s) != 0); /* the anchor is not saved then */
    CHECK(fls_ensure_boot(&d.s) == 0);
    m = find(&d.f, "fido/logmeta");
    CHECK(m && get16(&m->data[4]) == 2);
}

static void test_sessions(void)
{
    static struct dev d;
    static struct phone p;
    memset(&p, 0, sizeof(p));
    dev_new(&d);
    d.f.phone = &p;
    dev_power_up(&d);
    struct fls_act a = act_of(FLS_OP_SESSION, 3);
    uint32_t seq;
    CHECK(fls_session_open(&d.s, &a, 100, &seq) == FLS_OK);
    unsigned long ring = d.f.writes[K_RING];
    CHECK(fls_session_sign(&d.s, 200) == FLS_OK); /* written: the first */
    CHECK(d.f.writes[K_RING] == ring + 1);
    /* Signatures 2 to 61, a second apart: written before 2, 4, 8, 16 and 32
     * (the last at t = 30300), so the record never shows half or fewer. */
    for (uint32_t t = 300; t < 60000; t += 1000) {
        CHECK(fls_session_sign(&d.s, t) == FLS_OK);
        uint8_t now_rec[FLS_REC_LEN];
        size_t now_len;
        CHECK(fls_read(&d.s, 0, now_rec, &now_len));
        CHECK(2U * get32(&now_rec[FLS_R_COUNT]) > d.s.session_count);
    }
    CHECK(d.f.writes[K_RING] == ring + 6);
    CHECK(fls_session_sign(&d.s, 60300) == FLS_OK); /* 62: neither rule */
    CHECK(d.f.writes[K_RING] == ring + 6);
    CHECK(fls_session_sign(&d.s, 90300) == FLS_OK); /* 63: a minute after 32 */
    CHECK(d.f.writes[K_RING] == ring + 7);
    CHECK(fls_session_close(&d.s, FLS_SESS_CLOSED, 91000) == FLS_OK);
    struct fls_stats st;
    fls_stats(&d.s, &st);
    CHECK(st.count == 1); /* one record for the whole session */
    uint8_t rec[FLS_REC_LEN];
    size_t len;
    CHECK(fls_read(&d.s, 0, rec, &len));
    CHECK(rec[FLS_R_SESSION] == FLS_SESS_CLOSED && get32(&rec[FLS_R_COUNT]) == 63);
    CHECK(phone_matches(&p, &d.s));

    /* An open session found at power-up ends by power loss, marked with the
     * next write; a phone without pushes sees it through the counter. */
    a = act_of(FLS_OP_SESSION, 4);
    CHECK(fls_session_open(&d.s, &a, 70000, &seq) == FLS_OK);
    CHECK(fls_session_sign(&d.s, 70100) == FLS_OK);
    d.f.phone = NULL;
    dev_power_up(&d);
    CHECK(d.s.power_loss != 0);
    struct fls_act b = act_of(FLS_OP_SIGN_IN, 5);
    uint32_t s2;
    CHECK(fls_act(&d.s, &b, 10, &s2) == FLS_OK);
    CHECK(fls_read(&d.s, 1, rec, &len) && rec[FLS_R_SESSION] == FLS_SESS_POWER_LOSS);
    CHECK(get32(&rec[FLS_R_COUNT]) == 1);
    phone_sync(&p, &d.s);
    CHECK(phone_matches(&p, &d.s));

    /* The ring coming round to an open session ends it there, with its
     * count on flash (pushed) before the slot is reused. */
    d.f.phone = &p;
    a = act_of(FLS_OP_SESSION, 6);
    CHECK(fls_session_open(&d.s, &a, 20, &seq) == FLS_OK);
    CHECK(fls_session_sign(&d.s, 30) == FLS_OK);
    CHECK(fls_session_sign(&d.s, 40) == FLS_OK);
    int rc = FLS_OK;
    unsigned acts = 0;
    while (rc == FLS_OK && acts < 70) {
        struct fls_act x = act_of(FLS_OP_SIGN_IN, 7);
        uint32_t sx;
        rc = fls_act(&d.s, &x, 100 + acts, &sx);
        acts++;
    }
    CHECK(rc == FLS_SESSION_ENDED);
    CHECK(acts == FLS_RING_SLOTS);
    CHECK(!d.s.session_open);
    CHECK(seq < PHONE_MAX && p.held[seq] && p.rec[seq][FLS_R_SESSION] == FLS_SESS_RING &&
          get32(&p.rec[seq][FLS_R_COUNT]) == 2);
    CHECK(fls_session_sign(&d.s, 500) == FLS_ERR_INVAL);
}

/* Bursts, the site list, and only the 4-byte total for a repeat. */
static void test_bursts(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK);
    d.now = 1000;
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 2)) == FLS_OK);
    struct fls_stats st;
    fls_stats(&d.s, &st);
    CHECK(st.open_burst == 0 && st.bursts_total == 1 && st.requests_total == 1);
    CHECK(d.f.writes[K_BURST] == 1 && d.f.writes[K_BMETA] == 1);

    d.now += 10;
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 2)) == FLS_OK);
    CHECK(d.f.writes[K_SITES] == 1 && d.f.writes[K_SILENT] == 1);
    CHECK(site_listed(&d.s, 2, 0));
    unsigned long w = total_writes(&d.f);
    d.now += 10;
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 2)) == FLS_OK);
    CHECK(total_writes(&d.f) == w + 1 && d.f.writes[K_SILENT] == 2);
    /* The same site with the user-verified bit signed is a new entry. */
    struct fls_req uv = req_of(FLS_K_SILENT, 2);
    uv.signed_bits = FLS_SIGNED_UV;
    d.now += 10;
    CHECK(request_held(&d, uv) == FLS_OK);
    CHECK(site_listed(&d.s, 2, FLS_SITE_UV));
    CHECK(d.f.writes[K_SITES] == 2);

    /* Errors within a minute cost one write, for the first of their kind
     * (a kind the burst has seen is a fact on flash at once); a minute on,
     * one more. */
    w = total_writes(&d.f);
    for (unsigned i = 0; i < 50; i++) {
        d.now += 100;
        CHECK(request_held(&d, req_of(FLS_K_SIGN_IN, 3)) == FLS_OK);
    }
    CHECK(total_writes(&d.f) == w + 1);
    d.now += FLS_FLUSH_MS;
    CHECK(request_held(&d, req_of(FLS_K_SIGN_IN, 3)) == FLS_OK);
    CHECK(total_writes(&d.f) == w + 3); /* the burst and its metadata */
    CHECK(d.f.writes[K_RING] == 1);     /* the ring holds acts only */

    /* An act closes the burst: written closed, before the act's record. */
    a = act_of(FLS_OP_SIGN_IN, 1);
    CHECK(fls_act(&d.s, &a, d.now + 10, &seq) == FLS_OK);
    fls_stats(&d.s, &st);
    CHECK(st.open_burst == 0xFF);
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b));
    CHECK(b[FLS_B_CLOSED] == 1 && get32(&b[FLS_B_ANSWERED]) == 55 && b[FLS_B_SITES] == 2);
    CHECK(get32(&b[FLS_B_AFTER_SEQ]) == 1);
}

/* 3.4: ordinary checks before a sign-in fold into its record. */
static void test_fold(void)
{
    /* Note for whoever changes the fold rules: today every token signature
     * also signs the user-verified bit, so the rule that keeps UV
     * signatures out of a fold also keeps token signatures out. The token
     * rule (FLS_K_SILENT_TOKEN not foldable) is redundant now, and a test
     * that removes it alone still passes. Keep both rules. */
    static struct dev d;
    struct fls_stats st;
    uint32_t seq;
    uint8_t rec[FLS_REC_LEN];
    size_t len;

    dev_new(&d);
    dev_power_up(&d);
    d.now = 5000;
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 8)) == FLS_OK);
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 8)) == FLS_OK);
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 8)) == FLS_OK);
    CHECK(request_held(&d, req_of(FLS_K_PIN_REQUEST, 0)) == FLS_OK);
    fls_outcome(&d.s, FLS_K_PIN_TOKEN, 0, d.now);
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 8);
    CHECK(fls_act(&d.s, &a, d.now + 20000, &seq) == FLS_OK);
    CHECK(fls_read(&d.s, 0, rec, &len));
    CHECK(rec[FLS_R_CHECKS] == 1 && rec[FLS_R_SILENT] == 2);
    fls_stats(&d.s, &st);
    CHECK(st.open_burst == 0xFF && st.bursts_total == 1 && (d.s.free_mask & 1U));
    CHECK(!fls_burst_read(&d.s, 0, rec)); /* the freed slot is not shown */
    /* The next burst reuses the freed slot. */
    d.now += 30000;
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 8)) == FLS_OK);
    fls_stats(&d.s, &st);
    CHECK(st.open_burst == 0 && d.s.free_mask == 0 && st.bursts_total == 2);

    /* Not folded: a token, another site, more than four signatures, or
     * more than a minute. Each keeps its burst. */
    a = act_of(FLS_OP_SIGN_IN, 9);
    CHECK(fls_act(&d.s, &a, d.now, &seq) == FLS_OK); /* other site: kept */
    fls_stats(&d.s, &st);
    CHECK(d.s.free_mask == 0);
    CHECK(fls_read(&d.s, 1, rec, &len) && rec[FLS_R_CHECKS] == 0);

    d.now += 1000;
    CHECK(request_held(&d, req_of(FLS_K_SILENT_TOKEN, 9)) == FLS_OK);
    CHECK(fls_act(&d.s, &a, d.now + 10, &seq) == FLS_OK);
    CHECK(d.s.free_mask == 0);
    CHECK(fls_read(&d.s, 2, rec, &len) && rec[FLS_R_SILENT] == 0);

    d.now += 1000;
    for (unsigned i = 0; i < 5; i++) { CHECK(request_held(&d, req_of(FLS_K_SILENT, 9)) == FLS_OK); }
    CHECK(fls_act(&d.s, &a, d.now + 10, &seq) == FLS_OK);
    CHECK(d.s.free_mask == 0);

    d.now += 1000;
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 9)) == FLS_OK);
    CHECK(fls_act(&d.s, &a, d.now + FLS_FOLD_WINDOW_MS + 1, &seq) == FLS_OK);
    CHECK(d.s.free_mask == 0);

    d.now += 70000;
    struct fls_req uv = req_of(FLS_K_SILENT, 9);
    uv.signed_bits = FLS_SIGNED_UV;
    CHECK(request_held(&d, uv) == FLS_OK);
    CHECK(fls_act(&d.s, &a, d.now + 10, &seq) == FLS_OK);
    CHECK(d.s.free_mask == 0);
    fls_stats(&d.s, &st);
    CHECK(st.bursts_total == 6);
}

/* A ninth distinct silent site waits for an act (3.2). */
static void test_ninth_site(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    d.now = 100;
    for (unsigned i = 0; i < 8; i++) {
        d.now += 70000; /* past any back-off */
        CHECK(request_held(&d, req_of(FLS_K_SILENT, 20 + i)) == FLS_OK);
    }
    d.now += 70000;
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 40)) == FLS_REFUSED);
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 20)) == FLS_OK); /* listed: allowed */
    for (unsigned i = 0; i < 8; i++) { CHECK(site_listed(&d.s, 20 + i, 0)); }
    CHECK(!site_listed(&d.s, 40, 0));
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &a, d.now, &seq) == FLS_OK);
    d.now += 10;
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 40)) == FLS_OK);
    CHECK(site_listed(&d.s, 40, 0));
}

/* The power-up gate: n rises only with a write, falls only with an act; a
 * software restart and a power cut are the same to it. */
static void test_gate(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 2)) == FLS_OK); /* n = 1: no wait */
    CHECK(d.now == 0);
    dev_power_up(&d); /* restarts with no request do not raise n */
    dev_power_up(&d);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req r = req_of(FLS_K_NO_CREDS, 2);
    CHECK(fls_request(&d.s, &r, 0, &wait) == FLS_WAIT && wait == 2000); /* n = 2 */
    CHECK(fls_request(&d.s, &r, 2000, &wait) == FLS_OK);
    uint32_t expect[] = {4000, 8000, 16000, 32000, 64000, 64000, 64000};
    for (unsigned i = 0; i < sizeof(expect) / sizeof(expect[0]); i++) {
        dev_power_up(&d);
        CHECK(fls_request(&d.s, &r, 0, &wait) == FLS_REFUSED);
        CHECK(fls_request(&d.s, &r, expect[i] - 1, &wait) == FLS_WAIT && wait == 1);
        CHECK(fls_request(&d.s, &r, expect[i], &wait) == FLS_OK);
    }
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b) && get16(&b[FLS_B_POWER_CYCLES]) == 9);
    /* An act ends it: the next burst starts at n = 1. */
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &a, 70000, &seq) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_request(&d.s, &r, 0, &wait) == FLS_OK);
}

/* A request that timed out or was cancelled is already over: the gate
 * cannot hold it, so it is counted as refused in the open burst. */
static void test_ended(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req r = req_of(FLS_K_TIMED_OUT, 2);
    r.ended = true;
    CHECK(fls_request(&d.s, &r, 0, &wait) == FLS_OK); /* n = 1: counted */
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b) && get32(&b[FLS_B_ANSWERED]) == 1);
    CHECK(get16(&b[FLS_B_OPS]) & (1U << FLS_K_TIMED_OUT));
    dev_power_up(&d); /* n = 2: a 2 s gate */
    r.kind = FLS_K_CANCELLED;
    CHECK(fls_request(&d.s, &r, 1000, &wait) == FLS_REFUSED && wait == 0);
    CHECK(fls_burst_read(&d.s, 0, b) && get16(&b[FLS_B_REFUSED]) == 1);
    CHECK(fls_request(&d.s, &r, 2000, &wait) == FLS_OK);
    CHECK(fls_burst_read(&d.s, 0, b) && get32(&b[FLS_B_ANSWERED]) == 2);
    CHECK(get16(&b[FLS_B_OPS]) & (1U << FLS_K_CANCELLED));
}

/* What a burst has seen is on flash before the reply: a restart a moment
 * later loses no kind of request (review C1). A failed write of a new kind
 * fails the request and changes nothing; fls_flush keeps the counts before
 * a software restart. */
static void test_ops_on_flash(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req pr = req_of(FLS_K_PIN_REQUEST, 0);
    struct fls_req lr = req_of(FLS_K_LISTED, 0);
    CHECK(fls_request(&d.s, &pr, 0, &wait) == FLS_OK);
    CHECK(fls_outcome(&d.s, FLS_K_PIN_TOKEN, 0, 10) == FLS_OK);
    CHECK(fls_request(&d.s, &lr, 20, &wait) == FLS_OK);
    CHECK(fls_request(&d.s, &lr, 30, &wait) == FLS_OK); /* a kind seen: RAM */
    dev_power_up(&d);
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b));
    CHECK(get16(&b[FLS_B_OPS]) & (1U << FLS_K_PIN_TOKEN));
    CHECK(get16(&b[FLS_B_OPS]) & (1U << FLS_K_LISTED));
    CHECK(get32(&b[FLS_B_ANSWERED]) == 2);

    CHECK(fls_request(&d.s, &pr, 2000, &wait) == FLS_OK); /* n = 2 */
    d.f.fail_at = d.f.attempts;
    CHECK(fls_outcome(&d.s, FLS_K_WRONG_PIN, 0x31, 2010) < 0);
    d.f.fail_at = -1;
    CHECK(fls_burst_read(&d.s, 0, b) && !(get16(&b[FLS_B_OPS]) & (1U << FLS_K_WRONG_PIN)));
    CHECK(fls_outcome(&d.s, FLS_K_WRONG_PIN, 0x31, 2020) == FLS_OK);

    CHECK(fls_request(&d.s, &lr, 2030, &wait) == FLS_OK);
    CHECK(fls_burst_read(&d.s, 0, b));
    uint32_t answered = get32(&b[FLS_B_ANSWERED]);
    CHECK(fls_flush(&d.s, 2040) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_burst_read(&d.s, 0, b) && get32(&b[FLS_B_ANSWERED]) == answered);
    CHECK(get16(&b[FLS_B_OPS]) & (1U << FLS_K_WRONG_PIN));
}

/* The per-site counts of silent signatures survive the burst's close and a
 * flush (review C2). */
static void test_site_counts_kept(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req sr = req_of(FLS_K_SILENT, 3);
    for (uint32_t t = 0; t < 3; t++) { CHECK(fls_request(&d.s, &sr, t, &wait) == FLS_OK); }
    uint8_t sites[FLS_SITES_LEN];
    uint8_t n = 0;
    CHECK(fls_sites_read(&d.s, 0, sites, &n) && n == 1 && get16(&sites[FLS_S_COUNT]) == 3);
    CHECK(fls_flush(&d.s, 5) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_sites_read(&d.s, 0, sites, &n) && n == 1 && get16(&sites[FLS_S_COUNT]) == 3);
    CHECK(fls_request(&d.s, &sr, 2000, &wait) == FLS_OK); /* n = 2 */
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 5); /* another site: closes it */
    uint32_t seq = 0;
    CHECK(fls_act(&d.s, &a, 2010, &seq) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_sites_read(&d.s, 0, sites, &n) && n == 1 && get16(&sites[FLS_S_COUNT]) == 4);
}

/* A burst that begins in a used slot never shows another burst's sites,
 * whichever of its writes a power cut stops (review C14). Every burst here
 * holds silent signatures only, so its list starts with its first site. */
static void test_reused_slot_list(void)
{
    static struct dev d;
    unsigned wrong = 0, runs = 0;
    for (int lands = 0; lands < 2; lands++) {
        for (long k = 0; k < 6; k++) {
            dev_new(&d);
            dev_power_up(&d);
            uint32_t wait = 0, seq = 0;
            struct fls_act a = act_of(FLS_OP_SIGN_IN, 99); /* another site: not folded */
            for (unsigned i = 0; i < FLS_BURST_SLOTS; i++) {
                struct fls_req sr = req_of(FLS_K_SILENT, 10U + i);
                CHECK(fls_request(&d.s, &sr, d.now, &wait) == FLS_OK);
                CHECK(fls_act(&d.s, &a, d.now + 1, &seq) == FLS_OK);
                d.now += 10;
            }
            struct fls_req sr = req_of(FLS_K_SILENT, 50);
            d.f.cut_lands = lands != 0;
            d.f.cut_at = d.f.attempts + k;
            (void)fls_request(&d.s, &sr, d.now, &wait);
            dev_power_up(&d);
            for (unsigned i = 0; i < FLS_BURST_SLOTS; i++) {
                uint8_t b[FLS_BURST_LEN], sites[FLS_SITES_LEN];
                uint8_t n = 0;
                if (!fls_burst_read(&d.s, i, b) || !fls_sites_read(&d.s, i, sites, &n) || n == 0) {
                    continue;
                }
                runs++;
                if (memcmp(&sites[FLS_S_SITE], &b[FLS_B_FIRST_SITE], 32) != 0) { wrong++; }
            }
        }
    }
    CHECK(runs > 0);
    CHECK(wrong == 0);
}

/* A burst of more than 16 answered requests is not folded into the sign-in
 * that follows it, whatever they were (review C9). */
static void test_fold_bound(void)
{
    static struct dev d;
    for (unsigned n = FLS_FOLD_MAX; n <= FLS_FOLD_MAX + 1U; n++) {
        dev_new(&d);
        dev_power_up(&d);
        d.now = 5000;
        for (unsigned i = 0; i < n; i++) {
            CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 8)) == FLS_OK);
            d.now += 10;
        }
        struct fls_act a = act_of(FLS_OP_SIGN_IN, 8);
        uint32_t seq = 0;
        CHECK(fls_act(&d.s, &a, d.now + 1000, &seq) == FLS_OK);
        uint8_t rec[FLS_REC_LEN];
        size_t len = 0;
        CHECK(fls_read(&d.s, 0, rec, &len));
        struct fls_stats st;
        fls_stats(&d.s, &st);
        uint8_t b[FLS_BURST_LEN];
        if (n <= FLS_FOLD_MAX) {
            CHECK(rec[FLS_R_CHECKS] == n && (d.s.free_mask & 1U));
            CHECK(!fls_burst_read(&d.s, 0, b));
        } else {
            CHECK(rec[FLS_R_CHECKS] == 0 && !(d.s.free_mask & 1U));
            CHECK(fls_burst_read(&d.s, 0, b) && b[FLS_B_CLOSED] == 1);
            CHECK(get32(&b[FLS_B_ANSWERED]) == n);
        }
        CHECK(st.open_burst == 0xFF);
    }
}

/* A burst ends only with a record of the act that ends it: a power cut
 * between the burst's closing write and the record leaves it open
 * (review C8). Every write of the act is cut, landing or not. */
static void test_burst_ends_with_its_act(void)
{
    static struct dev d;
    unsigned reopened = 0;
    for (int lands = 0; lands < 2; lands++) {
        for (long k = 0; k < 5; k++) {
            dev_new(&d);
            dev_power_up(&d);
            uint32_t wait = 0;
            struct fls_req sr = req_of(FLS_K_SILENT, 3);
            for (uint32_t t = 0; t < 3; t++) { CHECK(fls_request(&d.s, &sr, t, &wait) == FLS_OK); }
            struct fls_stats before, st;
            fls_stats(&d.s, &before);
            CHECK(before.open_burst == 0);
            struct fls_act a = act_of(FLS_OP_SIGN_IN, 5); /* another site: not folded */
            uint32_t seq = 0;
            d.f.cut_lands = lands != 0;
            d.f.cut_at = d.f.attempts + k;
            int rc = fls_act(&d.s, &a, 10, &seq);
            const struct entry *e = find(&d.f, "fido/burst/00");
            const bool closed_on_flash = e && e->data[FLS_B_CLOSED] != 0;
            dev_power_up(&d);
            fls_stats(&d.s, &st);
            uint8_t b[FLS_BURST_LEN];
            CHECK(fls_burst_read(&d.s, 0, b));
            if (st.next_seq == before.next_seq) {
                CHECK(rc < 0);
                CHECK(st.open_burst == 0 && b[FLS_B_CLOSED] == 0);
                if (closed_on_flash) { reopened++; }
                /* It goes on counting, and the next act closes it. */
                CHECK(fls_request(&d.s, &sr, 64000, &wait) == FLS_OK);
                CHECK(fls_act(&d.s, &a, 64010, &seq) == FLS_OK && seq == st.next_seq);
                fls_stats(&d.s, &st);
                CHECK(st.open_burst == 0xFF);
                dev_power_up(&d);
                fls_stats(&d.s, &st);
                CHECK(st.open_burst == 0xFF && fls_burst_read(&d.s, 0, b) && b[FLS_B_CLOSED] == 1);
            } else {
                CHECK(st.next_seq == before.next_seq + 1);
                CHECK(st.open_burst == 0xFF && b[FLS_B_CLOSED] == 1);
            }
        }
    }
    CHECK(reopened > 0); /* the cut between the two writes was reached */
}

/* The power-up gate's count stops at 65,535 instead of wrapping to "no
 * wait" (review C7). */
static void test_gate_saturates(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    CHECK(request_held(&d, req_of(FLS_K_NO_CREDS, 2)) == FLS_OK);
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b));
    b[FLS_B_POWER_CYCLES] = 0xff;
    b[FLS_B_POWER_CYCLES + 1] = 0xff;
    put(&d.f, "fido/burst/00", b, FLS_BURST_LEN);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req r = req_of(FLS_K_NO_CREDS, 2);
    CHECK(fls_request(&d.s, &r, 0, &wait) == FLS_REFUSED);
    CHECK(fls_request(&d.s, &r, 64000, &wait) == FLS_OK);
    CHECK(fls_burst_read(&d.s, 0, b) && get16(&b[FLS_B_POWER_CYCLES]) == 0xffff);
}

/* The two back-offs, kept across power cycles and independent. */
static void test_backoffs(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    uint32_t wait = 0;
    struct fls_req sr = req_of(FLS_K_SILENT, 5);
    struct fls_req pr = req_of(FLS_K_PIN_REQUEST, 0);
    for (uint32_t t = 0; t < 4; t++) { CHECK(fls_request(&d.s, &sr, t, &wait) == FLS_OK); }
    uint8_t b[FLS_BURST_LEN];
    CHECK(fls_burst_read(&d.s, 0, b) && b[FLS_B_STEP_SILENT] == 1);
    CHECK(fls_request(&d.s, &sr, 4, &wait) == FLS_WAIT && wait == 1999);
    CHECK(fls_request(&d.s, &sr, 2003, &wait) == FLS_OK);
    CHECK(fls_request(&d.s, &sr, 2004, &wait) == FLS_REFUSED); /* 4 s now */
    CHECK(fls_request(&d.s, &sr, 6003, &wait) == FLS_OK);
    /* PIN token requests still have their own four. */
    for (uint32_t t = 0; t < 4; t++) { CHECK(fls_request(&d.s, &pr, 6010 + t, &wait) == FLS_OK); }
    CHECK(fls_request(&d.s, &pr, 6020, &wait) == FLS_WAIT);

    /* A power cycle refills neither. */
    dev_power_up(&d);
    /* The gate (n = 2) asks for 2 s, the back-off for 8 s from power-up:
     * the longer wait is refused. */
    CHECK(fls_request(&d.s, &sr, 0, &wait) == FLS_REFUSED);
    CHECK(fls_request(&d.s, &sr, 2000, &wait) == FLS_REFUSED);
    CHECK(fls_request(&d.s, &sr, 8000, &wait) == FLS_OK);
    CHECK(fls_request(&d.s, &pr, 8001, &wait) == FLS_OK); /* 2 s from power-up: passed */
    CHECK(fls_request(&d.s, &pr, 8002, &wait) == FLS_REFUSED); /* then 4 s */
    CHECK(fls_burst_read(&d.s, 0, b) && b[FLS_B_STEP_SILENT] == 4 && b[FLS_B_STEP_PIN] == 2);

    /* A token gets no free signature. */
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &a, 9000, &seq) == FLS_OK);
    struct fls_req tr = req_of(FLS_K_SILENT_TOKEN, 5);
    CHECK(fls_request(&d.s, &tr, 9001, &wait) == FLS_OK); /* 2 s since power-up: passed */
    CHECK(fls_request(&d.s, &tr, 9002, &wait) == FLS_REFUSED);

    /* A power cycle before the fourth gives none back either: a host that
     * power-cycles after every third free request still gets four free in
     * the whole burst, of each kind. */
    CHECK(fls_act(&d.s, &a, 70000, &seq) == FLS_OK);
    for (int bo = 0; bo < 2; bo++) {
        struct fls_req q = bo == 0 ? sr : pr;
        unsigned free_ok = 0;
        for (unsigned cycle = 0; cycle < 6; cycle++) {
            dev_power_up(&d);
            /* Ask right after the gate opens: no back-off wait has passed. */
            uint32_t t0 = cycle == 0 ? 0 : (cycle >= 6 ? 64000U : (1000U << cycle));
            for (uint32_t t = 0; t < 3; t++) {
                /* Free: allowed while the step is still 0. */
                uint8_t burst[FLS_BURST_LEN];
                unsigned at = bo == 0 ? FLS_B_STEP_SILENT : FLS_B_STEP_PIN;
                bool free_phase = !fls_burst_read(&d.s, d.s.open, burst) || burst[at] == 0;
                if (fls_request(&d.s, &q, t0 + t, &wait) == FLS_OK && free_phase) { free_ok++; }
            }
        }
        CHECK(free_ok == FLS_FREE_REQUESTS);
        CHECK(fls_act(&d.s, &a, 100, &seq) == FLS_OK);
    }
}

/* A program that knows the PIN, looping wrong, wrong, right for an hour:
 * the requests, and so the PIN counter's writes, stay under the back-off. */
static void test_pin_loop(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    unsigned allowed = 0;
    unsigned pin_writes = 0;
    unsigned stored_below_max = 1; /* the resting value, max − 1 */
    for (uint32_t t = 0; t < 3600U * 1000U; t += 10) {
        struct fls_req r = req_of(FLS_K_PIN_REQUEST, 0);
        uint32_t wait = 0;
        int rc = fls_request(&d.s, &r, t, &wait);
        if (rc != FLS_OK) { continue; }
        allowed++;
        /* 3.7: the counter goes down and is saved before the comparison;
         * after a right PIN it is written back only when two or more below
         * the maximum, and then to max − 1. */
        stored_below_max++;
        pin_writes++;
        bool right = allowed % 3 == 0;
        if (right && stored_below_max >= 2) {
            stored_below_max = 1;
            pin_writes++;
        }
        fls_outcome(&d.s, right ? FLS_K_PIN_TOKEN : FLS_K_WRONG_PIN, 0, t);
    }
    /* 4 free, 5 steps up to the cap, then one a minute: about 66. */
    CHECK(allowed <= 4 + 5 + 3600 / 64 + 1);
    CHECK(pin_writes <= 2 * allowed);
    /* Begin, boot and format, the fourth free and five steps, and the
     * burst with its metadata once a minute. */
    CHECK(total_writes(&d.f) <= 4 + 6 + 2 * (3600 / 60 + 1));
}

/* 100,000 requests without an act, of every kind, with port power cycles:
 * the ring is unchanged byte for byte, and every path stays in budget. */
static void test_flood(void)
{
    static struct dev d;
    static struct entry ring_before[FLS_RING_SLOTS];
    dev_new(&d);
    dev_power_up(&d);
    for (unsigned i = 0; i < 10; i++) {
        struct fls_act a = act_of(FLS_OP_SIGN_IN, i + 1);
        uint32_t seq;
        CHECK(fls_act(&d.s, &a, i, &seq) == FLS_OK);
    }
    for (unsigned i = 0; i < FLS_RING_SLOTS; i++) {
        char name[24];
        snprintf(name, sizeof(name), "fido/log/%02u", i);
        struct entry *e = find(&d.f, name);
        if (e) { ring_before[i] = *e; } else { memset(&ring_before[i], 0, sizeof(ring_before[i])); }
    }
    unsigned long base = total_writes(&d.f);
    unsigned long base_bytes = d.f.bytes;
    const uint8_t kinds[] = {FLS_K_NO_CREDS, FLS_K_SILENT, FLS_K_SILENT_TOKEN, FLS_K_PIN_REQUEST,
                             FLS_K_SIGN_IN, FLS_K_REGISTER, FLS_K_LISTED, FLS_K_TIMED_OUT,
                             FLS_K_MORE, FLS_K_CANCELLED};
    unsigned answered = 0, refused = 0, silent_ok = 0, power_ups = 1;
    uint64_t elapsed_ms = 0;
    for (unsigned i = 0; i < 100000; i++) {
        if (i % 7000 == 6999) {
            elapsed_ms += d.now;
            dev_power_up(&d);
            power_ups++;
        }
        uint8_t k = kinds[i % (sizeof(kinds) / sizeof(kinds[0]))];
        struct fls_req r = req_of(k, 1 + (i / 10) % 12);
        uint32_t wait = 0;
        int rc = fls_request(&d.s, &r, d.now, &wait);
        if (rc == FLS_OK) {
            answered++;
            if (k == FLS_K_SILENT || k == FLS_K_SILENT_TOKEN || k == FLS_K_MORE) { silent_ok++; }
            if (k == FLS_K_PIN_REQUEST) { fls_outcome(&d.s, FLS_K_WRONG_PIN, 0x31, d.now); }
        } else if (rc == FLS_REFUSED) {
            refused++;
        } else if (rc == FLS_WAIT) {
            refused++; /* a host that does not wait */
        } else {
            CHECK(rc == FLS_OK);
        }
        d.now += 5;
    }
    elapsed_ms += d.now;
    unsigned long minutes = (unsigned long)(elapsed_ms / 60000U) + 1U;
    for (unsigned i = 0; i < FLS_RING_SLOTS; i++) {
        char name[24];
        snprintf(name, sizeof(name), "fido/log/%02u", i);
        struct entry *e = find(&d.f, name);
        CHECK((e == NULL) == !ring_before[i].used);
        if (e && ring_before[i].used) {
            CHECK(e->len == ring_before[i].len && !memcmp(e->data, ring_before[i].data, e->len));
        }
    }
    CHECK(answered + refused == 100000);
    /* Silent signatures: 4 free, 5 steps, then at most one per 64 s and one
     * per power-up (the back-off counts from power-up). */
    CHECK(silent_ok <= 4 + 5 + power_ups + (unsigned)(elapsed_ms / 64000U) + 1);
    unsigned long w = total_writes(&d.f) - base;
    unsigned long bound = 2 /* begin */ + 2UL * power_ups /* item 2, boot */ + 8 /* sites */ +
                          2UL * 7 /* steps */ + 2UL * minutes /* flush */ + silent_ok;
    CHECK(w <= bound);
    printf("flood: %u answered, %u refused, %u silent, %u power-ups, %lu s, %lu writes (bound %lu), %lu bytes\n",
           answered, refused, silent_ok, power_ups, (unsigned long)(elapsed_ms / 1000U), w, bound,
           d.f.bytes - base_bytes);
}

/* ---- power cuts and failed writes at every write ----------------------- */

#define MAX_ACKED 64

struct outcome {
    uint32_t act_seq[MAX_ACKED];
    uint8_t act_op[MAX_ACKED];
    unsigned act_site[MAX_ACKED];
    unsigned acts;
    unsigned silent_site[MAX_ACKED];
    uint8_t silent_flags[MAX_ACKED];
    unsigned silents;
    uint32_t max_next_seq;   /* the sequence the phone saw */
    uint32_t max_update;     /* the update counter the phone saw */
    bool more_ok;
};

static void note_stats(struct dev *d, struct outcome *o)
{
    struct fls_stats st;
    fls_stats(&d->s, &st);
    if (st.next_seq > o->max_next_seq) { o->max_next_seq = st.next_seq; }
    if (st.update > o->max_update) { o->max_update = st.update; }
}

static void do_act(struct dev *d, struct outcome *o, uint8_t op, unsigned site)
{
    struct fls_act a = act_of(op, site);
    uint32_t seq;
    int rc = op == FLS_OP_SESSION ? fls_session_open(&d->s, &a, d->now, &seq)
                                  : fls_act(&d->s, &a, d->now, &seq);
    if (rc >= 0 && o->acts < MAX_ACKED) {
        o->act_seq[o->acts] = seq;
        o->act_op[o->acts] = op;
        o->act_site[o->acts] = site;
        o->acts++;
    }
    note_stats(d, o);
    d->now += 100;
}

static void do_silent(struct dev *d, struct outcome *o, unsigned site, bool uv)
{
    struct fls_req r = req_of(FLS_K_SILENT, site);
    if (uv) { r.signed_bits = FLS_SIGNED_UV; }
    if (request_held(d, r) == FLS_OK && o->silents < MAX_ACKED) {
        o->silent_site[o->silents] = site;
        o->silent_flags[o->silents] = uv ? FLS_SITE_UV : 0;
        o->silents++;
    }
    note_stats(d, o);
    d->now += 100;
}

/* One run of the mixed scenario; stops early when the power goes. */
static void scenario(struct dev *d, struct outcome *o)
{
    do_act(d, o, FLS_OP_SIGN_IN, 1);
    if (o->acts) { o->more_ok = fls_more(&d->s, o->act_seq[0], d->now) == FLS_OK; }
    note_stats(d, o);
    (void)request_held(d, req_of(FLS_K_NO_CREDS, 2));
    do_silent(d, o, 2, false);
    do_silent(d, o, 3, true);
    do_silent(d, o, 3, true);
    (void)request_held(d, req_of(FLS_K_PIN_REQUEST, 0));
    fls_outcome(&d->s, FLS_K_WRONG_PIN, 0x31, d->now);
    do_act(d, o, FLS_OP_SIGN_IN, 2);
    do_act(d, o, FLS_OP_SESSION, 4);
    (void)fls_session_sign(&d->s, d->now);
    d->now += FLS_FLUSH_MS;
    (void)fls_session_sign(&d->s, d->now);
    note_stats(d, o);
    (void)fls_session_close(&d->s, FLS_SESS_CLOSED, d->now);
    note_stats(d, o);
    (void)request_held(d, req_of(FLS_K_NO_CREDS, 5));
    do_silent(d, o, 5, false);
    do_act(d, o, FLS_OP_SIGN_IN, 5); /* folds */
    do_act(d, o, FLS_OP_DELETE, 6);
}

static void prepare(struct dev *d)
{
    dev_new(d);
    dev_power_up(d);
    /* An open burst and an open session from an earlier power-up. */
    struct fls_act a = act_of(FLS_OP_SESSION, 9);
    uint32_t seq;
    (void)fls_session_open(&d->s, &a, 10, &seq);
    (void)fls_session_sign(&d->s, 20);
    struct fls_req r = req_of(FLS_K_NO_CREDS, 9);
    uint32_t wait;
    (void)fls_request(&d->s, &r, 30, &wait);
    dev_power_up(d);
    d->now = 2000; /* past the gate for n = 2 */
}

static void check_after(struct dev *d, const struct outcome *o, const char *what, long k)
{
    int bad = failures;
    struct fls_stats st;
    fls_stats(&d->s, &st);
    for (unsigned i = 0; i < o->acts; i++) {
        CHECK(ring_has(&d->s, o->act_seq[i], o->act_op[i], o->act_site[i]));
    }
    for (unsigned i = 0; i < o->silents; i++) {
        CHECK(site_listed(&d->s, o->silent_site[i], o->silent_flags[i]) ||
              (o->silent_flags[i] == 0 && site_folded(&d->s, o->silent_site[i])));
    }
    CHECK(st.next_seq >= o->max_next_seq);
    CHECK(st.update >= o->max_update);
    CHECK(st.silent_total >= o->silents);
    /* No number is used twice. */
    uint32_t seen[FLS_RING_SLOTS];
    unsigned n = 0;
    for (unsigned j = 0; j < st.count; j++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (!fls_read(&d->s, j, rec, &len)) { continue; }
        uint32_t seq = get32(&rec[FLS_R_SEQ]);
        for (unsigned q = 0; q < n; q++) { CHECK(seen[q] != seq); }
        seen[n++] = seq;
        CHECK(seq < st.next_seq);
    }
    /* And the stick goes on: a new act gets a new number. */
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 7);
    uint32_t seq;
    d->now = 70000;
    CHECK(fls_act(&d->s, &a, d->now, &seq) >= 0);
    CHECK(seq >= o->max_next_seq);
    if (failures != bad) { printf("  after %s at write %ld\n", what, k); }
}

static void test_power_cuts(void)
{
    static struct dev d;
    struct outcome o;
    prepare(&d);
    memset(&o, 0, sizeof(o));
    long base = d.f.attempts;
    scenario(&d, &o);
    long total = d.f.attempts - base;
    CHECK(o.acts == 5 && o.silents == 4 && o.more_ok);
    if (!(o.acts == 5 && o.silents == 4 && o.more_ok)) {
        printf("  scenario: %u acts, %u silent, more %d\n", o.acts, o.silents, o.more_ok);
    }
    unsigned runs = 0;
    for (long k = 0; k < total; k++) {
        for (int lands = 0; lands < 2; lands++) {
            prepare(&d);
            memset(&o, 0, sizeof(o));
            d.f.cut_at = d.f.attempts + k;
            d.f.cut_lands = lands != 0;
            scenario(&d, &o);
            dev_power_up(&d);
            check_after(&d, &o, lands ? "a cut after the write landed" : "a cut before the write landed", k);
            runs++;
        }
    }
    printf("power cuts: %u runs over %ld writes\n", runs, total);
}

/* A failed write fails its request and changes nothing; the stick goes on. */
struct snap {
    struct fls_stats st;
    uint8_t burst[FLS_BURST_LEN];
    uint8_t sites[FLS_SITES_LEN];
    bool session_open;
    uint32_t session_count;
};

static void take(struct dev *d, struct snap *p)
{
    memset(p, 0, sizeof(*p));
    fls_stats(&d->s, &p->st);
    memcpy(p->burst, d->s.b.rec, FLS_BURST_LEN);
    memcpy(p->sites, d->s.b.sites, FLS_SITES_LEN);
    p->session_open = d->s.session_open;
    p->session_count = d->s.session_count;
}

static bool same(const struct snap *a, const struct snap *b)
{
    return a->st.next_seq == b->st.next_seq && a->st.count == b->st.count &&
           a->st.requests_total == b->st.requests_total && a->st.silent_total == b->st.silent_total &&
           a->st.bursts_total == b->st.bursts_total && a->st.open_burst == b->st.open_burst &&
           !memcmp(a->burst, b->burst, FLS_BURST_LEN) && !memcmp(a->sites, b->sites, FLS_SITES_LEN) &&
           a->session_open == b->session_open && a->session_count == b->session_count &&
           b->st.update >= a->st.update;
}

static void test_failed_writes(void)
{
    static struct dev d;
    prepare(&d);
    long base = d.f.attempts;
    struct outcome o;
    memset(&o, 0, sizeof(o));
    scenario(&d, &o);
    long total = d.f.attempts - base;
    for (long k = 0; k < total; k++) {
        prepare(&d);
        long fail = d.f.attempts + k;
        d.f.fail_at = fail;
        int bad = failures;
        /* Step through the scenario's calls one by one, checking the one
         * that meets the failed write. */
        struct snap before, after;
        struct fls_act a1 = act_of(FLS_OP_SIGN_IN, 1);
        uint32_t seq;
        int rc;
#define STEP(call) \
        do { \
            long at = d.f.attempts; \
            take(&d, &before); \
            rc = (call); \
            take(&d, &after); \
            if (at <= fail && fail < d.f.attempts && rc < 0) { CHECK(same(&before, &after)); } \
            d.now += 100; \
        } while (0)
        STEP(fls_act(&d.s, &a1, d.now, &seq));
        uint32_t wait;
        struct fls_req r1 = req_of(FLS_K_NO_CREDS, 2);
        struct fls_req r2 = req_of(FLS_K_SILENT, 2);
        struct fls_req r3 = req_of(FLS_K_SILENT, 3);
        STEP(fls_request(&d.s, &r1, d.now, &wait));
        STEP(fls_request(&d.s, &r2, d.now, &wait));
        STEP(fls_request(&d.s, &r3, d.now, &wait));
        struct fls_act a2 = act_of(FLS_OP_SIGN_IN, 2);
        STEP(fls_act(&d.s, &a2, d.now, &seq));
        struct fls_act a3 = act_of(FLS_OP_SESSION, 4);
        STEP(fls_session_open(&d.s, &a3, d.now, &seq));
        STEP(fls_session_sign(&d.s, d.now));
        struct fls_req r4 = req_of(FLS_K_SILENT, 5);
        STEP(fls_request(&d.s, &r4, d.now, &wait));
        struct fls_act a4 = act_of(FLS_OP_SIGN_IN, 5);
        STEP(fls_act(&d.s, &a4, d.now, &seq));
#undef STEP
        (void)rc;
        /* After the failure, everything works and nothing was lost. */
        d.f.fail_at = -1;
        struct fls_act a5 = act_of(FLS_OP_RENAME, 6);
        CHECK(fls_act(&d.s, &a5, d.now, &seq) >= 0);
        dev_power_up(&d);
        struct fls_stats st;
        fls_stats(&d.s, &st);
        CHECK(ring_has(&d.s, seq, FLS_OP_RENAME, 6));
        if (failures != bad) { printf("  after a failed write %ld\n", k); }

        /* The whole scenario with that write failing: what it was told
         * succeeded is on flash after the next power-up. */
        prepare(&d);
        memset(&o, 0, sizeof(o));
        d.f.fail_at = d.f.attempts + k;
        scenario(&d, &o);
        dev_power_up(&d);
        check_after(&d, &o, "a failed write", k);
    }
    printf("failed writes: %ld runs\n", total);
}

/* The update counter after a failed or torn update in place: it never goes
 * down, and the phone still sees the update that made it to flash. */
static void test_update_counter(void)
{
    static struct dev d;
    static struct phone p;
    for (int mode = 0; mode < 3; mode++) {
        memset(&p, 0, sizeof(p));
        dev_new(&d);
        dev_power_up(&d);
        struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
        uint32_t seq;
        CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK);
        CHECK(fls_more(&d.s, seq, 10) == FLS_OK);
        phone_sync(&p, &d.s);
        uint32_t seen = p.last_update;
        if (mode == 0) { d.f.fail_at = d.f.attempts; }
        if (mode >= 1) {
            d.f.cut_at = d.f.attempts;
            d.f.cut_lands = mode == 2;
        }
        int rc = fls_more(&d.s, seq, 20);
        CHECK(rc != FLS_OK);
        if (mode == 0) { CHECK(d.s.update == seen); }
        dev_power_up(&d);
        CHECK(d.s.update >= seen);
        CHECK(d.s.update >= (mode == 2 ? seen + 1 : seen));
        phone_sync(&p, &d.s);
        CHECK(phone_matches(&p, &d.s));
        CHECK(fls_more(&d.s, seq, 30) == FLS_OK);
        CHECK(d.s.update > seen);
        phone_sync(&p, &d.s);
        CHECK(phone_matches(&p, &d.s));
        CHECK(get32(&p.rec[seq][FLS_R_COUNT]) == (mode == 2 ? 3U : 2U));
    }
}

/* Older firmware: its own ring writer, as in today's code. */
static void old_firmware_run(struct dev *d, unsigned records)
{
    struct fake *f = &d->f;
    struct entry *m = find(f, "fido/logmeta");
    uint8_t meta[FLS_META_LEN] = {0};
    if (m && m->len == FLS_META_LEN) { memcpy(meta, m->data, FLS_META_LEN); }
    uint32_t next = get32(&meta[0]);
    uint16_t boot = (uint16_t)(get16(&meta[4]) + 1U);
    uint16_t head = get16(&meta[6]);
    uint16_t count = get16(&meta[8]);
    meta[4] = (uint8_t)boot;
    meta[5] = (uint8_t)(boot >> 8);
    put(f, "fido/logmeta", meta, FLS_META_LEN);
    for (unsigned i = 0; i < records; i++) {
        uint8_t rec[FLS_REC_V1_LEN] = {0};
        rec[0] = 1;
        rec[1] = (uint8_t)next;
        rec[2] = (uint8_t)(next >> 8);
        rec[5] = (uint8_t)boot;
        rec[11] = 2;
        site_of(&rec[15], 30);
        char name[24];
        snprintf(name, sizeof(name), "fido/log/%02u", head);
        put(f, name, rec, sizeof(rec));
        next++;
        head = (uint16_t)((head + 1U) % FLS_RING_SLOTS);
        if (count < FLS_RING_SLOTS) { count++; }
        meta[0] = (uint8_t)next;
        meta[1] = (uint8_t)(next >> 8);
        meta[6] = (uint8_t)head;
        meta[7] = (uint8_t)(head >> 8);
        meta[8] = (uint8_t)count;
        meta[9] = (uint8_t)(count >> 8);
        put(f, "fido/logmeta", meta, FLS_META_LEN);
    }
}

static void test_migration_and_downgrade(void)
{
    static struct dev d;
    dev_new(&d);
    /* A stick that only ever ran older firmware. */
    old_firmware_run(&d, 5);
    old_firmware_run(&d, 3);
    dev_power_up(&d);
    CHECK(d.s.next_seq == 8 && d.s.count == 8 && d.s.boot == 3);
    /* The migration costs one write at boot: the log's new identity. */
    CHECK(total_writes(&d.f) == 1 && d.f.writes[K_META2] == 1);
    CHECK(d.s.acts_from == 8 && d.s.epochs == 0);
    uint8_t rec[FLS_REC_LEN];
    size_t len;
    CHECK(fls_read(&d.s, 0, rec, &len) && len == FLS_REC_V1_LEN);
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK && seq == 8);
    CHECK(find(&d.f, "fido/logmeta2") != NULL);

    /* Downgrade, then upgrade again: the sequence carries on and the
     * records the older firmware wrote are marked as its epoch. */
    old_firmware_run(&d, 4);
    dev_power_up(&d);
    CHECK(d.s.next_seq == 13 && d.s.count == 13);
    CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK && seq == 13);
    uint32_t from[FLS_EPOCHS], to[FLS_EPOCHS];
    uint8_t merged;
    CHECK(fls_epochs(&d.s, from, to, &merged) == 1 && from[0] == 9 && to[0] == 12 && merged == 0);
    dev_power_up(&d);
    CHECK(fls_epochs(&d.s, from, to, &merged) == 1); /* written once */

    /* A fifth epoch merges the two oldest. */
    for (unsigned i = 0; i < 4; i++) {
        old_firmware_run(&d, 1);
        dev_power_up(&d);
        CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK);
    }
    unsigned n = fls_epochs(&d.s, from, to, &merged);
    CHECK(n == FLS_EPOCHS && merged == 1 && from[0] == 9 && to[0] == 14);
}

/* Older firmware may overwrite the record that held the highest update
 * value; back on this firmware the counter still never goes down
 * (review C11). */
static void test_update_counter_after_downgrade(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    for (unsigned i = 0; i < 3; i++) { CHECK(fls_act(&d.s, &a, i, &seq) == FLS_OK); }
    CHECK(fls_set_result(&d.s, 0, 0x2f, 10) == FLS_OK); /* the highest value, in slot 0 */
    struct fls_stats st;
    fls_stats(&d.s, &st);
    const uint32_t seen = st.update;
    CHECK(seen == 4);
    old_firmware_run(&d, FLS_RING_SLOTS - 3U + 1U); /* wraps over slot 0 */
    dev_power_up(&d);
    fls_stats(&d.s, &st);
    CHECK(st.update >= seen);
    CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK);
    fls_stats(&d.s, &st);
    CHECK(st.update > seen);
    const uint32_t newest = st.update; /* in the newest record */

    /* Without the saved floor, the ring alone gives the counter. */
    fake_del(&d.f, "fido/logmeta2");
    dev_power_up(&d);
    fls_stats(&d.s, &st);
    CHECK(st.update == newest);

    /* The floor costs one metadata write per lease of updates. */
    dev_new(&d);
    dev_power_up(&d);
    for (unsigned i = 0; i < 2U * FLS_UPDATE_LEASE; i++) {
        CHECK(fls_act(&d.s, &a, i, &seq) == FLS_OK);
    }
    CHECK(d.f.writes[K_META2] <= 3);
}

/* A key slot record as the authenticator writes it: site byte 0 the
 * layout, bytes 1-2 the table after the op. */
static struct fls_act slot_act(uint8_t op, uint8_t occupied, uint8_t active, uint8_t flags)
{
    struct fls_act a;
    memset(&a, 0, sizeof(a));
    a.op = op;
    a.result = 0;
    a.slot = 1;
    a.flags = flags;
    a.auth = (flags & FLS_FLAG_BOOT) ? FLS_AUTH_NONE : FLS_AUTH_PRESS;
    a.site[0] = FLS_SLOT_LAYOUT;
    a.site[1] = occupied;
    a.site[2] = active;
    return a;
}

/* The result byte of record `seq`, 0xEE if it is not in the ring. */
static uint8_t result_of(struct fls *s, uint32_t seq)
{
    for (unsigned i = 0; i < s->count; i++) {
        uint8_t rec[FLS_REC_LEN];
        size_t len;
        if (fls_read(s, i, rec, &len) && len == FLS_REC_LEN && get32(&rec[FLS_R_SEQ]) == seq) {
            return rec[FLS_R_RESULT];
        }
    }
    return 0xEE;
}

static unsigned used_entries(const struct fake *f)
{
    unsigned n = 0;
    for (unsigned i = 0; i < FAKE_ENTRIES; i++) { n += f->e[i].used ? 1U : 0U; }
    return n;
}

/* R39 3b: at power-up the newest key slot record a request wrote is
 * checked against the slot table; a "done" whose table is not the one on
 * the stick becomes 0x7F. Nothing is deleted on the strength of it. */
static void test_slot_record_check(void)
{
    static struct dev d;
    struct fls_slot_record r;
    uint32_t seq, slot_seq, rewritten;
    dev_new(&d);
    dev_power_up(&d);

    /* None yet: nothing found, nothing written. */
    struct fls_act sign = act_of(FLS_OP_SIGN_IN, 1);
    CHECK(fls_act(&d.s, &sign, 0, &seq) == FLS_OK);
    unsigned long before = total_writes(&d.f);
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(total_writes(&d.f) == before);

    /* A create recorded as done; later records that are not slot ops do
     * not hide it. */
    struct fls_act create = slot_act(FLS_OP_SLOT_CREATE, 0x03, 0, FLS_SIGNED_UP);
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
    CHECK(fls_act(&d.s, &sign, 0, &seq) == FLS_OK);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1);
    CHECK(r.seq == slot_seq && r.op == FLS_OP_SLOT_CREATE && r.result == 0);
    CHECK(r.layout == 1 && r.occupied == 0x03 && r.active == 0);

    /* The table matches: the record stands, nothing written. */
    dev_power_up(&d);
    before = total_writes(&d.f);
    CHECK(fls_confirm_slot_record(&d.s, 0x03, 0, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(total_writes(&d.f) == before && result_of(&d.s, slot_seq) == 0);

    /* The table is not the one the record says the op left (a power cut
     * after the record, before the table): the record becomes 0x7F, and
     * nothing is deleted. */
    unsigned entries = used_entries(&d.f);
    uint16_t count = d.s.count;
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == slot_seq);
    CHECK(result_of(&d.s, slot_seq) == FLS_RESULT_OTHER);
    CHECK(used_entries(&d.f) >= entries && d.s.count == count);
    /* Done once: a later power-up finds a result that is no longer 0x00. */
    dev_power_up(&d);
    before = total_writes(&d.f);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(total_writes(&d.f) == before);

    /* The active slot is compared as well. */
    struct fls_act select = slot_act(FLS_OP_SLOT_SELECT, 0x03, 1, FLS_SIGNED_UP);
    CHECK(fls_act(&d.s, &select, 0, &slot_seq) == FLS_OK);
    CHECK(fls_confirm_slot_record(&d.s, 0x03, 1, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(fls_confirm_slot_record(&d.s, 0x03, 0, 0, &rewritten) == FLS_OK && rewritten == slot_seq);
    CHECK(result_of(&d.s, slot_seq) == FLS_RESULT_OTHER);

    /* Only the newest counts: a newer record that is not done leaves an
     * older done one alone, whatever the table. */
    struct fls_act erase = slot_act(FLS_OP_SLOT_ERASE, 0x01, 0, FLS_SIGNED_UP);
    uint32_t old_seq;
    CHECK(fls_act(&d.s, &erase, 0, &old_seq) == FLS_OK);
    CHECK(fls_act(&d.s, &select, 0, &slot_seq) == FLS_OK);
    CHECK(fls_set_result(&d.s, slot_seq, FLS_RESULT_OTHER, 0) == FLS_OK);
    before = total_writes(&d.f);
    CHECK(fls_confirm_slot_record(&d.s, 0x07, 2, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(total_writes(&d.f) == before && result_of(&d.s, old_seq) == 0);

    /* A boot cleanup (flag 0x08) is not a request: skipped, the older
     * record is still the one checked. */
    CHECK(fls_act(&d.s, &erase, 0, &slot_seq) == FLS_OK);
    struct fls_act cleanup = slot_act(FLS_OP_SLOT_ERASE, 0x01, 0, FLS_FLAG_BOOT);
    CHECK(fls_act(&d.s, &cleanup, 0, &seq) == FLS_OK);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1 && r.seq == slot_seq);

    /* A reset newer than every slot record: nothing to check. */
    struct fls_act reset = act_of(FLS_OP_RESET, 0);
    CHECK(fls_act(&d.s, &reset, 0, &seq) == FLS_OK);
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    CHECK(fls_confirm_slot_record(&d.s, 0x7F, 3, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(result_of(&d.s, slot_seq) == 0);
    /* A slot record after the reset is checked again. */
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1 && r.seq == slot_seq);

    /* Older firmware ran after it: not the current epoch, nothing checked;
     * a slot record after that stretch is. */
    old_firmware_run(&d, 2);
    dev_power_up(&d);
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(result_of(&d.s, slot_seq) == 0);
    CHECK(fls_act(&d.s, &select, 0, &slot_seq) == FLS_OK);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1 && r.seq == slot_seq);
    /* Records numbered before the log's acts_from are not this log's. */
    uint32_t acts_from = d.s.acts_from;
    d.s.acts_from = slot_seq + 1U;
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    d.s.acts_from = acts_from;

    /* A layout this firmware does not know is left as it is. */
    struct fls_act later = slot_act(FLS_OP_SLOT_SELECT, 0x03, 1, FLS_SIGNED_UP);
    later.site[0] = 2;
    CHECK(fls_act(&d.s, &later, 0, &slot_seq) == FLS_OK);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == UINT32_MAX);
    CHECK(result_of(&d.s, slot_seq) == 0);

    /* After the ring has come round: the newest by number, wherever it is. */
    for (unsigned i = 0; i < FLS_RING_SLOTS + 5U; i++) {
        CHECK(fls_act(&d.s, &sign, i, &seq) == FLS_OK);
    }
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
    CHECK(fls_act(&d.s, &sign, 0, &seq) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1 && r.seq == slot_seq);

    /* The ring cannot be read: an error, nothing written. */
    d.f.loads_fail = true;
    before = total_writes(&d.f);
    CHECK(fls_newest_slot_record(&d.s, &r) < 0);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) < 0 && rewritten == UINT32_MAX);
    CHECK(total_writes(&d.f) == before);
    d.f.loads_fail = false;

    /* The rewrite fails: an error, the record unchanged; the next
     * power-up tries again. */
    d.f.fail_at = d.f.attempts;
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) < 0);
    CHECK(result_of(&d.s, slot_seq) == 0);
    dev_power_up(&d);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK && rewritten == slot_seq);
    CHECK(result_of(&d.s, slot_seq) == FLS_RESULT_OTHER);

    /* Power cut at every write of the rewrite, landing or not: the next
     * power-up ends with the record at 0x7F and the ring intact. */
    for (int lands = 0; lands < 2; lands++) {
        for (long at = 0; at < 4; at++) {
            dev_new(&d);
            dev_power_up(&d);
            CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
            dev_power_up(&d);
            d.f.cut_at = at;
            d.f.cut_lands = lands != 0;
            int rc = fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten);
            bool cut = d.f.dead;
            CHECK(cut ? rc < 0 : rc == FLS_OK);
            dev_power_up(&d);
            CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK);
            CHECK(result_of(&d.s, slot_seq) == FLS_RESULT_OTHER && d.s.count == 1);
        }
    }
}

/* R40 K-C9: the search reads only the store's live window, the records
 * fls_set_result can reach. A ring entry gone missing leaves the oldest
 * records outside it: they are not checked (and do not refuse every key
 * slot change until the ring comes round); a record inside it still is. */
static void test_slot_record_window(void)
{
    static struct dev d;
    struct fls_slot_record r;
    uint32_t seq, slot_seq, rewritten;
    struct fls_act sign = act_of(FLS_OP_SIGN_IN, 1);
    struct fls_act create = slot_act(FLS_OP_SLOT_CREATE, 0x03, 0, FLS_SIGNED_UP);

    /* The candidate is the oldest record, and an entry newer than it is
     * gone: outside the window, so nothing is found and nothing written,
     * on this power-up and the next. */
    dev_new(&d);
    dev_power_up(&d);
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);  /* place 00 */
    for (unsigned i = 0; i < 4; i++) {
        CHECK(fls_act(&d.s, &sign, i, &seq) == FLS_OK);     /* places 01-04 */
    }
    fake_del(&d.f, "fido/log/02");
    for (int pass = 0; pass < 2; pass++) {
        dev_power_up(&d);
        CHECK(d.s.count == 4);
        unsigned long before = total_writes(&d.f);
        CHECK(fls_newest_slot_record(&d.s, &r) == 0);
        CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK);
        CHECK(rewritten == UINT32_MAX && total_writes(&d.f) == before);
    }

    /* A candidate newer than the gap is inside the window: found, and a
     * mismatch is rewritten through fls_set_result as before. */
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
    CHECK(fls_act(&d.s, &sign, 0, &seq) == FLS_OK);
    dev_power_up(&d);
    CHECK(fls_newest_slot_record(&d.s, &r) == 1 && r.seq == slot_seq);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK);
    CHECK(rewritten == slot_seq && result_of(&d.s, slot_seq) == FLS_RESULT_OTHER);

    /* A record numbered out of line (written by something else) moves
     * the places: a record whose number is not its place's cannot be
     * reached by it, so it is not checked, nor is anything older. No
     * error, nothing written. */
    dev_new(&d);
    dev_power_up(&d);
    CHECK(fls_act(&d.s, &create, 0, &slot_seq) == FLS_OK);
    CHECK(fls_act(&d.s, &sign, 0, &seq) == FLS_OK);
    uint8_t rec[FLS_REC_LEN];
    CHECK(fake_load(&d.f, "fido/log/01", rec, sizeof(rec)) == (int)FLS_REC_LEN);
    rec[FLS_R_SEQ] = (uint8_t)(rec[FLS_R_SEQ] + 7U);
    put(&d.f, "fido/log/01", rec, sizeof(rec));
    dev_power_up(&d);
    unsigned long before = total_writes(&d.f);
    CHECK(fls_newest_slot_record(&d.s, &r) == 0);
    CHECK(fls_confirm_slot_record(&d.s, 0x01, 0, 0, &rewritten) == FLS_OK);
    CHECK(rewritten == UINT32_MAX && total_writes(&d.f) == before);
}

/* The log's identity: made once, kept across power-ups, new after an erase
 * or the development clear, never made from nothing (review P2). */
static void test_log_identity(void)
{
    static struct dev d;
    struct fls_stats a, b;
    static const uint8_t zero[FLS_LOG_ID_LEN] = {0};
    dev_new(&d);
    dev_power_up(&d);
    fls_stats(&d.s, &a);
    CHECK(memcmp(a.log_id, zero, FLS_LOG_ID_LEN) != 0);
    CHECK(d.f.writes[K_META2] == 1); /* written at once, before any answer */
    struct fls_act act = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    CHECK(fls_act(&d.s, &act, 0, &seq) == FLS_OK);
    dev_power_up(&d);
    dev_power_up(&d);
    fls_stats(&d.s, &b);
    CHECK(memcmp(a.log_id, b.log_id, FLS_LOG_ID_LEN) == 0);
    unsigned long meta2_writes = d.f.writes[K_META2];
    dev_power_up(&d);
    CHECK(d.f.writes[K_META2] == meta2_writes); /* a power-up costs nothing */

    /* The development clear makes a new log. */
    CHECK(fls_clear(&d.s) == FLS_OK);
    fls_stats(&d.s, &b);
    CHECK(memcmp(a.log_id, b.log_id, FLS_LOG_ID_LEN) != 0);
    struct fls_stats c;
    dev_power_up(&d);
    fls_stats(&d.s, &c);
    CHECK(memcmp(b.log_id, c.log_id, FLS_LOG_ID_LEN) == 0);

    /* Erased storage (a factory reset): a new identity, whatever the
     * numbering will do. */
    for (unsigned i = 0; i < FAKE_ENTRIES; i++) { d.f.e[i].used = false; }
    dev_power_up(&d);
    fls_stats(&d.s, &a);
    CHECK(memcmp(a.log_id, c.log_id, FLS_LOG_ID_LEN) != 0 && a.next_seq == 0);

    /* A logmeta2 of the earlier layout keeps its fields and gets one. */
    struct entry *m2 = find(&d.f, "fido/logmeta2");
    CHECK(m2 != NULL);
    if (m2) { m2->len = 44; }
    uint32_t acts_from = d.s.acts_from;
    dev_power_up(&d);
    fls_stats(&d.s, &b);
    CHECK(memcmp(a.log_id, b.log_id, FLS_LOG_ID_LEN) != 0 && d.s.acts_from == acts_from);
    m2 = find(&d.f, "fido/logmeta2");
    CHECK(m2 && m2->len == FLS_META2_LEN);

    /* A longer one, from a later build, keeps its identity. */
    CHECK(m2 != NULL);
    if (m2) { memset(&m2->data[FLS_META2_LEN], 0x5a, 8); m2->len = FLS_META2_LEN + 8; }
    dev_power_up(&d);
    fls_stats(&d.s, &a);
    CHECK(memcmp(a.log_id, b.log_id, FLS_LOG_ID_LEN) == 0 && d.s.acts_from == acts_from);

    /* No random source: no identity made up, and the log does not start. */
    dev_new(&d);
    random_fails = true;
    CHECK(fls_init(&d.s, &d.io) < 0);
    random_fails = false;
    CHECK(find(&d.f, "fido/logmeta2") == NULL);
    /* With one already kept, the source is not needed. */
    dev_power_up(&d);
    random_fails = true;
    CHECK(fls_init(&d.s, &d.io) == FLS_OK);
    random_fails = false;
}

static void test_clear(void)
{
    static struct dev d;
    dev_new(&d);
    dev_power_up(&d);
    struct fls_act a = act_of(FLS_OP_SIGN_IN, 1);
    uint32_t seq;
    for (unsigned i = 0; i < 3; i++) { CHECK(fls_act(&d.s, &a, i, &seq) == FLS_OK); }
    d.now = 100;
    CHECK(request_held(&d, req_of(FLS_K_SILENT, 2)) == FLS_OK);
    struct fls_stats before, after;
    fls_stats(&d.s, &before);
    CHECK(fls_clear(&d.s) == 0);
    dev_power_up(&d);
    fls_stats(&d.s, &after);
    CHECK(after.count == 0 && after.next_seq == before.next_seq && after.update == before.update);
    CHECK(after.silent_total == before.silent_total && after.bursts_total == before.bursts_total);
    CHECK(fls_act(&d.s, &a, 0, &seq) == FLS_OK && seq == before.next_seq);
}

int main(void)
{
    test_ring_and_recovery();
    test_anchor_first();
    test_sessions();
    test_bursts();
    test_fold();
    test_ninth_site();
    test_gate();
    test_ended();
    test_ops_on_flash();
    test_site_counts_kept();
    test_gate_saturates();
    test_burst_ends_with_its_act();
    test_fold_bound();
    test_reused_slot_list();
    test_backoffs();
    test_pin_loop();
    test_flood();
    test_power_cuts();
    test_failed_writes();
    test_update_counter();
    test_migration_and_downgrade();
    test_update_counter_after_downgrade();
    test_log_identity();
    test_clear();
    test_slot_record_check();
    test_slot_record_window();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
