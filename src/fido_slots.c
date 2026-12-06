/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP key slots from the phone: the protocol's state machine. No
 * hardware or operating system dependency; see fido_slots.h. The design is
 * key-slots v2 (sections 2 to 4) and the review's K1, K2, K7, K11, K13 and
 * K14; the frames and errors are docs/audit-log-and-slots.md section 7.3.
 *
 *   IDLE --BEGIN (Bluetooth: gates, frame, no op, no limit)--> BEGIN
 *   BEGIN --worker: gates, no FIDO request, quiet time, limit, slot--> WAIT_TOUCH
 *   BEGIN --worker refuses, or no decision within 200 ms--> IDLE
 *   WAIT_TOUCH --press after the dwell (erase: a 3 s hold)--> ARMED
 *   WAIT_TOUCH --30 s, CANCEL, owner leaves or loses a gate, a computer's
 *                FIDO request in flight or any FIDO request waiting (its
 *                presses then count only after 1.5 s), a short press in an
 *                erase wait--> UNAVAILABLE
 *   ARMED --CHUNK 0 then 1 (declared contribution only)--> ARMED
 *   ARMED --COMMIT--> COMMIT --worker: gates, no FIDO request--> APPLYING
 *   APPLYING --done--> IDLE;  --failed--> UNAVAILABLE
 *   ARMED, COMMIT --10 s, CANCEL, owner leaves or loses a gate--> UNAVAILABLE
 *   UNAVAILABLE --5 s, or the owner reads info--> IDLE
 *
 * Info (version 3) reports each connection's own latest change by its op
 * and begin_id, kept per connection in `recs` (see fido_slots.h).
 */
#include "fido_slots.h"

#include <string.h>

#define INFO_VERSION 3U
#define INFO_BACKEND 1U

void fs_zeroize(void *p, size_t len)
{
    volatile uint8_t *b = (volatile uint8_t *)p;

    while (len > 0U) {
        *b++ = 0U;
        len--;
    }
}

/* At least `ms` since `from`. A `now` read a moment before `from` (by
 * another thread) counts as no time at all, never as a wrapped clock. */
static bool elapsed(uint32_t now, uint32_t from, uint32_t ms)
{
    int32_t d = (int32_t)(now - from);

    return d >= 0 && (uint32_t)d >= ms;
}

void fs_init(struct fs *s, bool dev_touch, uint16_t begin_id_seed)
{
    memset(s, 0, sizeof(*s));
    s->dev_touch = dev_touch;
    s->begin_id = begin_id_seed;
    s->phase = FS_PHASE_IDLE;
    s->slot = FS_NONE;
    s->active = FS_NONE;
    s->storage_error = 1U; /* not known until the worker has looked */
}

bool fs_seed_begin_id(struct fs *s, uint16_t seed)
{
    if (s->begin_id_used) {
        return false;
    }
    s->begin_id = seed;
    return true;
}

/* Everything the op held that the next one must not see. */
static void clear_material(struct fs *s)
{
    fs_zeroize(s->contribution, sizeof(s->contribution));
    s->chunks = 0U;
    s->with_contribution = false;
    s->holding = false;
}

static void to_idle(struct fs *s, uint32_t now)
{
    clear_material(s);
    s->phase = FS_PHASE_IDLE;
    s->phase_at = now;
    s->owner = NULL;
    s->op = 0U;
    s->slot = FS_NONE;
}

/* The latest change of `conn` that info reports; NULL if none. */
static struct fs_rec *rec_of(struct fs *s, const void *conn)
{
    if (conn == NULL) {
        return NULL;
    }
    for (unsigned i = 0; i < FS_CONNS; i++) {
        if (s->recs[i].conn == conn) {
            return &s->recs[i];
        }
    }
    return NULL;
}

/* A record for `conn`'s new change: its own, or a free one. Records go
 * with their connection, so FS_CONNS above the number of connections never
 * fills; if it did, the first record is reused, and its connection then
 * reads op 0 and begin_id 0, which never reads as a success. */
static struct fs_rec *rec_for(struct fs *s, const void *conn)
{
    struct fs_rec *r = rec_of(s, conn);

    for (unsigned i = 0; r == NULL && i < FS_CONNS; i++) {
        if (s->recs[i].conn == NULL) {
            r = &s->recs[i];
        }
    }
    if (r == NULL) {
        r = &s->recs[0];
    }
    r->conn = conn;
    return r;
}

/* The op's wait for its press is over, however it ended: for a while a
 * press opens no pairing window (fs_pairing_hold_blocked). */
static void note_wait_over(struct fs *s, uint32_t now)
{
    if (s->phase == FS_PHASE_WAIT_TOUCH) {
        s->wait_over = true;
        s->wait_over_at = now;
    }
}

static void count_unpressed(struct fs *s, uint32_t now)
{
    if (s->expired_total < UINT32_MAX) {
        s->expired_total++;
    }
    if (s->expired_streak < FS_EXPIRED_LIMIT) {
        s->expired_streak++;
        if (s->expired_streak == FS_EXPIRED_LIMIT) {
            s->limit_from = now;
        }
    }
}

/* The op ends without effect. A WAIT_TOUCH that ends without anyone having
 * pressed counts towards the limit, whatever ended it: a timeout, a CANCEL,
 * a disconnect, a lost gate or a FIDO request. Otherwise a phone could keep
 * an op waiting by cancelling and beginning again just before each
 * timeout. An erase declined by a short press counts too (see press()). */
static void end_op(struct fs *s, uint32_t now, bool pressed)
{
    if (s->phase == FS_PHASE_WAIT_TOUCH && !pressed && !s->holding) {
        count_unpressed(s, now);
    }
    note_wait_over(s, now);
    clear_material(s);
    s->phase = FS_PHASE_UNAVAILABLE;
    s->phase_at = now;
}

/* A queued BEGIN nobody decided in time: never visible, never counted. */
static void drop_begin(struct fs *s, uint32_t now)
{
    s->decided = true;
    s->begin_result = FS_ERR_BUSY;
    to_idle(s, now);
}

static bool limited(const struct fs *s, uint32_t now)
{
    return s->expired_streak >= FS_EXPIRED_LIMIT && !elapsed(now, s->limit_from, FS_LIMIT_MS);
}

/* A BEGIN the limit refused: no op ever waited, but the phone asked, and
 * the count shows it, so asking through the five minutes leaves a trace. */
static void count_limit_refused(struct fs *s)
{
    if (s->limit_refused < UINT32_MAX) {
        s->limit_refused++;
    }
}

static void expire(struct fs *s, uint32_t now)
{
    if (s->expired_streak >= FS_EXPIRED_LIMIT && elapsed(now, s->limit_from, FS_LIMIT_MS)) {
        s->expired_streak = 0U;
    }
    /* Forgotten once over, so that no wrapped clock brings them back. */
    if (s->fido_dwell && elapsed(now, s->fido_dwell_from, FS_DWELL_MS)) {
        s->fido_dwell = false;
    }
    if (s->wait_over && elapsed(now, s->wait_over_at, FS_PAIRING_QUIET_MS)) {
        s->wait_over = false;
    }
    switch (s->phase) {
    case FS_PHASE_BEGIN:
        if (elapsed(now, s->phase_at, FS_BEGIN_DECISION_MS)) {
            drop_begin(s, now);
        }
        break;
    case FS_PHASE_WAIT_TOUCH:
        if (elapsed(now, s->phase_at, FS_WAIT_TOUCH_MS)) {
            end_op(s, now, false);
        }
        break;
    case FS_PHASE_ARMED:
        if (elapsed(now, s->phase_at, FS_ARMED_MS)) {
            end_op(s, now, false);
        }
        break;
    case FS_PHASE_COMMIT:
        if (elapsed(now, s->phase_at, FS_COMMIT_MS)) {
            end_op(s, now, false);
        }
        break;
    case FS_PHASE_UNAVAILABLE:
        if (elapsed(now, s->phase_at, FS_UNAVAILABLE_MS)) {
            to_idle(s, now);
        }
        break;
    case FS_PHASE_IDLE:
    case FS_PHASE_APPLYING:
    default:
        break;
    }
}

/* The op is live and can still be stopped: a lost gate or a departed
 * owner ends it. */
static bool stoppable(const struct fs *s)
{
    return s->phase == FS_PHASE_WAIT_TOUCH || s->phase == FS_PHASE_ARMED ||
           s->phase == FS_PHASE_COMMIT;
}

static int begin(struct fs *s, const void *conn, uint8_t op, uint8_t slot, bool contribution,
                 uint32_t now, uint32_t *ticket)
{
    if (slot >= FS_SLOTS) {
        return FS_ERR_SLOT;
    }
    if (s->phase != FS_PHASE_IDLE) {
        return FS_ERR_BUSY;
    }
    if (limited(s, now)) {
        count_limit_refused(s);
        return FS_ERR_BUSY;
    }
    clear_material(s);
    s->phase = FS_PHASE_BEGIN;
    s->phase_at = now;
    s->owner = conn;
    s->op = op;
    s->slot = slot;
    s->with_contribution = contribution;
    s->ticket++;
    s->decided = false;
    s->begin_result = FS_ERR_BUSY;
    *ticket = s->ticket;
    return FS_QUEUED;
}

/* FS_OK if `conn` owns the op; otherwise the error for a frame that needs
 * an op of its own. */
static int owned(const struct fs *s, const void *conn)
{
    if (s->phase == FS_PHASE_IDLE) {
        return FS_ERR_STATE;
    }
    return s->owner == conn ? FS_OK : FS_ERR_BUSY;
}

static int chunk(struct fs *s, const void *conn, const uint8_t *f, size_t len)
{
    int err = owned(s, conn);

    if (err != FS_OK) {
        return err;
    }
    if (len != 4U + FS_CHUNK_LEN || f[3] > 1U) {
        return FS_ERR_MALFORMED;
    }
    if (s->phase != FS_PHASE_ARMED || !s->with_contribution) {
        return FS_ERR_STATE;
    }
    if (f[2] != s->slot) {
        return FS_ERR_SLOT;
    }
    /* Chunk 0, then chunk 1, each once. */
    const uint8_t idx = f[3];
    if (s->chunks != (idx == 0U ? 0U : 1U)) {
        return FS_ERR_STATE;
    }
    memcpy(&s->contribution[(size_t)idx * FS_CHUNK_LEN], &f[4], FS_CHUNK_LEN);
    s->chunks = (uint8_t)(s->chunks | (1U << idx));
    return FS_OK;
}

static int commit(struct fs *s, const void *conn, uint8_t slot, uint32_t now)
{
    int err = owned(s, conn);

    if (err != FS_OK) {
        return err;
    }
    if (s->phase != FS_PHASE_ARMED) {
        return FS_ERR_STATE;
    }
    if (slot != s->slot) {
        return FS_ERR_SLOT;
    }
    if (s->with_contribution && s->chunks != 0x03U) {
        return FS_ERR_STATE; /* a declared contribution is all 32 bytes */
    }
    /* What the worker saw at its last turn; it checks again at apply. */
    if (s->conflict) {
        end_op(s, now, true);
        return FS_ERR_BUSY;
    }
    if (s->storage_error != 0U) {
        end_op(s, now, true);
        return FS_ERR_STORAGE;
    }
    /* "Accepted, applying": the phone confirms the outcome from info and
     * from the log record, never from this answer alone (K13). */
    s->phase = FS_PHASE_COMMIT;
    s->phase_at = now;
    return FS_OK;
}

static int cancel(struct fs *s, const void *conn, uint32_t now)
{
    if (s->phase == FS_PHASE_IDLE || s->phase == FS_PHASE_UNAVAILABLE) {
        return FS_OK; /* nothing to cancel */
    }
    if (s->owner != conn) {
        return FS_ERR_BUSY;
    }
    if (s->phase == FS_PHASE_BEGIN) {
        drop_begin(s, now);
        return FS_OK;
    }
    if (s->phase == FS_PHASE_APPLYING) {
        return FS_ERR_STATE; /* too late */
    }
    end_op(s, now, false);
    return FS_OK;
}

int fs_command(struct fs *s, const void *conn, const struct fs_gates *g, const uint8_t *frame,
               size_t len, uint32_t now, uint32_t *ticket)
{
    expire(s, now);
    /* A development build counts a serial line as a press: no slot op may
     * run there (K14), so every command is refused. */
    if (s->dev_touch) {
        return FS_ERR_UNSUPPORTED;
    }
    if (frame == NULL || conn == NULL || g == NULL || ticket == NULL) {
        return FS_ERR_MALFORMED;
    }
    /* An exact key is imported only over a physical link: never here. */
    if (len >= 2U && frame[1] == FS_OP_LOAD) {
        return FS_ERR_UNSUPPORTED;
    }
    if (!g->session || g->factory_pin) {
        /* The owner without its gates keeps no op (K7). */
        if (s->owner == conn && stoppable(s)) {
            end_op(s, now, false);
        }
        return g->session ? FS_ERR_FACTORY_PIN : FS_ERR_SESSION;
    }
    if (len < 3U) {
        return FS_ERR_MALFORMED;
    }
    const uint8_t version = frame[0];
    const uint8_t op = frame[1];
    const uint8_t slot = frame[2];
    if (version != 1U && version != 2U) {
        return FS_ERR_UNSUPPORTED;
    }
    switch (op) {
    case FS_OP_GENERATE:
        /* The contribution is exactly 32 bytes or none (0 or 1 here). */
        if (version != 2U || len != 4U || frame[3] > 1U) {
            return FS_ERR_MALFORMED;
        }
        return begin(s, conn, op, slot, frame[3] == 1U, now, ticket);
    case FS_OP_ERASE:
    case FS_OP_SELECT:
        if (version != 1U || len != 3U) {
            return FS_ERR_MALFORMED;
        }
        return begin(s, conn, op, slot, false, now, ticket);
    case FS_OP_CHUNK:
        return chunk(s, conn, frame, len);
    case FS_OP_COMMIT:
        if (len != 3U) {
            return FS_ERR_MALFORMED;
        }
        return commit(s, conn, slot, now);
    case FS_OP_CANCEL:
        if (len != 3U) {
            return FS_ERR_MALFORMED;
        }
        return cancel(s, conn, now);
    default:
        return FS_ERR_UNSUPPORTED;
    }
}

uint8_t fs_begin_answer(struct fs *s, uint32_t ticket, uint32_t now)
{
    expire(s, now);
    if (ticket != s->ticket) {
        return FS_ERR_BUSY;
    }
    if (s->phase == FS_PHASE_BEGIN) {
        drop_begin(s, now);
    }
    return s->decided ? s->begin_result : FS_ERR_BUSY;
}

static uint8_t wire_state(enum fs_phase phase)
{
    switch (phase) {
    case FS_PHASE_WAIT_TOUCH:
        return FS_STATE_WAIT_TOUCH;
    case FS_PHASE_ARMED:
        return FS_STATE_ARMED;
    case FS_PHASE_COMMIT:
    case FS_PHASE_APPLYING:
        return FS_STATE_APPLYING;
    case FS_PHASE_UNAVAILABLE:
        return FS_STATE_UNAVAILABLE;
    case FS_PHASE_IDLE:
    case FS_PHASE_BEGIN: /* WAIT_TOUCH shows only once the worker entered it */
    default:
        return FS_STATE_IDLE;
    }
}

void fs_info(struct fs *s, const void *conn, uint32_t now, uint8_t out[FS_INFO_LEN])
{
    expire(s, now);
    uint8_t state = FS_STATE_IDLE;
    uint8_t pending = FS_NONE;
    uint8_t op = 0U;
    uint16_t id = 0U;
    const bool mine = conn != NULL && s->owner == conn;

    if (mine && s->phase != FS_PHASE_IDLE && s->phase != FS_PHASE_BEGIN) {
        /* This connection's change, running or just ended without effect. */
        state = wire_state(s->phase);
        pending = s->slot;
        op = s->op;
        id = s->begin_id;
        if (s->phase == FS_PHASE_UNAVAILABLE) {
            to_idle(s, now); /* the owner has seen it */
        }
    } else if (!mine && s->phase != FS_PHASE_IDLE) {
        /* Another connection's change, or one whose owner left: never
         * WAIT_TOUCH, so no other app is told to ask for a press, and
         * nothing about it. */
        state = FS_STATE_UNAVAILABLE;
    } else {
        /* This connection's latest change, over: op only if it was done. */
        const struct fs_rec *r = rec_of(s, conn);

        if (r != NULL) {
            id = r->begin_id;
            op = r->done ? r->op : 0U;
        }
    }
    out[0] = INFO_VERSION;
    out[1] = FS_INFO_LEN;
    out[2] = s->occupied;
    out[3] = s->active;
    out[4] = INFO_BACKEND;
    out[5] = state;
    out[6] = pending;
    out[7] = s->storage_error;
    out[8] = op;
    out[9] = (uint8_t)id;
    out[10] = (uint8_t)(id >> 8);
}

uint32_t fs_expired_total(const struct fs *s)
{
    return s->expired_total;
}

uint32_t fs_limit_refused_total(const struct fs *s)
{
    return s->limit_refused;
}

uint32_t fs_unanswered_total(const struct fs *s)
{
    return s->expired_total > UINT32_MAX - s->limit_refused ? UINT32_MAX
                                                             : s->expired_total + s->limit_refused;
}

bool fs_counts_held(const struct fs *s)
{
    return s->expired_streak != 0U || s->expired_total != 0U || s->limit_refused != 0U;
}

void fs_disconnected(struct fs *s, const void *conn, uint32_t now)
{
    expire(s, now);
    struct fs_rec *r = rec_of(s, conn);

    if (r != NULL) {
        memset(r, 0, sizeof(*r));
    }
    if (conn == NULL || s->owner != conn) {
        return;
    }
    if (s->phase == FS_PHASE_BEGIN) {
        drop_begin(s, now);
        return;
    }
    if (stoppable(s)) {
        end_op(s, now, false);
    }
    /* An op being applied finishes; its result is shown to nobody's
     * connection in particular. */
    s->owner = NULL;
}

const void *fs_owner(const struct fs *s)
{
    return s->owner;
}

bool fs_begin_pending(const struct fs *s, uint8_t *op, uint8_t *slot)
{
    if (s->phase != FS_PHASE_BEGIN) {
        return false;
    }
    *op = s->op;
    *slot = s->slot;
    return true;
}

static bool gates_ok(const struct fs_gates *g)
{
    return g->session && !g->factory_pin;
}

static void arm(struct fs *s, uint32_t now)
{
    note_wait_over(s, now);
    s->holding = false;
    s->phase = FS_PHASE_ARMED;
    s->phase_at = now;
}

/* The press, in WAIT_TOUCH with no FIDO request in flight. Only a down
 * edge seen since WAIT_TOUCH began counts (a button already held gives
 * none), and none in the first FS_DWELL_MS: a finger already moving for
 * something else lands there. An erase takes a hold of FS_ERASE_HOLD_MS, a
 * gesture nothing else uses; letting go sooner declines it. A declined
 * erase counts towards the limit like an unpressed one: it ended without
 * effect, and otherwise a phone could ask again and again, each time on the
 * strength of a press the person made for something else. */
static void press(struct fs *s, uint32_t now, bool edge, bool down)
{
    if (edge && elapsed(now, s->phase_at, FS_DWELL_MS)) {
        if (s->op == FS_OP_ERASE) {
            s->holding = true;
            s->hold_from = now;
        } else {
            arm(s, now);
            return;
        }
    }
    if (s->holding) {
        if (!down) {
            s->holding = false;
            end_op(s, now, false);
        } else if (elapsed(now, s->hold_from, FS_ERASE_HOLD_MS)) {
            arm(s, now);
        }
    }
}

static uint8_t decide(struct fs *s, const struct fs_tick *in)
{
    if (!in->owner.session) {
        return FS_ERR_SESSION;
    }
    if (in->owner.factory_pin) {
        return FS_ERR_FACTORY_PIN;
    }
    if (in->conflict || in->other_wait) {
        return FS_ERR_BUSY;
    }
    if (in->wait_ended && !elapsed(in->now, in->wait_ended_at, FS_QUIET_MS)) {
        return FS_ERR_BUSY;
    }
    if (limited(s, in->now)) {
        count_limit_refused(s);
        return FS_ERR_BUSY;
    }
    if (in->storage_error != 0U || in->log_unchecked) {
        return FS_ERR_STORAGE;
    }
    if (!in->begin_allowed) {
        return FS_ERR_SLOT;
    }
    return FS_OK;
}

unsigned fs_worker(struct fs *s, const struct fs_tick *in, struct fs_apply *apply)
{
    const uint32_t now = in->now;
    unsigned todo = 0U;

    s->occupied = in->occupied;
    s->active = in->active;
    s->storage_error = in->storage_error;
    s->conflict = in->conflict;
    expire(s, now);

    const bool edge = in->button && !s->button;
    s->button = in->button;

    /* While the op waits, a press is the op's or nobody's. If a FIDO
     * request waits as well, it goes to neither and both end. */
    if (s->phase == FS_PHASE_WAIT_TOUCH) {
        todo |= FS_DO_DROP_PRESS;
        if (edge && in->other_wait) {
            todo |= FS_DO_END_OTHERS;
        }
    }

    /* The owner's gates again, on every turn (K7). */
    if (stoppable(s) && !gates_ok(&in->owner)) {
        end_op(s, now, false);
    }

    if (s->phase == FS_PHASE_WAIT_TOUCH) {
        if (in->other_wait || in->fido_busy) {
            /* A FIDO request waits for a press, or a computer's request is
             * on its way to one (being received, held by the sign-in log,
             * waiting for the phone's verification): the browser already
             * asks for a press, so a press now may be meant for it and must
             * not approve the op. A finger already moving for the op lands
             * in the request's wait instead: no press counts for it until
             * FS_DWELL_MS after this, and one that goes down in that time
             * is used up (dropped below on every turn). The phone's own
             * requests that never wait for a press do not end it: none of
             * them can take a press, and one that would is refused while a
             * change is live (fido2_usb.c). */
            end_op(s, now, edge);
            s->fido_dwell = true;
            s->fido_dwell_from = now;
        } else {
            press(s, now, edge, in->button);
        }
    }

    if (s->phase == FS_PHASE_COMMIT) {
        if (in->conflict || in->storage_error != 0U) {
            end_op(s, now, true);
        } else {
            apply->op = s->op;
            apply->slot = s->slot;
            apply->has_contribution = s->with_contribution;
            if (s->with_contribution) {
                memcpy(apply->contribution, s->contribution, FS_CONTRIBUTION_LEN);
            } else {
                fs_zeroize(apply->contribution, FS_CONTRIBUTION_LEN);
            }
            clear_material(s);
            s->phase = FS_PHASE_APPLYING;
            s->phase_at = now;
            todo |= FS_DO_APPLY;
        }
    }

    /* The BEGIN is decided here, on the worker, which also owns the
     * button: an earlier press cannot reach the op (K11). */
    if (s->phase == FS_PHASE_BEGIN) {
        const uint8_t r = decide(s, in);

        s->decided = true;
        s->begin_result = r;
        todo |= FS_DO_BEGIN_DECIDED;
        if (r == FS_OK) {
            struct fs_rec *rec = rec_for(s, s->owner);

            s->begin_id++;
            if (s->begin_id == 0U) {
                s->begin_id = 1U; /* 0 reads as "no change" */
            }
            s->begin_id_used = true;
            rec->begin_id = s->begin_id;
            rec->op = s->op;
            rec->done = false;
            s->phase = FS_PHASE_WAIT_TOUCH;
            s->phase_at = now;
            s->holding = false;
            todo |= FS_DO_DROP_PRESS;
        } else {
            to_idle(s, now);
        }
    }
    if (s->fido_dwell) {
        todo |= FS_DO_DROP_PRESS;
    }
    return todo;
}

void fs_applied(struct fs *s, uint8_t result, uint8_t occupied, uint8_t active,
                uint8_t storage_error, uint32_t now)
{
    s->occupied = occupied;
    s->active = active;
    s->storage_error = storage_error;
    if (s->phase != FS_PHASE_APPLYING) {
        return;
    }
    if (result == FS_APPLIED_DONE) {
        struct fs_rec *r = rec_of(s, s->owner);

        if (r != NULL) {
            r->done = true;
        }
        s->expired_streak = 0U; /* a pressed, completed op lifts the limit */
        to_idle(s, now);
    } else {
        end_op(s, now, true);
    }
}

void fs_press_wanted(const struct fs *s, bool *wanted, bool *erase)
{
    *wanted = s->phase == FS_PHASE_WAIT_TOUCH;
    *erase = *wanted && s->op == FS_OP_ERASE;
}

bool fs_change_live(const struct fs *s)
{
    return s->phase == FS_PHASE_WAIT_TOUCH || s->phase == FS_PHASE_ARMED ||
           s->phase == FS_PHASE_COMMIT || s->phase == FS_PHASE_APPLYING;
}

void fs_debounce_init(struct fs_debounce *d, bool level, uint32_t now)
{
    d->raw = level;
    d->raw_at = now;
    d->level = level;
}

bool fs_debounce(struct fs_debounce *d, bool raw, uint32_t now)
{
    if (raw != d->raw) {
        d->raw = raw;
        d->raw_at = now;
    } else if (raw != d->level && elapsed(now, d->raw_at, FS_DEBOUNCE_MS)) {
        d->level = raw;
    }
    return d->level;
}

bool fs_pairing_hold_blocked(const struct fs *s, uint32_t now)
{
    return s->phase == FS_PHASE_BEGIN || s->phase == FS_PHASE_WAIT_TOUCH ||
           (s->wait_over && !elapsed(now, s->wait_over_at, FS_PAIRING_QUIET_MS));
}
