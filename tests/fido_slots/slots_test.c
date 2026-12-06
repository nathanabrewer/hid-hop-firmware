/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host test of the key slot protocol's state machine (src/fido_slots.c),
 * built and run by scripts/check_fido_slots.sh with the system compiler.
 *
 * The test plays both callers: the Bluetooth handlers (frames, info reads,
 * disconnects, the wait for a BEGIN's decision) and the FIDO worker (one
 * turn every 20 ms with the button, the FIDO requests and the gates as the
 * test sets them). The cases are the C list of section 10 of the key-slots
 * v2 design, the review's K1, K2, K7, K11, K13 and K14, and the follow-up
 * review of the app (R39): info version 3, the dwell after a FIDO request
 * cancels an op, the pairing quiet time, every cause of an unpressed BEGIN,
 * the phone's PIN request refused while a change is live, and the power-up
 * log check. Connections are addresses in this file; every value is
 * invented.
 */
#include "fido_slots.h"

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

/* ---- the two callers --------------------------------------------------- */

static const int conn_a_id = 1;
static const int conn_b_id = 2;
static const int conn_c_id = 3;
static const int conn_d_id = 4;
static const int conn_e_id = 5;
#define CONN_A ((const void *)&conn_a_id)
#define CONN_B ((const void *)&conn_b_id)
#define CONN_C ((const void *)&conn_c_id)
#define CONN_D ((const void *)&conn_d_id)
#define CONN_E ((const void *)&conn_e_id)

#define TURN_MS 20U
#define SEED 0x4D20U /* the power-up's random begin_id, as the test picks it */

/* What the worker sees, as the test sets it. */
struct world {
    uint32_t now;
    bool button;
    bool other_wait;
    bool fido_busy;
    bool conflict;
    bool wait_ended;
    uint32_t wait_ended_at;
    struct fs_gates gates_a;
    struct fs_gates gates_b;
    bool allowed;
    bool log_unchecked;
    uint8_t occupied;
    uint8_t active;
    uint8_t storage_error;
};

static struct fs S;
static struct world W;
static struct fs_apply last_apply;
static unsigned last_todo;
static unsigned all_todo; /* every bit returned since the test last cleared it */
static int applies;
static int decisions;

static const struct fs_gates GATES_OK = { .session = true, .factory_pin = false };
static const struct fs_gates GATES_NO_SESSION = { .session = false, .factory_pin = false };
static const struct fs_gates GATES_FACTORY = { .session = true, .factory_pin = true };

static void reset_world(uint32_t start)
{
    memset(&W, 0, sizeof(W));
    W.now = start;
    W.gates_a = GATES_OK;
    W.gates_b = GATES_OK;
    W.allowed = true;
    W.occupied = 0x01U;
    W.active = 0U;
    fs_init(&S, false, SEED);
    memset(&last_apply, 0xA5, sizeof(last_apply));
    last_todo = 0U;
    all_todo = 0U;
    applies = 0;
    decisions = 0;
}

static struct fs_gates gates_of(const void *conn)
{
    if (conn == CONN_A) {
        return W.gates_a;
    }
    if (conn == CONN_B) {
        return W.gates_b;
    }
    if (conn == CONN_C || conn == CONN_D || conn == CONN_E) {
        return GATES_OK;
    }
    return GATES_NO_SESSION;
}

/* One worker turn at W.now. */
static unsigned turn(void)
{
    struct fs_tick in = {
        .now = W.now,
        .button = W.button,
        .other_wait = W.other_wait,
        .fido_busy = W.fido_busy,
        .conflict = W.conflict,
        .wait_ended = W.wait_ended,
        .wait_ended_at = W.wait_ended_at,
        .owner = gates_of(fs_owner(&S)),
        .begin_allowed = W.allowed,
        .log_unchecked = W.log_unchecked,
        .occupied = W.occupied,
        .active = W.active,
        .storage_error = W.storage_error,
    };
    uint8_t op = 0;
    uint8_t slot = 0;
    bool pending = fs_begin_pending(&S, &op, &slot);
    struct fs_apply apply;
    memset(&apply, 0xA5, sizeof(apply));
    unsigned todo = fs_worker(&S, &in, &apply);
    if (todo & FS_DO_APPLY) {
        last_apply = apply;
        applies++;
    }
    if (todo & FS_DO_BEGIN_DECIDED) {
        CHECK(pending);
        decisions++;
    }
    last_todo = todo;
    all_todo |= todo;
    return todo;
}

/* Worker turns every TURN_MS for `ms`, the button held as W.button. */
static void run(uint32_t ms)
{
    for (uint32_t t = 0; t < ms; t += TURN_MS) {
        W.now += TURN_MS;
        turn();
    }
}

static int cmd_g(const void *conn, struct fs_gates g, const uint8_t *f, size_t n, uint32_t *ticket)
{
    uint32_t unused = 0;
    return fs_command(&S, conn, &g, f, n, W.now, ticket ? ticket : &unused);
}

static int cmd(const void *conn, const uint8_t *f, size_t n)
{
    return cmd_g(conn, gates_of(conn), f, n, NULL);
}

/* A BEGIN as the Bluetooth handler sends it: queued, one worker turn, then
 * the answer. */
static int begin_g(const void *conn, struct fs_gates g, const uint8_t *f, size_t n)
{
    uint32_t ticket = 0;
    int rc = cmd_g(conn, g, f, n, &ticket);
    if (rc != FS_QUEUED) {
        return rc;
    }
    W.now += 1U;
    turn();
    return fs_begin_answer(&S, ticket, W.now);
}

static int begin(const void *conn, const uint8_t *f, size_t n)
{
    return begin_g(conn, gates_of(conn), f, n);
}

static const uint8_t GEN1[] = { 2, FS_OP_GENERATE, 1, 0 };
static const uint8_t GEN1_C[] = { 2, FS_OP_GENERATE, 1, 1 };
static const uint8_t ERASE1[] = { 1, FS_OP_ERASE, 1 };
static const uint8_t SELECT1[] = { 1, FS_OP_SELECT, 1 };
static const uint8_t COMMIT1[] = { 1, FS_OP_COMMIT, 1 };
static const uint8_t CANCEL1[] = { 1, FS_OP_CANCEL, 1 };

static void chunk_frame(uint8_t *f, uint8_t idx, uint8_t fill)
{
    f[0] = 2;
    f[1] = FS_OP_CHUNK;
    f[2] = 1;
    f[3] = idx;
    memset(&f[4], fill, FS_CHUNK_LEN);
}

static void info(const void *conn, uint8_t out[FS_INFO_LEN])
{
    fs_info(&S, conn, W.now, out);
}

/* op and begin_id of an info read. */
static uint8_t info_op(const uint8_t out[FS_INFO_LEN])
{
    return out[8];
}

static uint16_t info_id(const uint8_t out[FS_INFO_LEN])
{
    return (uint16_t)(out[9] | (out[10] << 8));
}

static uint8_t state_seen(const void *conn)
{
    uint8_t out[FS_INFO_LEN];
    info(conn, out);
    return out[5];
}

/* State as seen by a connection, without the owner's read side effect. */
static uint8_t peek_state(const void *conn)
{
    struct fs copy = S;
    uint8_t out[FS_INFO_LEN];
    fs_info(&copy, conn, W.now, out);
    return out[5];
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0U) {
            return false;
        }
    }
    return true;
}

/* A press: down for `hold_ms`, then up, with worker turns throughout. */
static void press_for(uint32_t hold_ms)
{
    W.button = true;
    run(hold_ms);
    W.button = false;
    run(TURN_MS);
}

/* From IDLE to ARMED with a press after the dwell. */
static void arm_op(const uint8_t *f, size_t n)
{
    CHECK(begin(CONN_A, f, n) == FS_OK);
    run(FS_DWELL_MS);
    if (f[1] == FS_OP_ERASE) {
        press_for(FS_ERASE_HOLD_MS + TURN_MS);
    } else {
        press_for(TURN_MS * 2U);
    }
}

/* ---- tests ------------------------------------------------------------- */

static void test_numbers(void)
{
    /* The protocol's numbers (docs/audit-log-and-slots.md 7.3, design v2). */
    CHECK(FS_ERR_BUSY == 0x80 && FS_ERR_STATE == 0x81 && FS_ERR_SLOT == 0x82);
    CHECK(FS_ERR_SESSION == 0x83 && FS_ERR_STORAGE == 0x84 && FS_ERR_UNSUPPORTED == 0x85);
    CHECK(FS_ERR_MALFORMED == 0x86 && FS_ERR_FACTORY_PIN == 0x88);
    CHECK(FS_STATE_IDLE == 0 && FS_STATE_WAIT_TOUCH == 1 && FS_STATE_ARMED == 2);
    CHECK(FS_STATE_APPLYING == 3 && FS_STATE_UNAVAILABLE == 4);
    CHECK(FS_WAIT_TOUCH_MS == 30000 && FS_ARMED_MS == 10000 && FS_UNAVAILABLE_MS == 5000);
    CHECK(FS_DWELL_MS == 1500 && FS_QUIET_MS == 3000 && FS_ERASE_HOLD_MS == 3000);
    CHECK(FS_EXPIRED_LIMIT == 3 && FS_LIMIT_MS == 300000 && FS_BEGIN_DECISION_MS == 200);
}

static void test_info_layout(void)
{
    reset_world(1000);
    CHECK(FS_INFO_LEN == 11U);
    uint8_t out[FS_INFO_LEN];
    /* Before the worker has looked at the slots, the store is "not usable". */
    info(CONN_A, out);
    CHECK(out[0] == 3 && out[1] == 11 && out[4] == 1 && out[5] == 0 && out[6] == 0xFF);
    CHECK(out[7] == 1 && out[3] == 0xFF);
    W.occupied = 0x05;
    W.active = 2;
    turn();
    info(CONN_A, out);
    /* No change of its own yet: op 0, begin_id 0. */
    const uint8_t want[FS_INFO_LEN] = { 3, 11, 0x05, 2, 1, 0, 0xFF, 0, 0, 0, 0 };
    CHECK(memcmp(out, want, sizeof(want)) == 0);
    /* An accepted BEGIN: op and begin_id, little-endian, the seed's next. */
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    const uint16_t id = (uint16_t)(SEED + 1U);
    const uint8_t want2[FS_INFO_LEN] = { 3, 11, 0x05, 2, 1, FS_STATE_WAIT_TOUCH, 1, 0,
                                         FS_OP_SELECT, (uint8_t)id, (uint8_t)(id >> 8) };
    CHECK(memcmp(out, want2, sizeof(want2)) == 0);
}

static void test_generate_select_erase(void)
{
    reset_world(5000);
    turn();
    /* GENERATE, no contribution. */
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    bool wanted = false, erase = true;
    fs_press_wanted(&S, &wanted, &erase);
    CHECK(wanted && !erase);
    run(FS_DWELL_MS);
    press_for(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    fs_press_wanted(&S, &wanted, &erase);
    CHECK(!wanted && !erase);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    CHECK(peek_state(CONN_A) == FS_STATE_APPLYING);
    CHECK(applies == 0); /* the Bluetooth side never applies */
    turn();
    CHECK(applies == 1 && last_apply.op == FS_OP_GENERATE && last_apply.slot == 1);
    CHECK(!last_apply.has_contribution && all_zero(last_apply.contribution, FS_CONTRIBUTION_LEN));
    CHECK(peek_state(CONN_A) == FS_STATE_APPLYING);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 0, 0, W.now);
    uint8_t out[FS_INFO_LEN];
    info(CONN_A, out);
    CHECK(out[2] == 0x03 && out[3] == 0 && out[5] == FS_STATE_IDLE && out[6] == 0xFF);

    /* SELECT. */
    W.occupied = 0x03;
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(applies == 2 && last_apply.op == FS_OP_SELECT && last_apply.slot == 1);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    CHECK(state_seen(CONN_A) == FS_STATE_IDLE);

    /* ERASE: the light says erase; a hold of three seconds approves it. */
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    fs_press_wanted(&S, &wanted, &erase);
    CHECK(wanted && erase);
    run(FS_DWELL_MS);
    W.button = true;
    run(FS_ERASE_HOLD_MS - TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH); /* not yet */
    run(TURN_MS * 2U);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    W.button = false;
    run(TURN_MS);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(applies == 3 && last_apply.op == FS_OP_ERASE && last_apply.slot == 1);
    /* A failed apply ends as UNAVAILABLE, not IDLE. */
    fs_applied(&S, 4, 0x03, 1, 1, W.now);
    uint8_t out2[FS_INFO_LEN];
    info(CONN_A, out2);
    CHECK(out2[5] == FS_STATE_UNAVAILABLE && out2[6] == 1 && out2[7] == 1);
    CHECK(state_seen(CONN_A) == FS_STATE_IDLE); /* the owner's read ended it */
}

/* K11: WAIT_TOUCH begins on the worker. A press made before that, and a
 * button already held when it begins, approve nothing. */
static void test_press_before_begin(void)
{
    reset_world(10000);
    turn();
    /* A press lands while the BEGIN is queued, before the worker turn. */
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE); /* not WAIT_TOUCH until the worker says */
    CHECK(peek_state(CONN_B) == FS_STATE_UNAVAILABLE);
    W.button = true; /* the button went down before the worker's turn */
    W.now += 5;
    unsigned todo = turn();
    CHECK(todo & FS_DO_BEGIN_DECIDED);
    CHECK(todo & FS_DO_DROP_PRESS); /* the press already pending is forgotten */
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_OK);
    /* Held for ever: no edge, no approval. */
    run(FS_WAIT_TOUCH_MS - 100U);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    /* Released and pressed again: that one counts. */
    W.button = false;
    run(TURN_MS);
    press_for(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);

    /* An erase with the button already held: neither approves nor cancels
     * on release. */
    reset_world(20000);
    turn();
    W.button = true;
    run(TURN_MS);
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_ERASE_HOLD_MS * 2U);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    W.button = false;
    run(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
}

/* K1: no press counts in the first 1.5 s; an erase needs a hold of 3 s and
 * a short press cancels it. */
static void test_dwell_and_hold(void)
{
    reset_world(30000);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    uint32_t entered = W.now;
    run(FS_DWELL_MS - 3U * TURN_MS);
    press_for(TURN_MS); /* still in the dwell when it went down */
    CHECK(W.now - entered >= FS_DWELL_MS - TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    press_for(TURN_MS); /* after the dwell */
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);

    /* Exactly at the end of the dwell counts. */
    reset_world(40000);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    entered = W.now;
    W.now = entered + FS_DWELL_MS - 1U;
    W.button = true;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    W.button = false;
    turn();
    W.now = entered + FS_DWELL_MS;
    W.button = true;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);

    /* Erase: a short press after the dwell declines it. It ended without
     * effect, so it counts towards the limit like an unpressed one
     * (K-C2): presses made for something else cannot renew it for ever. */
    reset_world(50000);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    press_for(FS_ERASE_HOLD_MS - 2U * TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 1U);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(state_seen(CONN_A) == FS_STATE_IDLE);

    /* Erase: a hold that begins in the dwell does not count, however long. */
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS / 2U);
    W.button = true;
    run(FS_ERASE_HOLD_MS * 2U);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    W.button = false;
    run(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    /* A hold of exactly three seconds approves. */
    W.button = true;
    turn();
    uint32_t down = W.now;
    W.now = down + FS_ERASE_HOLD_MS - 1U;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    W.now = down + FS_ERASE_HOLD_MS;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);

    /* A hold still running when the 30 s end: the op expires; the hold was
     * a press, so it is not an unpressed BEGIN. */
    reset_world(60000);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_WAIT_TOUCH_MS - 2000U);
    W.button = true;
    run(2500U);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 0U);
}

static void test_timers(void)
{
    /* WAIT_TOUCH: 30 s, then UNAVAILABLE, counted. */
    reset_world(70000);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    uint32_t entered = W.now;
    W.now = entered + FS_WAIT_TOUCH_MS - 1U;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    W.now = entered + FS_WAIT_TOUCH_MS;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 1U);

    /* UNAVAILABLE is sticky for 5 s for everyone; a non-owner's read does
     * not end it, the owner's does. */
    CHECK(state_seen(CONN_B) == FS_STATE_UNAVAILABLE);
    CHECK(state_seen(CONN_B) == FS_STATE_UNAVAILABLE);
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    CHECK(begin(CONN_B, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    uint32_t ended = W.now;
    W.now = ended + FS_UNAVAILABLE_MS - 1U;
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    W.now = ended + FS_UNAVAILABLE_MS;
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE && peek_state(CONN_B) == FS_STATE_IDLE);

    /* ARMED: 10 s, then UNAVAILABLE; not counted (it was pressed). */
    reset_world(80000);
    turn();
    arm_op(GEN1, sizeof(GEN1));
    uint32_t armed = W.now;
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    W.now = armed + FS_ARMED_MS - TURN_MS * 4U; /* the press was two turns before */
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    W.now = armed + FS_ARMED_MS;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE);
    CHECK(fs_expired_total(&S) == 0U);
    CHECK(applies == 0);

    /* A COMMIT the worker does not reach within 10 s is not applied. */
    reset_world(90000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    W.now += FS_COMMIT_MS;
    turn();
    CHECK(applies == 0 && peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
}

/* A BEGIN the worker does not decide within 200 ms is dropped, and the
 * answer is busy; the worker never enters WAIT_TOUCH for it afterwards. */
static void test_begin_decision_deadline(void)
{
    reset_world(100000);
    turn();
    uint32_t ticket = 0;
    CHECK(cmd(CONN_A, GEN1, sizeof(GEN1)) == FS_QUEUED);
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_ERR_BUSY);
    /* The handler's first ticket was not kept: ask again properly. */
    reset_world(100000);
    turn();
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.now += FS_BEGIN_DECISION_MS;
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_BUSY);
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE && peek_state(CONN_B) == FS_STATE_IDLE);
    unsigned todo = turn();
    CHECK(!(todo & FS_DO_BEGIN_DECIDED));
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE);
    CHECK(fs_expired_total(&S) == 0U);

    /* The handler gives up first (its wait ran out), the worker's turn
     * comes after: nothing is entered. */
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.now += 50;
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_BUSY);
    todo = turn();
    CHECK(!(todo & FS_DO_BEGIN_DECIDED) && peek_state(CONN_A) == FS_STATE_IDLE);

    /* The worker decided late but within 200 ms: accepted. */
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.now += FS_BEGIN_DECISION_MS - 1U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_OK);
    CHECK(fs_begin_answer(&S, ticket + 1U, W.now) == FS_ERR_BUSY);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);

    /* A worker clock read a moment before the BEGIN was queued is not a
     * wrapped clock: the BEGIN is decided, not dropped. */
    reset_world(110000);
    turn();
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.now -= 3U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now + 3U) == FS_OK);
}

/* K1: three BEGINs that end without a press refuse BEGIN for every
 * connection for five minutes; a disconnect does not lift it; a pressed
 * and completed op does. */
static void test_unpressed_limit(void)
{
    reset_world(200000);
    turn();
    /* One expires, one is cancelled in WAIT_TOUCH, one loses its owner. */
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(FS_WAIT_TOUCH_MS);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(TURN_MS * 5U);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(begin(CONN_B, SELECT1, sizeof(SELECT1)) == FS_OK);
    fs_disconnected(&S, CONN_B, W.now);
    CHECK(fs_expired_total(&S) == 3U);
    W.now += FS_UNAVAILABLE_MS;
    uint32_t limit_from = W.now;
    turn();
    /* Every connection is refused, by the Bluetooth side at once. */
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_ERR_BUSY);
    CHECK(begin(CONN_B, ERASE1, sizeof(ERASE1)) == FS_ERR_BUSY);
    /* A disconnect does not lift it. */
    fs_disconnected(&S, CONN_A, W.now);
    fs_disconnected(&S, CONN_B, W.now);
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    /* Refused BEGINs are not unpressed BEGINs: no op was ever waiting. */
    CHECK(fs_expired_total(&S) == 3U);
    /* Five minutes after the third, BEGIN works again. */
    W.now = limit_from + FS_LIMIT_MS - FS_UNAVAILABLE_MS - 1U;
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    W.now = limit_from - FS_UNAVAILABLE_MS + FS_LIMIT_MS;
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(fs_expired_total(&S) == 4U);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Two more unpressed, then a pressed and completed op: the streak is
     * gone, so three more are needed before the limit. */
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    arm_op(GEN1, sizeof(GEN1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 0, 0, W.now);
    for (int i = 0; i < 2; i++) {
        CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
        CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
        CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    }
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    CHECK(fs_expired_total(&S) == 8U);

    /* A failed apply does not lift it: only a completed op does. */
    reset_world(300000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    for (int i = 0; i < 3; i++) {
        if (i == 0) {
            turn();
            fs_applied(&S, 4, 0x01, 0, 0, W.now);
            CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
        }
        CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
        CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
        CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    }
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);

    /* The count survives everything but a power-up, and saturates. */
    S.expired_total = UINT32_MAX - 1U;
    S.expired_streak = 0U;
    for (int i = 0; i < 2; i++) {
        CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
        CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
        CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    }
    CHECK(fs_expired_total(&S) == UINT32_MAX);
}

/* K1: BEGIN is refused for 3 s after any FIDO request stopped waiting for
 * a press. */
static void test_quiet_time(void)
{
    reset_world(400000);
    turn();
    W.wait_ended = true;
    W.wait_ended_at = W.now;
    W.now += FS_QUIET_MS - 2U;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE);
    W.now = W.wait_ended_at + FS_QUIET_MS - 1U; /* begin() adds 1 ms */
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    CHECK(fs_expired_total(&S) == 0U);
}

/* K3, K1: any FIDO request in flight or parked refuses BEGIN and COMMIT;
 * one that starts waiting cancels an op in WAIT_TOUCH; a press while both
 * wait goes to neither. */
static void test_conflicts(void)
{
    reset_world(500000);
    turn();
    W.conflict = true;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    W.conflict = false;
    W.other_wait = true;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    W.other_wait = false;
    CHECK(fs_expired_total(&S) == 0U && applies == 0);

    /* A FIDO request starts waiting during WAIT_TOUCH: the op ends,
     * counted as unpressed; no press is involved, so nothing else ends. */
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(FS_DWELL_MS);
    W.other_wait = true;
    unsigned todo = turn();
    CHECK(todo & FS_DO_DROP_PRESS);
    CHECK(!(todo & FS_DO_END_OTHERS));
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 1U);
    /* The light lets go at once. */
    bool wanted = true, erase = true;
    fs_press_wanted(&S, &wanted, &erase);
    CHECK(!wanted && !erase);
    W.other_wait = false;
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* A press in the same turn as the FIDO request's wait: neither gets it,
     * both end. A press, so not unpressed. */
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    W.other_wait = true;
    W.button = true;
    todo = turn();
    CHECK((todo & (FS_DO_DROP_PRESS | FS_DO_END_OTHERS)) == (FS_DO_DROP_PRESS | FS_DO_END_OTHERS));
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 1U);
    /* A press in the next 1.5 s reaches nobody (R39 1a); one after that
     * belongs to the FIDO request alone. */
    W.button = false;
    turn();
    W.button = true;
    todo = turn();
    CHECK((todo & FS_DO_DROP_PRESS) && !(todo & FS_DO_END_OTHERS));
    W.button = false;
    run(FS_DWELL_MS);
    W.button = true;
    todo = turn();
    CHECK(!(todo & (FS_DO_DROP_PRESS | FS_DO_END_OTHERS)));
    W.button = false;
    W.other_wait = false;
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* A FIDO request starts waiting in the middle of an erase hold: the op
     * ends; the held press reaches nobody (it was the op's). */
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    W.button = true;
    run(1000U);
    W.other_wait = true;
    todo = turn();
    CHECK((todo & FS_DO_DROP_PRESS) && !(todo & FS_DO_END_OTHERS));
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    W.other_wait = false;
    W.button = false;
    turn();
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* While the op waits, every pending press is dropped (it is the op's
     * or nobody's), on every turn. */
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    for (int i = 0; i < 10; i++) {
        CHECK(turn() & FS_DO_DROP_PRESS);
    }
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* A request in flight but not waiting for a press (a phone answer, the
     * log's hold): the press still goes to the op; COMMIT is refused. */
    reset_world(510000);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    W.conflict = true;
    run(FS_DWELL_MS);
    press_for(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE && applies == 0);

    /* The conflict appears between COMMIT and the worker's turn: the
     * worker refuses to apply. */
    reset_world(520000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    W.conflict = true;
    turn();
    CHECK(applies == 0 && peek_state(CONN_A) == FS_STATE_UNAVAILABLE);

    /* The key store fails: BEGIN 0x84, COMMIT 0x84. */
    reset_world(530000);
    turn();
    W.storage_error = 1;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_STORAGE);
    W.storage_error = 0;
    arm_op(SELECT1, sizeof(SELECT1));
    W.storage_error = 1;
    turn();
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STORAGE);
    CHECK(applies == 0);
}

/* K2, K14, design section 2: a refusal for every gate, on every frame. */
static void test_gates(void)
{
    uint8_t c0[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x5A);
    const struct {
        const uint8_t *f;
        size_t n;
    } frames[] = {
        { GEN1, sizeof(GEN1) }, { GEN1_C, sizeof(GEN1_C) }, { ERASE1, sizeof(ERASE1) },
        { SELECT1, sizeof(SELECT1) }, { c0, sizeof(c0) }, { COMMIT1, sizeof(COMMIT1) },
        { CANCEL1, sizeof(CANCEL1) },
    };
    const uint8_t load[] = { 1, FS_OP_LOAD, 1 };
    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
        reset_world(600000);
        turn();
        CHECK(cmd_g(CONN_A, GATES_NO_SESSION, frames[i].f, frames[i].n, NULL) == FS_ERR_SESSION);
        CHECK(cmd_g(CONN_A, GATES_FACTORY, frames[i].f, frames[i].n, NULL) == FS_ERR_FACTORY_PIN);
        const struct fs_gates neither = { .session = false, .factory_pin = true };
        CHECK(cmd_g(CONN_A, neither, frames[i].f, frames[i].n, NULL) == FS_ERR_SESSION);
        CHECK(peek_state(CONN_A) == FS_STATE_IDLE);
    }
    /* LOAD is refused in every build, gates or not. */
    reset_world(600000);
    CHECK(cmd_g(CONN_A, GATES_OK, load, sizeof(load), NULL) == FS_ERR_UNSUPPORTED);
    CHECK(cmd_g(CONN_A, GATES_NO_SESSION, load, sizeof(load), NULL) == FS_ERR_UNSUPPORTED);
    const uint8_t load_chunked[] = { 1, FS_OP_LOAD, 1, 0, 0, 0 };
    CHECK(cmd_g(CONN_A, GATES_OK, load_chunked, sizeof(load_chunked), NULL) == FS_ERR_UNSUPPORTED);

    /* A development build answers every command 0x85, whatever the gates. */
    fs_init(&S, true, SEED);
    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
        CHECK(cmd_g(CONN_A, GATES_OK, frames[i].f, frames[i].n, NULL) == FS_ERR_UNSUPPORTED);
        CHECK(cmd_g(CONN_A, GATES_NO_SESSION, frames[i].f, frames[i].n, NULL) == FS_ERR_UNSUPPORTED);
    }
    CHECK(cmd_g(CONN_A, GATES_OK, load, sizeof(load), NULL) == FS_ERR_UNSUPPORTED);
    CHECK(S.phase == FS_PHASE_IDLE);

    /* The worker checks the gates again when it decides the BEGIN. */
    reset_world(610000);
    turn();
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.gates_a = GATES_NO_SESSION;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_SESSION);
    W.gates_a = GATES_OK;
    CHECK(cmd_g(CONN_A, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    W.gates_a = GATES_FACTORY;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_FACTORY_PIN);
    W.gates_a = GATES_OK;
    /* ...and the authenticator's view of the slot. */
    W.allowed = false;
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_ERR_SLOT);
    W.allowed = true;
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE && fs_expired_total(&S) == 0U);
}

/* K7: the owner loses its session mid-op: the op ends and nothing is
 * applied, in every phase. */
static void test_session_lost(void)
{
    /* WAIT_TOUCH: the session times out (worker's turn). */
    reset_world(700000);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(TURN_MS * 3U);
    W.gates_a = GATES_NO_SESSION;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(fs_expired_total(&S) == 1U);
    W.gates_a = GATES_OK;
    press_for(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);

    /* ARMED: another phone takes the session; the owner's next frame is
     * refused 0x83 and the op is over. */
    reset_world(710000);
    turn();
    arm_op(GEN1_C, sizeof(GEN1_C));
    uint8_t c0[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x5A);
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK);
    W.gates_a = GATES_NO_SESSION;
    uint8_t c1[4 + FS_CHUNK_LEN];
    chunk_frame(c1, 1, 0x6B);
    CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_ERR_SESSION);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && S.chunks == 0U);
    W.gates_a = GATES_OK;
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE);
    run(TURN_MS * 5U);
    CHECK(applies == 0);
    /* The new session holder sees UNAVAILABLE, never the other's op. */
    CHECK(state_seen(CONN_B) == FS_STATE_UNAVAILABLE);

    /* ARMED: the session ends with no frame: the worker ends the op. */
    reset_world(720000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    W.gates_a = GATES_NO_SESSION;
    turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE && applies == 0);

    /* COMMIT queued, the session lapses before the worker's turn: not
     * applied. */
    reset_world(730000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    W.gates_a = GATES_NO_SESSION;
    turn();
    CHECK(applies == 0 && peek_state(CONN_A) == FS_STATE_UNAVAILABLE);

    /* COMMIT queued, the PIN goes back to the factory value: not applied. */
    reset_world(740000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    W.gates_a = GATES_FACTORY;
    turn();
    CHECK(applies == 0 && peek_state(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Once applying, it finishes: the change is already under way. */
    reset_world(750000);
    turn();
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(applies == 1);
    W.gates_a = GATES_NO_SESSION;
    turn();
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_ERR_SESSION);
    W.gates_a = GATES_OK;
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_ERR_STATE);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE);
}

/* Ownership is per connection: one op, one owner; a connection that does
 * not own it never sees WAIT_TOUCH and cannot drive it. */
static void test_ownership(void)
{
    reset_world(800000);
    turn();
    uint8_t out[FS_INFO_LEN];
    uint8_t c0[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x11);
    CHECK(begin(CONN_A, GEN1_C, sizeof(GEN1_C)) == FS_OK);
    info(CONN_B, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && out[6] == 0xFF);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_WAIT_TOUCH && out[6] == 1);
    CHECK(begin(CONN_B, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_B, CANCEL1, sizeof(CANCEL1)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_B, c0, sizeof(c0)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_B, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    fs_disconnected(&S, CONN_B, W.now); /* not the owner: no effect */
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    run(FS_DWELL_MS);
    press_for(TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED && peek_state(CONN_B) == FS_STATE_UNAVAILABLE);
    CHECK(cmd(CONN_B, c0, sizeof(c0)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK);
    uint8_t c1[4 + FS_CHUNK_LEN];
    chunk_frame(c1, 1, 0x22);
    CHECK(cmd(CONN_B, c1, sizeof(c1)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
    CHECK(cmd(CONN_B, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    CHECK(peek_state(CONN_A) == FS_STATE_APPLYING && peek_state(CONN_B) == FS_STATE_UNAVAILABLE);
    turn();
    CHECK(peek_state(CONN_B) == FS_STATE_UNAVAILABLE);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 0, 0, W.now);
    CHECK(peek_state(CONN_B) == FS_STATE_IDLE);
    /* Frames that need an op, with none. */
    CHECK(cmd(CONN_B, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE);
    CHECK(cmd(CONN_B, c0, sizeof(c0)) == FS_ERR_STATE);
    CHECK(cmd(CONN_B, CANCEL1, sizeof(CANCEL1)) == FS_OK);

    /* A non-owner never sees WAIT_TOUCH, at any instant of an op. */
    reset_world(810000);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    for (int i = 0; i < 200; i++) {
        W.button = i > 80 && i < 250;
        W.now += TURN_MS;
        turn();
        CHECK(peek_state(CONN_B) != FS_STATE_WAIT_TOUCH);
    }

    /* The owner leaves: everyone sees UNAVAILABLE for 5 s, nobody can end
     * it by reading, nobody begins meanwhile. */
    reset_world(820000);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    fs_disconnected(&S, CONN_A, W.now);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(state_seen(CONN_B) == FS_STATE_UNAVAILABLE);
    CHECK(begin(CONN_B, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    CHECK(cmd(CONN_B, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    W.now += FS_UNAVAILABLE_MS;
    CHECK(begin(CONN_B, GEN1, sizeof(GEN1)) == FS_OK);
}

/* Disconnect ends an op the connection owns, in every phase, and its
 * contribution is zeroised. */
static void test_disconnect(void)
{
    uint8_t c0[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x77);
    for (int phase = 0; phase < 3; phase++) {
        reset_world(900000);
        turn();
        CHECK(begin(CONN_A, GEN1_C, sizeof(GEN1_C)) == FS_OK);
        if (phase >= 1) {
            run(FS_DWELL_MS);
            press_for(TURN_MS);
            CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK);
            CHECK(!all_zero(S.contribution, FS_CHUNK_LEN));
        }
        if (phase == 2) {
            uint8_t c1[4 + FS_CHUNK_LEN];
            chunk_frame(c1, 1, 0x78);
            CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
            CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
        }
        fs_disconnected(&S, CONN_A, W.now);
        CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && S.chunks == 0U);
        CHECK(peek_state(CONN_B) == FS_STATE_UNAVAILABLE);
        turn();
        CHECK(applies == 0);
        CHECK(fs_expired_total(&S) == (phase == 0 ? 1U : 0U));
    }
}

/* The contribution: exactly 32 bytes in two chunks, or none; never padded;
 * zeroised after use, cancel, timeout and disconnect. */
static void test_contribution(void)
{
    uint8_t c0[4 + FS_CHUNK_LEN];
    uint8_t c1[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x3C);
    chunk_frame(c1, 1, 0xC3);

    reset_world(1000000);
    turn();
    const uint8_t gen_bad[] = { 2, FS_OP_GENERATE, 1, 2 };
    CHECK(begin(CONN_A, gen_bad, sizeof(gen_bad)) == FS_ERR_MALFORMED);
    const uint8_t gen_long[] = { 2, FS_OP_GENERATE, 1, 1, 0 };
    CHECK(begin(CONN_A, gen_long, sizeof(gen_long)) == FS_ERR_MALFORMED);
    const uint8_t gen_short[] = { 2, FS_OP_GENERATE, 1 };
    CHECK(begin(CONN_A, gen_short, sizeof(gen_short)) == FS_ERR_MALFORMED);

    /* Used: the worker gets exactly the 32 bytes; the op's copy is gone. */
    arm_op(GEN1_C, sizeof(GEN1_C));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE); /* none yet */
    CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_ERR_STATE);           /* 1 before 0 */
    CHECK(cmd(CONN_A, c0, 4 + FS_CHUNK_LEN - 1U) == FS_ERR_MALFORMED);
    uint8_t c_long[4 + FS_CHUNK_LEN + 1];
    memcpy(c_long, c0, sizeof(c0));
    c_long[sizeof(c0)] = 0;
    CHECK(cmd(CONN_A, c_long, sizeof(c_long)) == FS_ERR_MALFORMED);
    uint8_t c2[4 + FS_CHUNK_LEN];
    chunk_frame(c2, 2, 0x00);
    CHECK(cmd(CONN_A, c2, sizeof(c2)) == FS_ERR_MALFORMED);
    uint8_t c_slot[4 + FS_CHUNK_LEN];
    chunk_frame(c_slot, 0, 0x3C);
    c_slot[2] = 2;
    CHECK(cmd(CONN_A, c_slot, sizeof(c_slot)) == FS_ERR_SLOT);
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK);
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_ERR_STATE); /* each once */
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE); /* half */
    CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
    CHECK(cmd(CONN_A, c1, sizeof(c1)) == FS_ERR_STATE);
    const uint8_t commit_other[] = { 2, FS_OP_COMMIT, 3 };
    CHECK(cmd(CONN_A, commit_other, sizeof(commit_other)) == FS_ERR_SLOT);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(applies == 1 && last_apply.has_contribution);
    uint8_t want[FS_CONTRIBUTION_LEN];
    memset(want, 0x3C, FS_CHUNK_LEN);
    memset(want + FS_CHUNK_LEN, 0xC3, FS_CHUNK_LEN);
    CHECK(memcmp(last_apply.contribution, want, sizeof(want)) == 0);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && S.chunks == 0U);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 0, 0, W.now);

    /* No contribution declared: chunks are refused, none is handed over. */
    arm_op(GEN1, sizeof(GEN1));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_ERR_STATE);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(!last_apply.has_contribution && all_zero(last_apply.contribution, FS_CONTRIBUTION_LEN));
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 0, 0, W.now);
    /* Chunks belong to GENERATE only. */
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_ERR_STATE);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Cancelled: zeroised. */
    arm_op(GEN1_C, sizeof(GEN1_C));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK && cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && S.chunks == 0U);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Timed out in ARMED: zeroised. */
    arm_op(GEN1_C, sizeof(GEN1_C));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK);
    run(FS_ARMED_MS + TURN_MS);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && S.chunks == 0U);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Refused at COMMIT: zeroised. */
    arm_op(GEN1_C, sizeof(GEN1_C));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK && cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
    W.conflict = true;
    turn();
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN));
    W.conflict = false;
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);

    /* Refused by the worker after COMMIT: zeroised. */
    arm_op(GEN1_C, sizeof(GEN1_C));
    CHECK(cmd(CONN_A, c0, sizeof(c0)) == FS_OK && cmd(CONN_A, c1, sizeof(c1)) == FS_OK);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    W.conflict = true;
    turn();
    CHECK(all_zero(S.contribution, FS_CONTRIBUTION_LEN) && applies == 2);
    W.conflict = false;
}

static void test_frames(void)
{
    reset_world(1100000);
    turn();
    const uint8_t two[] = { 1, FS_OP_SELECT };
    CHECK(cmd(CONN_A, two, sizeof(two)) == FS_ERR_MALFORMED);
    CHECK(cmd(CONN_A, two, 0) == FS_ERR_MALFORMED);
    uint32_t ticket = 0;
    CHECK(fs_command(&S, CONN_A, &GATES_OK, NULL, 3, W.now, &ticket) == FS_ERR_MALFORMED);
    CHECK(fs_command(&S, NULL, &GATES_OK, SELECT1, 3, W.now, &ticket) == FS_ERR_MALFORMED);
    const uint8_t v3[] = { 3, 0x40, 0xFF, 0, 0 };
    CHECK(cmd(CONN_A, v3, sizeof(v3)) == FS_ERR_UNSUPPORTED);
    const uint8_t v0[] = { 0, FS_OP_SELECT, 1 };
    CHECK(cmd(CONN_A, v0, sizeof(v0)) == FS_ERR_UNSUPPORTED);
    const uint8_t unknown[] = { 1, 0x31, 1 };
    CHECK(cmd(CONN_A, unknown, sizeof(unknown)) == FS_ERR_UNSUPPORTED);
    const uint8_t gen_v1[] = { 1, FS_OP_GENERATE, 1, 0 };
    CHECK(cmd(CONN_A, gen_v1, sizeof(gen_v1)) == FS_ERR_MALFORMED);
    const uint8_t erase_v2[] = { 2, FS_OP_ERASE, 1 };
    CHECK(cmd(CONN_A, erase_v2, sizeof(erase_v2)) == FS_ERR_MALFORMED);
    const uint8_t select_long[] = { 1, FS_OP_SELECT, 1, 0 };
    CHECK(cmd(CONN_A, select_long, sizeof(select_long)) == FS_ERR_MALFORMED);
    const uint8_t select_8[] = { 1, FS_OP_SELECT, 8 };
    CHECK(cmd(CONN_A, select_8, sizeof(select_8)) == FS_ERR_SLOT);
    const uint8_t gen_ff[] = { 2, FS_OP_GENERATE, 0xFF, 0 };
    CHECK(cmd(CONN_A, gen_ff, sizeof(gen_ff)) == FS_ERR_SLOT);
    const uint8_t commit_long[] = { 1, FS_OP_COMMIT, 1, 0 };
    CHECK(cmd(CONN_A, commit_long, sizeof(commit_long)) == FS_ERR_MALFORMED);
    const uint8_t cancel_long[] = { 1, FS_OP_CANCEL, 1, 0 };
    CHECK(cmd(CONN_A, cancel_long, sizeof(cancel_long)) == FS_ERR_MALFORMED);
    CHECK(peek_state(CONN_A) == FS_STATE_IDLE && fs_expired_total(&S) == 0U);
    /* CHUNK and COMMIT may be version 1 or 2; CANCEL from the owner is
     * accepted whatever slot it names. */
    arm_op(SELECT1, sizeof(SELECT1));
    const uint8_t cancel_other[] = { 2, FS_OP_CANCEL, 5 };
    CHECK(cmd(CONN_A, cancel_other, sizeof(cancel_other)) == FS_OK);
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    arm_op(SELECT1, sizeof(SELECT1));
    const uint8_t commit_v2[] = { 2, FS_OP_COMMIT, 1 };
    CHECK(cmd(CONN_A, commit_v2, sizeof(commit_v2)) == FS_OK);
    /* COMMIT twice: the second finds no ARMED op. */
    CHECK(cmd(CONN_A, commit_v2, sizeof(commit_v2)) == FS_ERR_STATE);
    turn();
    CHECK(applies == 1);
}

/* Clock values near the 32-bit wrap behave as anywhere else. */
static void test_clock_wrap(void)
{
    reset_world(UINT32_MAX - 1000U);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    press_for(FS_ERASE_HOLD_MS + TURN_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    CHECK(applies == 1);
    fs_applied(&S, FS_APPLIED_DONE, 0x01, 0, 0, W.now);
    reset_world(UINT32_MAX - 10000U);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(FS_WAIT_TOUCH_MS - 100U);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    run(200U);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
}

/* R39 3a, info version 3: each connection's own latest change, by its op
 * and begin_id; never another connection's. */
static void test_info_v3(void)
{
    uint8_t out[FS_INFO_LEN];
    reset_world(1200000);
    turn();
    uint16_t id = SEED;

    /* Done: state 0 with op and begin_id kept, through reads and time. */
    arm_op(SELECT1, sizeof(SELECT1));
    id++;
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_ARMED && out[6] == 1);
    CHECK(info_op(out) == FS_OP_SELECT && info_id(out) == id);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_APPLYING && info_op(out) == FS_OP_SELECT && info_id(out) == id);
    turn();
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_APPLYING && info_op(out) == FS_OP_SELECT && info_id(out) == id);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    for (int i = 0; i < 3; i++) {
        info(CONN_A, out);
        CHECK(out[5] == FS_STATE_IDLE && out[6] == 0xFF);
        CHECK(info_op(out) == FS_OP_SELECT && info_id(out) == id);
        run(FS_UNAVAILABLE_MS);
    }
    /* Another connection never sees it. */
    info(CONN_B, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == 0);

    /* A refused BEGIN is no change: the last one stays, and no id is used. */
    W.conflict = true;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    W.conflict = false;
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == FS_OP_SELECT && info_id(out) == id);

    /* Another connection's change: state 4, op 0 and begin_id 0 for A at
     * every phase; A's own done change shows again afterwards. */
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_B, GATES_OK, GEN1, sizeof(GEN1), &ticket) == FS_QUEUED);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == 0 && info_id(out) == 0);
    W.now += 1U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_OK);
    id++;
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && out[6] == 0xFF && info_op(out) == 0 && info_id(out) == 0);
    info(CONN_B, out);
    CHECK(out[5] == FS_STATE_WAIT_TOUCH && info_op(out) == FS_OP_GENERATE && info_id(out) == id);
    run(FS_DWELL_MS);
    press_for(TURN_MS);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == 0 && info_id(out) == 0);
    CHECK(cmd(CONN_B, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == 0 && info_id(out) == 0);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == FS_OP_SELECT);
    CHECK(info_id(out) == (uint16_t)(id - 1U));
    info(CONN_B, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == FS_OP_GENERATE && info_id(out) == id);

    /* Not done, read by its owner: state 4 with op and begin_id, once; then
     * state 0 with op 0 and begin_id kept, so a 0 after a 4 is no success. */
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    id++;
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    info(CONN_B, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == 0 && info_id(out) == 0);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && out[6] == 1);
    CHECK(info_op(out) == FS_OP_ERASE && info_id(out) == id);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == id);
    run(FS_UNAVAILABLE_MS * 2U);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == id);
    info(CONN_B, out); /* B's done change is still B's latest */
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == FS_OP_GENERATE);
    CHECK(info_id(out) == (uint16_t)(id - 1U));

    /* Not done and unread: state 4 for 5 s, then state 0 with op 0. */
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    id++;
    run(FS_WAIT_TOUCH_MS);
    CHECK(S.phase == FS_PHASE_UNAVAILABLE);
    const uint32_t ended = S.phase_at;
    W.now = ended + FS_UNAVAILABLE_MS - 1U;
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    W.now = ended + FS_UNAVAILABLE_MS;
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == id);

    /* Refused at COMMIT, and failed at apply: not done as well. */
    arm_op(SELECT1, sizeof(SELECT1));
    id++;
    W.conflict = true;
    turn();
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    W.conflict = false;
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == FS_OP_SELECT && info_id(out) == id);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == id);
    arm_op(GEN1, sizeof(GEN1));
    id++;
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_applied(&S, 4, 0x03, 1, 0, W.now);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == FS_OP_GENERATE && info_id(out) == id);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == id);

    /* A disconnect forgets the connection's latest change. */
    arm_op(SELECT1, sizeof(SELECT1));
    id++;
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    info(CONN_A, out);
    CHECK(info_op(out) == FS_OP_SELECT && info_id(out) == id);
    fs_disconnected(&S, CONN_A, W.now);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == 0);

    /* The owner leaves while its change is applied: the change finishes,
     * and nobody is shown its op. */
    arm_op(SELECT1, sizeof(SELECT1));
    id++;
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_disconnected(&S, CONN_A, W.now);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_UNAVAILABLE && info_op(out) == 0 && info_id(out) == 0);
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == 0);

    /* begin_id is a u16 and wraps, skipping 0 (which reads as "no
     * change"); a new seed gives a new run of ids (K-C10). */
    reset_world(1250000);
    fs_init(&S, false, 0xFFFEU);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    CHECK(info_id(out) == 0xFFFFU);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    info(CONN_A, out);
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    CHECK(info_id(out) == 0x0001U);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    info(CONN_A, out);
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    CHECK(info_id(out) == 0x0002U);

    /* More connections with a change than records: the first record is
     * reused, and its connection reads op 0 and begin_id 0, never another
     * connection's change and never a success. */
    reset_world(1260000);
    turn();
    const void *conns[] = { CONN_A, CONN_B, CONN_C, CONN_D, CONN_E };
    for (unsigned i = 0; i < 5U; i++) {
        CHECK(begin(conns[i], SELECT1, sizeof(SELECT1)) == FS_OK);
        run(FS_DWELL_MS);
        press_for(TURN_MS);
        CHECK(cmd(conns[i], COMMIT1, sizeof(COMMIT1)) == FS_OK);
        turn();
        fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    }
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && info_op(out) == 0 && info_id(out) == 0);
    for (unsigned i = 1; i < 5U; i++) {
        info(conns[i], out);
        CHECK(info_op(out) == FS_OP_SELECT && info_id(out) == (uint16_t)(SEED + 1U + i));
    }
}

/* The worker's pending press for a FIDO request (src/fido2_usb.c): set on
 * a down edge, forgotten when fs_worker says so, taken by the FIDO request
 * while it waits. */
static bool model_button;
static bool model_pending;
static int fido_presses;

static void fido_turn(void)
{
    if (W.button && !model_button) {
        model_pending = true;
    }
    model_button = W.button;
    unsigned todo = turn();
    if (todo & FS_DO_DROP_PRESS) {
        model_pending = false;
    }
    if (model_pending && W.other_wait) {
        fido_presses++;
        model_pending = false;
    }
}

static void fido_run(uint32_t ms)
{
    for (uint32_t t = 0; t < ms; t += TURN_MS) {
        W.now += TURN_MS;
        fido_turn();
    }
}

/* R39 1a: a FIDO request that starts waiting cancels the op's wait. No
 * press counts for it until 1.5 s after the cancel: one that goes down in
 * that time is used up, and a button held through it gives no edge. */
static void test_fido_dwell(void)
{
    for (int c = 0; c < 4; c++) {
        reset_world(1300000 + (uint32_t)c * 100000U);
        model_button = false;
        model_pending = false;
        fido_presses = 0;
        turn();
        CHECK(begin(CONN_A, c == 3 ? ERASE1 : GEN1, 4U - (c == 3 ? 1U : 0U)) == FS_OK);
        run(FS_DWELL_MS);
        if (c == 3) {
            /* An erase hold under way when the request starts waiting. */
            W.button = true;
            fido_run(1000U);
        }
        W.other_wait = true;
        fido_turn();
        const uint32_t cancelled = W.now;
        CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE && (last_todo & FS_DO_DROP_PRESS));
        CHECK(S.fido_dwell);
        switch (c) {
        case 0: /* a press inside the dwell, released inside it */
            fido_run(400U);
            W.button = true;
            fido_run(200U);
            W.button = false;
            break;
        case 1: /* a press that goes down in the dwell and is held past it */
            fido_run(1000U);
            W.button = true;
            break;
        case 2: /* a press in the last turn of the dwell */
            W.now = cancelled + FS_DWELL_MS - 1U;
            W.button = true;
            fido_turn();
            CHECK(last_todo & FS_DO_DROP_PRESS);
            W.button = false;
            break;
        default: /* the erase hold goes on through the dwell */
            break;
        }
        while (W.now < cancelled + FS_DWELL_MS + 1000U) {
            W.now += TURN_MS;
            fido_turn();
            if (W.now < cancelled + FS_DWELL_MS) {
                CHECK(last_todo & FS_DO_DROP_PRESS);
            }
        }
        /* Nothing reached the request, and the dwell is over. */
        CHECK(fido_presses == 0);
        CHECK(!S.fido_dwell && !(last_todo & FS_DO_DROP_PRESS));
        /* Released and pressed again: that press is the request's. */
        W.button = false;
        fido_turn();
        W.button = true;
        fido_turn();
        CHECK(fido_presses == 1);
        W.button = false;
        W.other_wait = false;
    }

    /* Exactly 1.5 s after the cancel, a fresh press counts. */
    reset_world(1800000);
    model_button = false;
    model_pending = false;
    fido_presses = 0;
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    W.other_wait = true;
    fido_turn();
    const uint32_t cancelled = W.now;
    W.now = cancelled + FS_DWELL_MS;
    W.button = true;
    fido_turn();
    CHECK(fido_presses == 1);

    /* A FIDO request that waits with no op to cancel gets every press. */
    reset_world(1850000);
    model_button = false;
    model_pending = false;
    fido_presses = 0;
    turn();
    W.other_wait = true;
    fido_turn();
    W.button = true;
    fido_turn();
    CHECK(fido_presses == 1 && !S.fido_dwell);
}

/* R39 1b: a button going down within 3 s after any slot wait ends never
 * counts towards the pairing hold, however the wait ended. */
static void test_pairing_quiet(void)
{
    for (int cause = 0; cause < 8; cause++) {
        reset_world(1900000 + (uint32_t)cause * 100000U);
        turn();
        CHECK(!fs_pairing_hold_blocked(&S, W.now));
        const uint8_t *f = cause == 7 ? ERASE1 : GEN1;
        const size_t n = cause == 7 ? sizeof(ERASE1) : sizeof(GEN1);
        uint32_t ticket = 0;
        CHECK(cmd_g(CONN_A, GATES_OK, f, n, &ticket) == FS_QUEUED);
        CHECK(fs_pairing_hold_blocked(&S, W.now)); /* being decided */
        W.now += 1U;
        turn();
        CHECK(fs_begin_answer(&S, ticket, W.now) == FS_OK);
        CHECK(fs_pairing_hold_blocked(&S, W.now));
        run(FS_DWELL_MS);
        switch (cause) {
        case 0: /* a press: the op is armed */
            press_for(TURN_MS);
            CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
            break;
        case 1: /* CANCEL */
            CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
            break;
        case 2: /* expiry */
            run(FS_WAIT_TOUCH_MS);
            break;
        case 3: /* the owner disconnects */
            fs_disconnected(&S, CONN_A, W.now);
            break;
        case 4: /* a FIDO request starts waiting */
            W.other_wait = true;
            turn();
            W.other_wait = false;
            break;
        case 5: /* the session is lost, seen on the worker's turn */
            W.gates_a = GATES_NO_SESSION;
            turn();
            W.gates_a = GATES_OK;
            break;
        case 6: /* a frame from the owner without its session */
            CHECK(cmd_g(CONN_A, GATES_NO_SESSION, CANCEL1, sizeof(CANCEL1), NULL) == FS_ERR_SESSION);
            break;
        default: /* a short press in an erase wait */
            press_for(TURN_MS * 5U);
            break;
        }
        CHECK(S.phase != FS_PHASE_WAIT_TOUCH && S.wait_over);
        const uint32_t over = S.wait_over_at;
        CHECK(fs_pairing_hold_blocked(&S, over - 5U)); /* a clock read a moment earlier */
        W.now = over + FS_PAIRING_QUIET_MS - 1U;
        turn();
        CHECK(fs_pairing_hold_blocked(&S, W.now));
        W.now = over + FS_PAIRING_QUIET_MS;
        turn();
        CHECK(!fs_pairing_hold_blocked(&S, W.now) && !S.wait_over);
        /* Forgotten: no wrapped clock brings it back. */
        W.now += 0x80000000U;
        turn();
        CHECK(!fs_pairing_hold_blocked(&S, W.now));
    }

    /* The erase hold that approves: the wait ends at the arm, with the
     * button still down; it went down in the wait, so it never counted. */
    reset_world(2800000);
    turn();
    arm_op(ERASE1, sizeof(ERASE1));
    CHECK(S.wait_over && fs_pairing_hold_blocked(&S, W.now));
    /* A refused BEGIN was never a wait. */
    reset_world(2900000);
    turn();
    W.conflict = true;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    CHECK(!S.wait_over && !fs_pairing_hold_blocked(&S, W.now));
}

/* Ends the op in WAIT_TOUCH without a press, by `cause`. */
static void end_unpressed(int cause)
{
    switch (cause) {
    case 0:
        run(FS_WAIT_TOUCH_MS);
        break;
    case 1:
        CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
        break;
    case 2:
        fs_disconnected(&S, CONN_A, W.now);
        break;
    case 3:
        W.gates_a = GATES_NO_SESSION;
        turn();
        W.gates_a = GATES_OK;
        break;
    case 4:
        W.gates_a = GATES_FACTORY;
        turn();
        W.gates_a = GATES_OK;
        break;
    case 5:
        CHECK(cmd_g(CONN_A, GATES_FACTORY, COMMIT1, sizeof(COMMIT1), NULL) == FS_ERR_FACTORY_PIN);
        break;
    default:
        W.other_wait = true;
        turn();
        W.other_wait = false;
        break;
    }
    CHECK(S.phase == FS_PHASE_UNAVAILABLE);
}

/* R39 2: a BEGIN that ends unpressed counts like an expired one, for the
 * limit and for the count, whatever ended it: expiry, CANCEL, the owner's
 * disconnect, a lost gate (on the worker's turn or on a frame) or a FIDO
 * request. A hold under way is a press, whatever ends it. */
static void test_unpressed_causes(void)
{
    for (int cause = 0; cause < 7; cause++) {
        reset_world(3000000U + (uint32_t)cause * 1000000U);
        turn();
        for (uint32_t i = 0; i < FS_EXPIRED_LIMIT; i++) {
            CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
            run(TURN_MS * 3U);
            end_unpressed(cause);
            CHECK(fs_expired_total(&S) == i + 1U);
            W.now += FS_UNAVAILABLE_MS;
            turn();
        }
        /* The third set the limit, for every connection. */
        CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
        CHECK(begin(CONN_B, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
        CHECK(fs_expired_total(&S) == FS_EXPIRED_LIMIT);

        /* The same ending with an erase hold under way: not counted. */
        reset_world(3500000U + (uint32_t)cause * 1000000U);
        turn();
        CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
        run(cause == 0 ? FS_WAIT_TOUCH_MS - 1000U : FS_DWELL_MS);
        W.button = true;
        run(TURN_MS * 5U);
        CHECK(S.holding);
        if (cause == 0) {
            run(1000U); /* the 30 s end before the hold reaches 3 s */
            CHECK(S.phase == FS_PHASE_UNAVAILABLE);
        } else {
            end_unpressed(cause);
        }
        W.button = false;
        turn();
        CHECK(fs_expired_total(&S) == 0U);
    }
}

/* R39 4: the phone's own request for a press (a PIN set or change) is
 * refused while a change is anywhere from WAIT_TOUCH to APPLYING. */
static void test_change_live(void)
{
    reset_world(11000000);
    turn();
    CHECK(!fs_change_live(&S));
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, SELECT1, sizeof(SELECT1), &ticket) == FS_QUEUED);
    CHECK(!fs_change_live(&S)); /* BEGIN: the phone's request refuses the op instead */
    W.now += 1U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_OK);
    CHECK(fs_change_live(&S));
    run(FS_DWELL_MS);
    press_for(TURN_MS);
    CHECK(S.phase == FS_PHASE_ARMED && fs_change_live(&S));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    CHECK(S.phase == FS_PHASE_COMMIT && fs_change_live(&S));
    turn();
    CHECK(S.phase == FS_PHASE_APPLYING && fs_change_live(&S));
    fs_applied(&S, 4, 0x03, 1, 0, W.now);
    CHECK(S.phase == FS_PHASE_UNAVAILABLE && !fs_change_live(&S));
    CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK(S.phase == FS_PHASE_IDLE && !fs_change_live(&S));
    /* The reverse rule stays: a parked or served phone request refuses
     * BEGIN (it reaches the worker as other_wait or conflict). */
    W.other_wait = true;
    W.conflict = true;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    W.other_wait = false;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    W.conflict = false;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
}

/* R39 3b: when the power-up check of the last key slot record could not be
 * done or written, every BEGIN is refused 0x84 for that power-up, after
 * the gates; FIDO2 is not the state machine's to stop. */
static void test_log_unchecked(void)
{
    reset_world(12000000);
    turn();
    W.log_unchecked = true;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_STORAGE);
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_STORAGE);
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_ERR_STORAGE);
    CHECK(begin_g(CONN_A, GATES_NO_SESSION, SELECT1, sizeof(SELECT1)) == FS_ERR_SESSION);
    W.gates_a = GATES_FACTORY;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_FACTORY_PIN);
    W.gates_a = GATES_OK;
    uint8_t out[FS_INFO_LEN];
    info(CONN_A, out);
    CHECK(out[5] == FS_STATE_IDLE && out[7] == 0 && info_op(out) == 0 && info_id(out) == 0);
    CHECK(fs_expired_total(&S) == 0U);
    W.log_unchecked = false;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
}

/* The firmware seeds begin_id from the worker, after fs_init: the seed
 * holds until a BEGIN is accepted and never after, so no id is handed out
 * twice. A refused BEGIN takes no id and leaves the seed open. */
static void test_seed_begin_id(void)
{
    uint8_t out[FS_INFO_LEN];

    reset_world(13000000);
    turn();
    CHECK(fs_seed_begin_id(&S, 0x1234U));
    W.conflict = true;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    W.conflict = false;
    CHECK(fs_seed_begin_id(&S, 0xFFFFU));
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    /* The first id is the seed plus one; 0xFFFF wraps past 0 to 1. */
    CHECK(info_op(out) == FS_OP_SELECT && info_id(out) == 0x0001U);
    CHECK(!fs_seed_begin_id(&S, 0x1234U));
    info(CONN_A, out);
    CHECK(info_id(out) == 0x0001U);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    turn();
    CHECK(!fs_seed_begin_id(&S, 0x1234U));
    run(FS_UNAVAILABLE_MS + 1U);
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    info(CONN_A, out);
    CHECK(info_id(out) == 0x0002U);
}

/* R40 K-C1: a computer's FIDO request in flight but not yet waiting for a
 * press (being received, held by the sign-in log, waiting for the phone's
 * verification) ends the op's wait as a waiting one does, with the same
 * 1.5 s dwell: a press made for the sign-in never arms the op, and COMMIT
 * after the sign-in has nothing to apply. */
static void test_fido_in_flight(void)
{
    /* The reviewer's sequence: the press comes while the request is held. */
    reset_world(14000000);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    run(FS_DWELL_MS + TURN_MS);
    W.fido_busy = true;
    W.conflict = true;
    W.now += TURN_MS;
    unsigned todo = turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    CHECK((todo & FS_DO_DROP_PRESS) && !(todo & FS_DO_END_OTHERS));
    CHECK(S.fido_dwell && fs_expired_total(&S) == 1U); /* unpressed: counted */
    press_for(TURN_MS * 3U);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE);
    /* The request then waits and is answered; COMMIT finds nothing armed. */
    W.other_wait = true;
    run(TURN_MS * 5U);
    W.other_wait = false;
    W.fido_busy = false;
    W.conflict = false;
    run(TURN_MS);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_STATE);
    run(TURN_MS * 5U);
    CHECK(applies == 0);

    /* A press on the very turn the request appears: the op ends, the press
     * is dropped, and it is not an unpressed BEGIN. */
    reset_world(14100000);
    turn();
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    run(FS_DWELL_MS + TURN_MS);
    W.fido_busy = true;
    W.conflict = true;
    W.button = true;
    W.now += TURN_MS;
    todo = turn();
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE && (todo & FS_DO_DROP_PRESS));
    CHECK(fs_expired_total(&S) == 0U);

    /* The dwell: every turn of its 1.5 s drops the pending press; after it,
     * nothing is dropped for the request any more. */
    W.button = false;
    uint32_t cancelled = W.now;
    while (W.now - cancelled + TURN_MS < FS_DWELL_MS) {
        W.now += TURN_MS;
        CHECK(turn() & FS_DO_DROP_PRESS);
    }
    W.now = cancelled + FS_DWELL_MS;
    CHECK(!(turn() & FS_DO_DROP_PRESS));

    /* An erase hold under way when the request appears: ended, not armed,
     * and the hold was a press, so not counted. */
    reset_world(14200000);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    W.button = true;
    run(1000U);
    CHECK(S.holding);
    W.fido_busy = true;
    W.conflict = true;
    run(FS_ERASE_HOLD_MS);
    CHECK(peek_state(CONN_A) == FS_STATE_UNAVAILABLE && applies == 0);
    CHECK(fs_expired_total(&S) == 0U);

    /* The phone's own request in flight that never waits for a press (a
     * conflict, but no FIDO request of a computer's): the wait goes on and
     * a press is the op's. COMMIT is still refused until it is answered. */
    reset_world(14300000);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    run(FS_DWELL_MS);
    W.conflict = true;
    run(TURN_MS * 5U);
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    press_for(TURN_MS * 2U);
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_ERR_BUSY);
    CHECK(applies == 0);
}

/* R40 K-C2: an erase declined by a short press counts towards the limit
 * and the 4103 count, so three declined in a row engage the limit. */
static void test_declined_erase(void)
{
    reset_world(15000000);
    turn();
    for (int i = 0; i < 3; i++) {
        CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
        run(FS_DWELL_MS);
        press_for(TURN_MS * 3U);
        CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
        CHECK(fs_expired_total(&S) == (uint32_t)i + 1U);
    }
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_ERR_BUSY);
    CHECK(fs_limit_refused_total(&S) == 1U && fs_unanswered_total(&S) == 4U);
    /* A hold that completes is not declined: armed, nothing counted. */
    reset_world(15100000);
    turn();
    arm_op(ERASE1, sizeof(ERASE1));
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED && fs_expired_total(&S) == 0U);
}

/* R40 K-C4: BEGINs the limit refuses are counted, in RAM and in the 4103
 * count, on the Bluetooth side and at the worker's decision; other
 * refusals are not. The count stops at the largest value. */
static void test_limit_refused(void)
{
    reset_world(16000000);
    turn();
    for (int i = 0; i < 3; i++) {
        CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
        CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
        CHECK(state_seen(CONN_A) == FS_STATE_UNAVAILABLE);
    }
    CHECK(fs_limit_refused_total(&S) == 0U && fs_unanswered_total(&S) == 3U);
    for (int i = 0; i < 50; i++) {
        CHECK(begin(i % 2 ? CONN_B : CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    }
    CHECK(fs_expired_total(&S) == 3U && fs_limit_refused_total(&S) == 50U);
    CHECK(fs_unanswered_total(&S) == 53U);
    /* Refused for another reason: not counted. */
    W.now += FS_LIMIT_MS;
    turn();
    W.conflict = true;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_ERR_BUSY);
    W.conflict = false;
    CHECK(begin(CONN_A, GEN1, sizeof(GEN1)) == FS_OK);
    CHECK(begin(CONN_B, GEN1, sizeof(GEN1)) == FS_ERR_BUSY); /* another op runs */
    CHECK(fs_limit_refused_total(&S) == 50U);

    /* The worker's decision counts one too: a limit that began between the
     * queueing and the decision (set by hand: no op can end meanwhile). */
    reset_world(16100000);
    turn();
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, SELECT1, sizeof(SELECT1), &ticket) == FS_QUEUED);
    S.expired_streak = FS_EXPIRED_LIMIT;
    S.limit_from = W.now;
    W.now += 1U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_BUSY);
    CHECK(fs_limit_refused_total(&S) == 1U);

    /* Saturation. */
    S.expired_total = UINT32_MAX - 1U;
    S.limit_refused = 5U;
    CHECK(fs_unanswered_total(&S) == UINT32_MAX);
    S.limit_refused = UINT32_MAX;
    W.now += 1U;
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_ERR_BUSY);
    CHECK(fs_limit_refused_total(&S) == UINT32_MAX);
}

/* R40 K-C3: anything the limit or the count holds is reported, so the
 * restart a session can order is refused while it lasts. */
static void test_counts_held(void)
{
    reset_world(17000000);
    turn();
    CHECK(!fs_counts_held(&S));
    /* A completed op holds nothing. */
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    CHECK(!fs_counts_held(&S));
    /* One unpressed BEGIN, for the rest of the power-up, even once the
     * streak is lifted by a completed op. */
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    CHECK(cmd(CONN_A, CANCEL1, sizeof(CANCEL1)) == FS_OK);
    CHECK(fs_counts_held(&S));
    run(FS_UNAVAILABLE_MS);
    arm_op(SELECT1, sizeof(SELECT1));
    CHECK(cmd(CONN_A, COMMIT1, sizeof(COMMIT1)) == FS_OK);
    turn();
    fs_applied(&S, FS_APPLIED_DONE, 0x03, 1, 0, W.now);
    CHECK(S.expired_streak == 0U && fs_counts_held(&S));
    /* Only a refused BEGIN counted. */
    fs_init(&S, false, SEED);
    S.limit_refused = 1U;
    CHECK(fs_counts_held(&S));
    /* A power-up starts with nothing. */
    fs_init(&S, false, SEED);
    CHECK(!fs_counts_held(&S));
}

/* R40 K-C5: the pairing hold is held off from the moment a BEGIN is
 * queued, before the worker has decided it. */
static void test_pairing_from_queue(void)
{
    reset_world(17500000);
    turn();
    CHECK(!fs_pairing_hold_blocked(&S, W.now));
    uint32_t ticket = 0;
    CHECK(cmd_g(CONN_A, GATES_OK, SELECT1, sizeof(SELECT1), &ticket) == FS_QUEUED);
    CHECK(fs_pairing_hold_blocked(&S, W.now));
    /* Refused by the worker: no wait began, nothing held after. */
    W.conflict = true;
    W.now += 1U;
    turn();
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_BUSY);
    CHECK(!fs_pairing_hold_blocked(&S, W.now));
    /* Not decided in time and dropped: nothing held after either. */
    W.conflict = false;
    CHECK(cmd_g(CONN_A, GATES_OK, SELECT1, sizeof(SELECT1), &ticket) == FS_QUEUED);
    CHECK(fs_pairing_hold_blocked(&S, W.now));
    W.now += FS_BEGIN_DECISION_MS;
    CHECK(fs_begin_answer(&S, ticket, W.now) == FS_ERR_BUSY);
    CHECK(!fs_pairing_hold_blocked(&S, W.now));
}

/* R40 K-C6: the debounced button level. A change counts once the raw
 * level has read the same for FS_DEBOUNCE_MS; a bounce gives nothing. */
static struct fs_debounce D;

static bool db(bool raw)
{
    return fs_debounce(&D, raw, W.now);
}

/* A worker turn on the debounced level of `raw`. */
static unsigned db_turn(bool raw)
{
    W.button = db(raw);
    return turn();
}

static void test_debounce(void)
{
    W.now = 18000000;
    fs_debounce_init(&D, false, W.now);
    W.now += 100U;
    /* Down: not before it has held FS_DEBOUNCE_MS. */
    uint32_t down = W.now;
    CHECK(!db(true));
    W.now = down + FS_DEBOUNCE_MS - 1U;
    CHECK(!db(true));
    W.now = down + FS_DEBOUNCE_MS;
    CHECK(db(true));
    /* Up the same way. */
    uint32_t up = W.now + 50U;
    W.now = up;
    CHECK(db(false));
    W.now = up + FS_DEBOUNCE_MS - 1U;
    CHECK(db(false));
    W.now = up + FS_DEBOUNCE_MS;
    CHECK(!db(false));
    /* A contact bouncing every millisecond for 20 ms: no change at all. */
    for (int i = 0; i < 20; i++) {
        W.now += 1U;
        CHECK(!db(i % 2 == 0));
    }
    W.now += 1U;
    CHECK(!db(false));
    /* Sampled every TURN_MS: a press is seen on the second turn after it
     * went down, never on a single sample. */
    W.now += 100U;
    CHECK(!db(true));
    W.now += TURN_MS;
    CHECK(!db(true));
    W.now += TURN_MS;
    CHECK(db(true));
    W.now += TURN_MS;
    CHECK(db(false)); /* one up sample: still down */
    W.now += 2U * TURN_MS;
    CHECK(!db(false));
    /* Across a wrap of the clock. */
    W.now = UINT32_MAX - 10U;
    fs_debounce_init(&D, false, W.now);
    CHECK(!db(true));
    W.now += FS_DEBOUNCE_MS; /* wraps */
    CHECK(db(true));

    /* The reviewer's case: a press that went down in the op's dwell, let go
     * after the dwell with a bouncing contact, arms nothing; a fresh press
     * afterwards does. The worker turns every millisecond here, as it does
     * while USB reports arrive. */
    reset_world(18100000);
    fs_debounce_init(&D, false, W.now);
    turn();
    CHECK(begin(CONN_A, SELECT1, sizeof(SELECT1)) == FS_OK);
    uint32_t entered = W.now;
    W.now = entered + FS_DWELL_MS - 200U;
    for (int i = 0; i < 400; i++) { /* held across the end of the dwell */
        W.now += 1U;
        db_turn(true);
    }
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH && W.now > entered + FS_DWELL_MS);
    for (int i = 0; i < 12; i++) { /* let go: the contact bounces */
        W.now += 1U;
        db_turn(i % 3 == 1);
    }
    for (int i = 0; i < 100; i++) {
        W.now += 1U;
        db_turn(false);
    }
    CHECK(peek_state(CONN_A) == FS_STATE_WAIT_TOUCH);
    for (int i = 0; i < 60; i++) {
        W.now += 1U;
        db_turn(true);
    }
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);

    /* An erase hold through a short bounce goes on and arms. */
    reset_world(18200000);
    fs_debounce_init(&D, false, W.now);
    turn();
    CHECK(begin(CONN_A, ERASE1, sizeof(ERASE1)) == FS_OK);
    run(FS_DWELL_MS);
    for (int i = 0; i < 1000; i++) {
        W.now += 1U;
        db_turn(true);
    }
    for (int i = 0; i < 5; i++) {
        W.now += 1U;
        db_turn(i % 2 == 0);
    }
    for (int i = 0; i < 2100; i++) {
        W.now += 1U;
        db_turn(true);
    }
    CHECK(peek_state(CONN_A) == FS_STATE_ARMED);
}

/* A long random run against invariants that do not repeat the code:
 * at most one op, a non-owner never sees WAIT_TOUCH, nothing is applied
 * without a press after the op's WAIT_TOUCH began, the contribution is zero
 * whenever no op holds it, and the Bluetooth side never asks to apply. */
static uint32_t rng_state = 0x2545F491U;
static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static void test_random_run(void)
{
    reset_world(5000000);
    turn();
    uint8_t c0[4 + FS_CHUNK_LEN];
    uint8_t c1[4 + FS_CHUNK_LEN];
    chunk_frame(c0, 0, 0x01);
    chunk_frame(c1, 1, 0x02);
    const uint8_t *frames[] = { GEN1, GEN1_C, ERASE1, SELECT1, c0, c1, COMMIT1, CANCEL1 };
    const size_t lens[] = { sizeof(GEN1), sizeof(GEN1_C), sizeof(ERASE1), sizeof(SELECT1),
                            sizeof(c0), sizeof(c1), sizeof(COMMIT1), sizeof(CANCEL1) };
    bool pressed_in_wait = false;
    int bad = 0;
    for (long i = 0; i < 3000000 && bad == 0; i++) {
        uint32_t r = rnd();
        W.now += 1U + (r % 40U);
        uint32_t r2 = rnd();
        if (r2 % 50U == 0U) {
            W.button = !W.button;
        }
        W.other_wait = ((r2 >> 8) % 3001U) == 0U;
        W.fido_busy = W.other_wait || ((r >> 3) % 2503U) == 0U;
        W.conflict = W.fido_busy || ((r2 >> 12) % 2003U) == 0U;
        W.gates_a.session = ((r2 >> 20) % 4001U) != 0U;
        W.gates_b.session = ((r >> 5) % 4007U) != 0U;
        const void *conn = (r >> 16) & 1U ? CONN_B : CONN_A;
        enum fs_phase before = S.phase;
        int applies_before = applies;
        /* Mostly worker turns; frames and reads now and then; a
         * disconnect rarely. */
        uint32_t pick = (r >> 22) % 1000U;
        switch (pick < 100U ? 0 : pick < 200U ? 1 : pick < 202U ? 2 : 3) {
        case 0: {
            uint32_t ticket = 0;
            int rc = cmd_g(conn, gates_of(conn), frames[(r >> 17) % 8U], lens[(r >> 17) % 8U], &ticket);
            /* Queued: the pairing hold is held off before the worker's turn. */
            if (rc == FS_QUEUED && !fs_pairing_hold_blocked(&S, W.now)) {
                bad = 11;
            }
            if (rc == FS_QUEUED) {
                if ((r >> 27) & 1U) {
                    W.now += 1U;
                    turn();
                }
                (void)fs_begin_answer(&S, ticket, W.now);
            }
            if (applies != applies_before) {
                bad = 1;
            }
            break;
        }
        case 1: {
            uint8_t out[FS_INFO_LEN];
            /* The phase and owner after the read's own expiry, from a copy
             * read by a connection that never owns anything. */
            struct fs copy = S;
            uint8_t probe[FS_INFO_LEN];
            fs_info(&copy, (const void *)&rng_state, W.now, probe);
            enum fs_phase p = copy.phase;
            const void *owner = copy.owner;
            info(conn, out);
            if (out[5] == FS_STATE_WAIT_TOUCH && (owner != conn || p != FS_PHASE_WAIT_TOUCH)) {
                bad = 2;
            }
            /* Another connection's change shows nothing about it. */
            if (p != FS_PHASE_IDLE && owner != conn &&
                (out[5] != FS_STATE_UNAVAILABLE || out[8] != 0U || info_id(out) != 0U)) {
                bad = 6;
            }
            /* State 0 with an op: this connection's own change, done. */
            if (out[5] == FS_STATE_IDLE && out[8] != 0U) {
                bool found = false;
                for (unsigned k = 0; k < FS_CONNS; k++) {
                    if (S.recs[k].conn == conn && S.recs[k].done && S.recs[k].op == out[8] &&
                        S.recs[k].begin_id == info_id(out)) {
                        found = true;
                    }
                }
                if (!found) {
                    bad = 7;
                }
            }
            break;
        }
        case 2:
            fs_disconnected(&S, conn, W.now);
            break;
        default: {
            enum fs_phase p = S.phase;
            bool was_down = S.button;
            unsigned todo = turn();
            if (p == FS_PHASE_WAIT_TOUCH && W.button && !was_down) {
                pressed_in_wait = true;
            }
            /* A press is dropped on every turn of a wait and of the dwell
             * after a FIDO request cancelled one, and pairing is held off
             * while the op waits. */
            if ((S.phase == FS_PHASE_WAIT_TOUCH || S.fido_dwell) && !(todo & FS_DO_DROP_PRESS)) {
                bad = 8;
            }
            if (S.phase == FS_PHASE_WAIT_TOUCH && !fs_pairing_hold_blocked(&S, W.now)) {
                bad = 9;
            }
            /* A computer's request in flight, or any request waiting: no op
             * waits through that turn, and none is armed on it. */
            if ((W.fido_busy || W.other_wait) &&
                (S.phase == FS_PHASE_WAIT_TOUCH ||
                 (p == FS_PHASE_WAIT_TOUCH && S.phase == FS_PHASE_ARMED))) {
                bad = 10;
            }
            if (todo & FS_DO_APPLY) {
                if (!pressed_in_wait) {
                    bad = 3;
                }
                fs_applied(&S, (r >> 28) % 2U ? FS_APPLIED_DONE : 4U, W.occupied, W.active, 0, W.now);
            }
            break;
        }
        }
        if (S.phase == FS_PHASE_BEGIN && before != FS_PHASE_BEGIN && before != FS_PHASE_IDLE) {
            bad = 4;
        }
        if (S.phase == FS_PHASE_WAIT_TOUCH && before != FS_PHASE_WAIT_TOUCH) {
            pressed_in_wait = false;
        }
        if ((S.phase != FS_PHASE_ARMED && S.phase != FS_PHASE_COMMIT &&
             !all_zero(S.contribution, FS_CONTRIBUTION_LEN)) ||
            (S.phase == FS_PHASE_IDLE && S.owner != NULL)) {
            bad = 5;
        }
    }
    printf("random run: %d applied, %u unpressed\n", applies, (unsigned)fs_expired_total(&S));
    if (bad != 0) { printf("random run: invariant %d broken\n", bad); }
    CHECK(bad == 0);
    CHECK(applies > 50); /* the run did reach every phase */
    CHECK(fs_expired_total(&S) > 10U);
}

int main(void)
{
    test_numbers();
    test_info_layout();
    test_generate_select_erase();
    test_press_before_begin();
    test_dwell_and_hold();
    test_timers();
    test_begin_decision_deadline();
    test_unpressed_limit();
    test_quiet_time();
    test_conflicts();
    test_gates();
    test_session_lost();
    test_ownership();
    test_disconnect();
    test_contribution();
    test_frames();
    test_clock_wrap();
    test_info_v3();
    test_seed_begin_id();
    test_fido_dwell();
    test_pairing_quiet();
    test_unpressed_causes();
    test_change_live();
    test_log_unchecked();
    test_fido_in_flight();
    test_declined_erase();
    test_limit_refused();
    test_counts_held();
    test_pairing_from_queue();
    test_debounce();
    test_random_run();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
