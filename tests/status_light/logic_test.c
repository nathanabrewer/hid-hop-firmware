/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host test for the status light's decisions (src/status_light_logic.c).
 * Built and run by scripts/check_status_light.sh with the system compiler.
 *
 * The tables and frame layouts checked here are the ones in
 * docs/STATUS-LIGHT.md; the phone app is written against the same document,
 * so a change that makes this test fail is a change to the contract.
 *
 * Where the expected values come from:
 * - reference_levels() is the status light as it was before it became
 *   adjustable, copied from that version of src/status_light.c with only
 *   the output calls replaced. The default settings must reproduce it at
 *   every instant.
 * - Steady levels and frame bytes: written out by hand from the document.
 */
#include "status_light_logic.h"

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

/* Counts as one check however many instants it covers; reports the first
 * instant that differs. */
#define CHECK_QUIET(cond, ...) \
    do { \
        if (!(cond)) { \
            failures++; \
            printf("FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
            printf(__VA_ARGS__); \
            printf("\n"); \
            return; \
        } \
    } while (0)

/* ---- The light before it was adjustable -------------------------------- */

#define REF_LEVEL_OFF            0U
#define REF_LEVEL_WHITE_STEADY   120U
#define REF_LEVEL_WHITE_BREATHE  300U
#define REF_LEVEL_WHITE_BRIGHT   1000U
#define REF_LEVEL_RED_STEADY     60U
#define REF_LEVEL_RED_PAIRING    400U
#define REF_LEVEL_RED_ERROR      1000U

#define REF_BREATHE_PERIOD_MS    2400
#define REF_PAIRING_HALF_MS      250
#define REF_TOUCH_HALF_MS        150

static struct status_light_levels ref_out;

static void ref_show(uint16_t white_level, uint16_t red_level)
{
    ref_out.white = white_level;
    ref_out.red = red_level;
}

static uint16_t ref_breathe(int64_t now, uint16_t peak)
{
    const uint16_t floor = (uint16_t)(peak / 6U);
    uint32_t phase = (uint32_t)(now % REF_BREATHE_PERIOD_MS);
    uint32_t half = REF_BREATHE_PERIOD_MS / 2U;
    uint32_t up = (phase < half) ? phase : (REF_BREATHE_PERIOD_MS - phase);

    return (uint16_t)(floor + ((uint32_t)(peak - floor) * up) / half);
}

static void reference_levels(const struct status_light_inputs *in, int64_t now)
{
    if (in->error) {
        ref_show(REF_LEVEL_OFF, REF_LEVEL_RED_ERROR);
    } else if (in->touch_wanted) {
        bool on = ((now / REF_TOUCH_HALF_MS) % 2) == 0;

        ref_show(on ? REF_LEVEL_WHITE_BRIGHT : REF_LEVEL_OFF, REF_LEVEL_OFF);
    } else if (in->pairing_open) {
        bool white_turn = ((now / REF_PAIRING_HALF_MS) % 2) == 0;

        ref_show(white_turn ? REF_LEVEL_WHITE_BREATHE : REF_LEVEL_OFF,
                 white_turn ? REF_LEVEL_OFF : REF_LEVEL_RED_PAIRING);
    } else if (in->phone_connected && in->phone_unlocked) {
        ref_show(REF_LEVEL_WHITE_STEADY, REF_LEVEL_OFF);
    } else if (in->phone_connected) {
        ref_show(ref_breathe(now, REF_LEVEL_WHITE_BREATHE), REF_LEVEL_OFF);
    } else {
        ref_show(REF_LEVEL_OFF, REF_LEVEL_RED_STEADY);
    }
}

/* ---- Helpers ----------------------------------------------------------- */

#define INPUT_COMBINATIONS 256
/* The inputs that existed before the light was adjustable: the phone's
 * waits and forget_armed (bits 5 to 7), which came later, clear. */
#define PREVIOUS_INPUT_COMBINATIONS 32

static struct status_light_inputs inputs_from_bits(unsigned bits)
{
    struct status_light_inputs in = {
        .error = (bits & 1U) != 0U,
        .touch_wanted = (bits & 2U) != 0U,
        .pairing_open = (bits & 4U) != 0U,
        .phone_connected = (bits & 8U) != 0U,
        .phone_unlocked = (bits & 16U) != 0U,
        .phone_touch_wanted = (bits & 32U) != 0U,
        .erase_touch_wanted = (bits & 64U) != 0U,
        .forget_armed = (bits & 128U) != 0U,
    };
    return in;
}

static bool for_the_person(enum status_light_state state)
{
    return state == STATUS_LIGHT_STATE_ERROR || state == STATUS_LIGHT_STATE_FORGET ||
           state == STATUS_LIGHT_STATE_TOUCH || state == STATUS_LIGHT_STATE_PHONE_TOUCH ||
           state == STATUS_LIGHT_STATE_ERASE_TOUCH || state == STATUS_LIGHT_STATE_PAIRING;
}

/* The simplest inputs that give each state. */
static struct status_light_inputs inputs_for(enum status_light_state state)
{
    struct status_light_inputs in = { 0 };

    switch (state) {
    case STATUS_LIGHT_STATE_ERROR: in.error = true; break;
    case STATUS_LIGHT_STATE_TOUCH: in.touch_wanted = true; break;
    case STATUS_LIGHT_STATE_PHONE_TOUCH: in.phone_touch_wanted = true; break;
    case STATUS_LIGHT_STATE_ERASE_TOUCH: in.erase_touch_wanted = true; break;
    case STATUS_LIGHT_STATE_PAIRING: in.pairing_open = true; break;
    case STATUS_LIGHT_STATE_UNLOCKED: in.phone_connected = true; in.phone_unlocked = true; break;
    case STATUS_LIGHT_STATE_LOCKED: in.phone_connected = true; break;
    case STATUS_LIGHT_STATE_FORGET: in.forget_armed = true; break;
    default: break;
    }
    return in;
}

/* Instants to sample: every millisecond of several whole cycles of every
 * pattern (their periods are 2400, 1000, 500, 300 and 200 ms; 6000 ms holds
 * at least two whole cycles of each), from the start and again around the
 * points where a
 * narrower clock would wrap and far beyond any real uptime. */
static const int64_t time_bases[] = {
    0,
    INT64_C(2147483648) - 3000,        /* 2^31 ms, about 25 days */
    INT64_C(4294967296) - 3000,        /* 2^32 ms, about 50 days */
    INT64_C(315360000000),             /* ten years */
    INT64_C(9223372036854775807) - 6001,
};
#define TIME_BASES (sizeof(time_bases) / sizeof(time_bases[0]))
#define TIME_SPAN_MS 6001

static struct status_light_levels levels_at(const struct status_light_inputs *in,
                                            uint8_t mode, uint8_t motion, int64_t now)
{
    const struct status_light_settings s = { .mode = mode, .motion = motion };
    struct status_light_levels out = { 0xFFFF, 0xFFFF };

    status_light_levels(in, &s, now, &out);
    return out;
}

static bool same(struct status_light_levels a, struct status_light_levels b)
{
    return a.white == b.white && a.red == b.red;
}

static bool is(struct status_light_levels got, uint16_t white, uint16_t red)
{
    return got.white == white && got.red == red;
}

/* ---- Tests ------------------------------------------------------------- */

static void test_numbers(void)
{
    /* Stored and transmitted values; the app uses the same numbers. */
    CHECK(STATUS_LIGHT_MODE_NORMAL == 0 && STATUS_LIGHT_MODE_DIM == 1);
    CHECK(STATUS_LIGHT_MODE_QUIET == 2 && STATUS_LIGHT_MODE_DARK == 3);
    CHECK(STATUS_LIGHT_MODE_COUNT == 4);
    CHECK(STATUS_LIGHT_MOTION_ON == 0 && STATUS_LIGHT_MOTION_REDUCED == 1);
    CHECK(STATUS_LIGHT_MOTION_COUNT == 2);
    CHECK(STATUS_LIGHT_CMD_GET == 0xEE && STATUS_LIGHT_CMD_SET == 0xEF);
    CHECK(STATUS_LIGHT_CMD_STATE == 0xF0);
    CHECK(STATUS_LIGHT_WIRE_OK == 0 && STATUS_LIGHT_WIRE_NOT_SAVED == 5);
    CHECK(STATUS_LIGHT_WIRE_BAD_REQUEST == 6);
    CHECK(STATUS_LIGHT_STORED_LEN == 8);
    /* The first six keep their numbers; the later three follow them. */
    CHECK(STATUS_LIGHT_STATE_ERROR == 0 && STATUS_LIGHT_STATE_IDLE == 5);
    CHECK(STATUS_LIGHT_STATE_PHONE_TOUCH == 6 && STATUS_LIGHT_STATE_ERASE_TOUCH == 7);
    CHECK(STATUS_LIGHT_STATE_FORGET == 8);
    CHECK(STATUS_LIGHT_STATE_COUNT == 9);

    struct status_light_settings d = { 9, 9 };

    status_light_settings_default(&d);
    CHECK(d.mode == STATUS_LIGHT_MODE_NORMAL && d.motion == STATUS_LIGHT_MOTION_ON);
}

static void test_state_priority(void)
{
    for (unsigned bits = 0; bits < INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);
        enum status_light_state want =
            in.error ? STATUS_LIGHT_STATE_ERROR :
            in.forget_armed ? STATUS_LIGHT_STATE_FORGET :
            in.touch_wanted ? STATUS_LIGHT_STATE_TOUCH :
            in.erase_touch_wanted ? STATUS_LIGHT_STATE_ERASE_TOUCH :
            in.phone_touch_wanted ? STATUS_LIGHT_STATE_PHONE_TOUCH :
            in.pairing_open ? STATUS_LIGHT_STATE_PAIRING :
            (in.phone_connected && in.phone_unlocked) ? STATUS_LIGHT_STATE_UNLOCKED :
            in.phone_connected ? STATUS_LIGHT_STATE_LOCKED : STATUS_LIGHT_STATE_IDLE;

        CHECK(status_light_state_of(&in) == want);
    }
    for (int state = 0; state < STATUS_LIGHT_STATE_COUNT; state++) {
        struct status_light_inputs in = inputs_for((enum status_light_state)state);

        CHECK((int)status_light_state_of(&in) == state);
    }
}

/* Default settings: the same output as before the feature, at every sampled
 * instant, for every combination of inputs. */
static void test_defaults_match_previous_behaviour(void)
{
    struct status_light_settings defaults;

    status_light_settings_default(&defaults);
    checks++;
    for (unsigned bits = 0; bits < PREVIOUS_INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);

        for (size_t b = 0; b < TIME_BASES; b++) {
            for (int64_t dt = 0; dt < TIME_SPAN_MS; dt++) {
                int64_t now = time_bases[b] + dt;
                struct status_light_levels got = { 0xFFFF, 0xFFFF };

                status_light_levels(&in, &defaults, now, &got);
                reference_levels(&in, now);
                CHECK_QUIET(same(got, ref_out),
                            "inputs %u at %lld ms: got %u/%u, before %u/%u", bits,
                            (long long)now, got.white, got.red, ref_out.white, ref_out.red);
            }
        }
    }
}

/* Every state in every mode with motion on, at chosen instants. */
static void test_table_motion_on(void)
{
    static const struct {
        enum status_light_state state;
        int64_t now;
        uint16_t white, red;   /* normal mode */
    } rows[] = {
        { STATUS_LIGHT_STATE_ERROR,    0,    0,    1000 },
        { STATUS_LIGHT_STATE_ERROR,    777,  0,    1000 },
        { STATUS_LIGHT_STATE_TOUCH,    0,    1000, 0 },     /* on for 150 ms */
        { STATUS_LIGHT_STATE_TOUCH,    149,  1000, 0 },
        { STATUS_LIGHT_STATE_TOUCH,    150,  0,    0 },     /* off for 150 ms */
        { STATUS_LIGHT_STATE_TOUCH,    299,  0,    0 },
        { STATUS_LIGHT_STATE_TOUCH,    300,  1000, 0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 0,    300,  0 }, /* blink 150 ms */
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 149,  300,  0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 150,  0,    0 }, /* gap 150 ms */
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 299,  0,    0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 300,  300,  0 }, /* blink 150 ms */
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 449,  300,  0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 450,  0,    0 }, /* pause to 1000 ms */
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 999,  0,    0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 1000, 300,  0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 0,    0, 1000 }, /* the phone's rhythm, red */
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 149,  0, 1000 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 150,  0,    0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 299,  0,    0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 300,  0, 1000 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 449,  0, 1000 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 450,  0,    0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 999,  0,    0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 1000, 0, 1000 },
        { STATUS_LIGHT_STATE_PAIRING,  0,    300,  0 },     /* white for 250 ms */
        { STATUS_LIGHT_STATE_PAIRING,  249,  300,  0 },
        { STATUS_LIGHT_STATE_PAIRING,  250,  0,    400 },   /* red for 250 ms */
        { STATUS_LIGHT_STATE_PAIRING,  499,  0,    400 },
        { STATUS_LIGHT_STATE_PAIRING,  500,  300,  0 },
        { STATUS_LIGHT_STATE_UNLOCKED, 0,    120,  0 },
        { STATUS_LIGHT_STATE_UNLOCKED, 1234, 120,  0 },
        { STATUS_LIGHT_STATE_LOCKED,   0,    50,   0 },     /* breath: 50..300..50 */
        { STATUS_LIGHT_STATE_LOCKED,   600,  175,  0 },
        { STATUS_LIGHT_STATE_LOCKED,   1200, 300,  0 },
        { STATUS_LIGHT_STATE_LOCKED,   1800, 175,  0 },
        { STATUS_LIGHT_STATE_LOCKED,   2400, 50,   0 },
        { STATUS_LIGHT_STATE_IDLE,     0,    0,    60 },
        { STATUS_LIGHT_STATE_IDLE,     4321, 0,    60 },
        { STATUS_LIGHT_STATE_FORGET,   0,    0,    1000 },  /* red for 100 ms */
        { STATUS_LIGHT_STATE_FORGET,   99,   0,    1000 },
        { STATUS_LIGHT_STATE_FORGET,   100,  0,    0 },     /* off for 100 ms */
        { STATUS_LIGHT_STATE_FORGET,   199,  0,    0 },
        { STATUS_LIGHT_STATE_FORGET,   200,  0,    1000 },
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        struct status_light_inputs in = inputs_for(rows[i].state);
        bool for_person = for_the_person(rows[i].state);
        uint16_t w = rows[i].white, r = rows[i].red;

        CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_NORMAL, STATUS_LIGHT_MOTION_ON, rows[i].now), w, r));
        CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_DIM, STATUS_LIGHT_MOTION_ON, rows[i].now),
                 (uint16_t)(w / 2U), (uint16_t)(r / 2U)));
        CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_QUIET, STATUS_LIGHT_MOTION_ON, rows[i].now),
                 for_person ? w : 0, for_person ? r : 0));
        CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_DARK, STATUS_LIGHT_MOTION_ON, rows[i].now),
                 rows[i].state == STATUS_LIGHT_STATE_FORGET ? w : 0,
                 rows[i].state == STATUS_LIGHT_STATE_FORGET ? r : 0));
    }
}

/* Every state in every mode with motion reduced: the document's table. */
static void test_table_motion_reduced(void)
{
    static const struct {
        enum status_light_state state;
        uint16_t normal_w, normal_r, dim_w, dim_r, quiet_w, quiet_r;
    } rows[] = {
        { STATUS_LIGHT_STATE_ERROR,    0,    1000, 0,   500, 0,    1000 },
        { STATUS_LIGHT_STATE_TOUCH,    1000, 1000, 500, 500, 1000, 1000 },
        { STATUS_LIGHT_STATE_PAIRING,  0,    400,  0,   200, 0,    400 },
        { STATUS_LIGHT_STATE_UNLOCKED, 120,  0,    60,  0,   0,    0 },
        { STATUS_LIGHT_STATE_LOCKED,   120,  60,   60,  30,  0,    0 },
        { STATUS_LIGHT_STATE_IDLE,     0,    60,   0,   30,  0,    0 },
        { STATUS_LIGHT_STATE_PHONE_TOUCH, 300, 0,  150, 0,   300,  0 },
        { STATUS_LIGHT_STATE_ERASE_TOUCH, 300, 1000, 150, 500, 300, 1000 },
        { STATUS_LIGHT_STATE_FORGET,   300,  400,  150, 200, 300,  400 },
    };
    static const int64_t instants[] = { 0, 1, 149, 150, 250, 600, 1200, 2399, 123456789 };

    CHECK(sizeof(rows) / sizeof(rows[0]) == STATUS_LIGHT_STATE_COUNT);
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        struct status_light_inputs in = inputs_for(rows[i].state);

        for (size_t t = 0; t < sizeof(instants) / sizeof(instants[0]); t++) {
            const uint8_t reduced = STATUS_LIGHT_MOTION_REDUCED;

            CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_NORMAL, reduced, instants[t]),
                     rows[i].normal_w, rows[i].normal_r));
            CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_DIM, reduced, instants[t]),
                     rows[i].dim_w, rows[i].dim_r));
            CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_QUIET, reduced, instants[t]),
                     rows[i].quiet_w, rows[i].quiet_r));
            CHECK(is(levels_at(&in, STATUS_LIGHT_MODE_DARK, reduced, instants[t]),
                     rows[i].state == STATUS_LIGHT_STATE_FORGET ? rows[i].normal_w : 0,
                     rows[i].state == STATUS_LIGHT_STATE_FORGET ? rows[i].normal_r : 0));
        }
    }
}

/* Every combination of inputs, mode and motion over time, against rules
 * that do not repeat the implementation's tables:
 *   dim    = half of normal at the same instant
 *   quiet  = normal for error, forget, touch and pairing; nothing otherwise
 *   dark   = normal for forget; nothing otherwise
 *   reduced motion = the same output at every instant */
static void test_all_combinations_over_time(void)
{
    checks++;
    for (unsigned bits = 0; bits < INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);
        enum status_light_state state = status_light_state_of(&in);
        bool for_person = for_the_person(state);

        for (uint8_t motion = 0; motion < STATUS_LIGHT_MOTION_COUNT; motion++) {
            struct status_light_levels first[STATUS_LIGHT_MODE_COUNT];

            for (uint8_t mode = 0; mode < STATUS_LIGHT_MODE_COUNT; mode++) {
                first[mode] = levels_at(&in, mode, motion, 0);
            }
            for (size_t b = 0; b < TIME_BASES; b++) {
                for (int64_t dt = 0; dt < TIME_SPAN_MS; dt++) {
                    int64_t now = time_bases[b] + dt;
                    struct status_light_levels normal = levels_at(&in, STATUS_LIGHT_MODE_NORMAL, motion, now);
                    struct status_light_levels dim = levels_at(&in, STATUS_LIGHT_MODE_DIM, motion, now);
                    struct status_light_levels quiet = levels_at(&in, STATUS_LIGHT_MODE_QUIET, motion, now);
                    struct status_light_levels dark = levels_at(&in, STATUS_LIGHT_MODE_DARK, motion, now);

                    CHECK_QUIET(normal.white <= 1000 && normal.red <= 1000,
                                "inputs %u motion %u at %lld ms", bits, motion, (long long)now);
                    CHECK_QUIET(dim.white == normal.white / 2 && dim.red == normal.red / 2,
                                "inputs %u motion %u at %lld ms", bits, motion, (long long)now);
                    CHECK_QUIET(for_person ? same(quiet, normal) : is(quiet, 0, 0),
                                "inputs %u motion %u at %lld ms", bits, motion, (long long)now);
                    CHECK_QUIET(state == STATUS_LIGHT_STATE_FORGET ? same(dark, normal) : is(dark, 0, 0),
                                "inputs %u motion %u at %lld ms", bits, motion, (long long)now);
                    if (motion == STATUS_LIGHT_MOTION_REDUCED) {
                        CHECK_QUIET(same(normal, first[STATUS_LIGHT_MODE_NORMAL]) &&
                                    same(dim, first[STATUS_LIGHT_MODE_DIM]) &&
                                    same(quiet, first[STATUS_LIGHT_MODE_QUIET]) &&
                                    same(dark, first[STATUS_LIGHT_MODE_DARK]),
                                    "reduced motion changed: inputs %u at %lld ms", bits,
                                    (long long)now);
                    }
                }
            }
        }
    }
}

/* Dark is dark whatever else the settings hold, including a motion byte
 * with no defined meaning, except for the forget signal: letting go then
 * removes every phone, so the light always warns first. */
static void test_dark_is_dark(void)
{
    checks++;
    for (unsigned bits = 0; bits < INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);
        bool forget = status_light_state_of(&in) == STATUS_LIGHT_STATE_FORGET;

        for (unsigned motion = 0; motion < 256; motion++) {
            for (int64_t now = 0; now < 2400; now += 7) {
                struct status_light_levels dark = levels_at(&in, STATUS_LIGHT_MODE_DARK, (uint8_t)motion, now);
                uint8_t known = motion < STATUS_LIGHT_MOTION_COUNT ? (uint8_t)motion : STATUS_LIGHT_MOTION_ON;

                CHECK_QUIET(forget ? (same(dark, levels_at(&in, STATUS_LIGHT_MODE_QUIET, known, now)) &&
                                      !is(levels_at(&in, STATUS_LIGHT_MODE_DARK, known, 0), 0, 0))
                                   : is(dark, 0, 0),
                            "inputs %u motion %u at %lld ms", bits, motion, (long long)now);
            }
        }
    }

    const struct status_light_settings dark_on = { STATUS_LIGHT_MODE_DARK, STATUS_LIGHT_MOTION_ON };
    const struct status_light_settings dark_reduced = { STATUS_LIGHT_MODE_DARK, STATUS_LIGHT_MOTION_REDUCED };

    CHECK(!status_light_any_light_allowed(&dark_on));
    CHECK(!status_light_any_light_allowed(&dark_reduced));
    CHECK(!status_light_boot_blinks_allowed(&dark_on));
}

/* Undefined values behave as that field's default and nothing else. */
static void test_undefined_values(void)
{
    for (unsigned bits = 0; bits < INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);

        for (int64_t now = 0; now < 2400; now += 131) {
            CHECK(same(levels_at(&in, 4, STATUS_LIGHT_MOTION_ON, now),
                       levels_at(&in, STATUS_LIGHT_MODE_NORMAL, STATUS_LIGHT_MOTION_ON, now)));
            CHECK(same(levels_at(&in, 0xFF, STATUS_LIGHT_MOTION_REDUCED, now),
                       levels_at(&in, STATUS_LIGHT_MODE_NORMAL, STATUS_LIGHT_MOTION_REDUCED, now)));
            CHECK(same(levels_at(&in, STATUS_LIGHT_MODE_QUIET, 2, now),
                       levels_at(&in, STATUS_LIGHT_MODE_QUIET, STATUS_LIGHT_MOTION_ON, now)));
        }
    }
}

/* With motion reduced a state can be told only by which LEDs are lit and
 * how brightly, so each state must look different from every other, the
 * two states a press could be confused between must differ in colour, and
 * nothing may look like the bootloader's update mode (white alone, full). */
static void test_reduced_states_distinct(void)
{
    static const uint8_t lit_modes[] = { STATUS_LIGHT_MODE_NORMAL, STATUS_LIGHT_MODE_DIM };

    for (size_t m = 0; m < sizeof(lit_modes); m++) {
        struct status_light_levels look[STATUS_LIGHT_STATE_COUNT];

        for (int s = 0; s < STATUS_LIGHT_STATE_COUNT; s++) {
            struct status_light_inputs in = inputs_for((enum status_light_state)s);

            look[s] = levels_at(&in, lit_modes[m], STATUS_LIGHT_MOTION_REDUCED, 0);
            CHECK(look[s].white != 0 || look[s].red != 0);
        }
        for (int a = 0; a < STATUS_LIGHT_STATE_COUNT; a++) {
            for (int b = a + 1; b < STATUS_LIGHT_STATE_COUNT; b++) {
                bool same_colour = (look[a].white != 0) == (look[b].white != 0) &&
                                   (look[a].red != 0) == (look[b].red != 0);

                CHECK(!same(look[a], look[b]));
                if (same_colour) {
                    /* Same LEDs lit: each lit LED is at the same level in
                     * both or at least 2.5 times apart (which the driver's
                     * squaring makes over six times the light), never at
                     * two levels that are close; and as the looks differ,
                     * at least one LED is apart. Nine states in three
                     * colours leave no visible level at which every LED of
                     * a fourth two-LED look is apart from the other three. */
                    uint16_t wa = look[a].white, wb = look[b].white;
                    uint16_t ra = look[a].red, rb = look[b].red;
                    bool white_ok = wa == wb || wa * 2 >= wb * 5 || wb * 2 >= wa * 5;
                    bool red_ok = ra == rb || ra * 2 >= rb * 5 || rb * 2 >= ra * 5;

                    CHECK(white_ok && red_ok);
                }
            }
        }
        struct status_light_levels touch = look[STATUS_LIGHT_STATE_TOUCH];
        struct status_light_levels pairing = look[STATUS_LIGHT_STATE_PAIRING];
        struct status_light_levels phone = look[STATUS_LIGHT_STATE_PHONE_TOUCH];
        struct status_light_levels erase = look[STATUS_LIGHT_STATE_ERASE_TOUCH];
        struct status_light_levels forget = look[STATUS_LIGHT_STATE_FORGET];

        CHECK((touch.white != 0) != (pairing.white != 0) || (touch.red != 0) != (pairing.red != 0));
        /* A press for a computer and a press for the phone: told by colour. */
        CHECK((touch.white != 0) != (phone.white != 0) || (touch.red != 0) != (phone.red != 0));
        CHECK((phone.white != 0) != (pairing.white != 0) || (phone.red != 0) != (pairing.red != 0));
        /* An erase against the phone's other requests and against pairing:
         * told by colour as well. */
        CHECK((erase.white != 0) != (phone.white != 0) || (erase.red != 0) != (phone.red != 0));
        CHECK((erase.white != 0) != (pairing.white != 0) || (erase.red != 0) != (pairing.red != 0));
        /* Letting go at 2 s opens pairing, at 10 s forgets: the two looks
         * a holder chooses between differ in colour too. */
        CHECK((forget.white != 0) != (pairing.white != 0) || (forget.red != 0) != (pairing.red != 0));
        /* An erase can start waiting while the button is already held; the
         * forget warning that replaces it at 10 s must be a visible change:
         * one LED at least 2.5 times apart. */
        CHECK(erase.red * 2 >= forget.red * 5 || forget.red * 2 >= erase.red * 5 ||
              erase.white * 2 >= forget.white * 5 || forget.white * 2 >= erase.white * 5);
    }
    for (unsigned bits = 0; bits < INPUT_COMBINATIONS; bits++) {
        struct status_light_inputs in = inputs_from_bits(bits);

        for (uint8_t mode = 0; mode < STATUS_LIGHT_MODE_COUNT; mode++) {
            struct status_light_levels l = levels_at(&in, mode, STATUS_LIGHT_MOTION_REDUCED, 0);

            /* White alone is the dim "connected and unlocked" or the
             * phone's wait, never above 300: far from the bootloader's
             * full white. */
            CHECK(!(l.red == 0 && l.white > 300));
        }
    }
}

/* With motion on, the erase wait looks like no other state at any normal or
 * dim setting: over a whole cycle of every pattern, the sequence of levels
 * differs from every other state's, and it never lights white, so it
 * cannot be taken for the phone's other requests or a computer's. */
static void test_erase_look_is_its_own(void)
{
    static const uint8_t lit_modes[] = { STATUS_LIGHT_MODE_NORMAL, STATUS_LIGHT_MODE_DIM };
    const struct status_light_inputs erase_in = inputs_for(STATUS_LIGHT_STATE_ERASE_TOUCH);

    for (size_t m = 0; m < sizeof(lit_modes); m++) {
        bool lit = false;

        for (int64_t now = 0; now < TIME_SPAN_MS; now++) {
            struct status_light_levels e =
                levels_at(&erase_in, lit_modes[m], STATUS_LIGHT_MOTION_ON, now);

            CHECK_QUIET(e.white == 0, "erase lit white at %lld ms", (long long)now);
            lit = lit || e.red != 0;
        }
        CHECK(lit);
        for (int s = 0; s < STATUS_LIGHT_STATE_COUNT; s++) {
            if (s == STATUS_LIGHT_STATE_ERASE_TOUCH) {
                continue;
            }
            const struct status_light_inputs other = inputs_for((enum status_light_state)s);
            bool differs = false;

            for (int64_t now = 0; now < TIME_SPAN_MS && !differs; now++) {
                differs = !same(levels_at(&erase_in, lit_modes[m], STATUS_LIGHT_MOTION_ON, now),
                                levels_at(&other, lit_modes[m], STATUS_LIGHT_MOTION_ON, now));
            }
            CHECK(differs);
        }
    }
    /* A computer's request outranks the erase wait, as it outranks the
     * phone's other requests; in practice the erase is cancelled the
     * moment a computer's request starts waiting. */
    struct status_light_inputs both = { .touch_wanted = true, .erase_touch_wanted = true };

    CHECK(status_light_state_of(&both) == STATUS_LIGHT_STATE_TOUCH);
}

static void test_boot_blinks(void)
{
    for (uint8_t mode = 0; mode < STATUS_LIGHT_MODE_COUNT; mode++) {
        for (uint8_t motion = 0; motion < STATUS_LIGHT_MOTION_COUNT; motion++) {
            const struct status_light_settings s = { mode, motion };

            CHECK(status_light_settings_valid(&s));
            CHECK(status_light_boot_blinks_allowed(&s) ==
                  (mode == STATUS_LIGHT_MODE_NORMAL && motion == STATUS_LIGHT_MOTION_ON));
            CHECK(status_light_any_light_allowed(&s) == (mode != STATUS_LIGHT_MODE_DARK));
        }
    }
    const struct status_light_settings bad_mode = { STATUS_LIGHT_MODE_COUNT, 0 };
    const struct status_light_settings bad_motion = { 0, STATUS_LIGHT_MOTION_COUNT };

    CHECK(!status_light_settings_valid(&bad_mode));
    CHECK(!status_light_settings_valid(&bad_motion));
}

static void test_stored_form(void)
{
    /* A record from before the feature holds zero here: the defaults. */
    uint8_t stored[STATUS_LIGHT_STORED_LEN] = { 0 };
    struct status_light_settings s = { 9, 9 };

    status_light_settings_from_stored(stored, &s);
    CHECK(s.mode == STATUS_LIGHT_MODE_NORMAL && s.motion == STATUS_LIGHT_MOTION_ON);

    /* Every valid setting survives a round trip, from any starting bytes,
     * and only the mode byte and the motion bit are touched. */
    for (uint8_t mode = 0; mode < STATUS_LIGHT_MODE_COUNT; mode++) {
        for (uint8_t motion = 0; motion < STATUS_LIGHT_MOTION_COUNT; motion++) {
            for (unsigned fill = 0; fill < 256; fill += 0x55) {
                const struct status_light_settings in = { mode, motion };
                struct status_light_settings out = { 9, 9 };
                uint8_t before[STATUS_LIGHT_STORED_LEN];

                memset(stored, (int)fill, sizeof(stored));
                memcpy(before, stored, sizeof(before));
                CHECK(status_light_settings_to_stored(&in, stored));
                status_light_settings_from_stored(stored, &out);
                CHECK(out.mode == mode && out.motion == motion);
                CHECK(stored[0] == mode);
                CHECK((stored[1] & 0xFE) == (before[1] & 0xFE));
                CHECK(memcmp(&stored[2], &before[2], sizeof(stored) - 2) == 0);
            }
        }
    }

    /* The exact bytes for a stick set to quiet with reduced motion. */
    memset(stored, 0, sizeof(stored));
    const struct status_light_settings quiet_reduced = { STATUS_LIGHT_MODE_QUIET, STATUS_LIGHT_MOTION_REDUCED };
    static const uint8_t want[STATUS_LIGHT_STORED_LEN] = { 0x02, 0x01, 0, 0, 0, 0, 0, 0 };

    CHECK(status_light_settings_to_stored(&quiet_reduced, stored));
    CHECK(memcmp(stored, want, sizeof(want)) == 0);

    /* Settings that are not valid are not stored. */
    const struct status_light_settings bad = { 4, 0 };
    const struct status_light_settings bad2 = { 0, 2 };

    CHECK(!status_light_settings_to_stored(&bad, stored));
    CHECK(!status_light_settings_to_stored(&bad2, stored));
    CHECK(memcmp(stored, want, sizeof(want)) == 0);

    /* A mode from a later firmware reads as normal; unassigned flag bits
     * and the per-state bytes do not disturb what is understood. */
    for (unsigned mode = STATUS_LIGHT_MODE_COUNT; mode < 256; mode++) {
        memset(stored, 0xFF, sizeof(stored));
        stored[0] = (uint8_t)mode;
        stored[1] = 0xFE;
        status_light_settings_from_stored(stored, &s);
        CHECK(s.mode == STATUS_LIGHT_MODE_NORMAL && s.motion == STATUS_LIGHT_MOTION_ON);
    }
    memset(stored, 0xFF, sizeof(stored));
    stored[0] = STATUS_LIGHT_MODE_DARK;
    status_light_settings_from_stored(stored, &s);
    CHECK(s.mode == STATUS_LIGHT_MODE_DARK && s.motion == STATUS_LIGHT_MOTION_REDUCED);
}

static void test_requests(void)
{
    struct status_light_settings wanted = { 9, 9 };
    const uint8_t get[] = { 0xEE, 0x00 };
    int undefined_accepted = 0;

    CHECK(status_light_parse_request(get, sizeof(get), &wanted) == STATUS_LIGHT_REQUEST_GET);
    CHECK(wanted.mode == 9 && wanted.motion == 9);

    /* Every defined pair is accepted and comes out as sent. */
    for (uint8_t mode = 0; mode < STATUS_LIGHT_MODE_COUNT; mode++) {
        for (uint8_t motion = 0; motion < STATUS_LIGHT_MOTION_COUNT; motion++) {
            const uint8_t frame[] = { 0xEF, 0x02, mode, motion };

            wanted.mode = 9;
            wanted.motion = 9;
            CHECK(status_light_parse_request(frame, sizeof(frame), &wanted) == STATUS_LIGHT_REQUEST_SET);
            CHECK(wanted.mode == mode && wanted.motion == motion);
        }
    }

    /* Every other pair of values is refused and leaves the output alone. */
    for (unsigned mode = 0; mode < 256; mode++) {
        for (unsigned motion = 0; motion < 256; motion++) {
            const uint8_t frame[] = { 0xEF, 0x02, (uint8_t)mode, (uint8_t)motion };

            if (mode < STATUS_LIGHT_MODE_COUNT && motion < STATUS_LIGHT_MOTION_COUNT) {
                continue;
            }
            wanted.mode = 9;
            wanted.motion = 9;
            if (status_light_parse_request(frame, sizeof(frame), &wanted) != STATUS_LIGHT_REQUEST_BAD ||
                wanted.mode != 9 || wanted.motion != 9) {
                undefined_accepted++;
            }
        }
    }
    CHECK(undefined_accepted == 0);

    /* Lengths: the frame must be exactly its request, and the header must
     * agree with the bytes that follow. */
    const uint8_t padded[8] = { 0xEF, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00 };

    for (size_t len = 0; len <= sizeof(padded); len++) {
        for (unsigned header = 0; header < 8; header++) {
            uint8_t frame[sizeof(padded)];

            memcpy(frame, padded, sizeof(frame));
            frame[1] = (uint8_t)header;
            enum status_light_request got = status_light_parse_request(frame, len, &wanted);

            CHECK((got == STATUS_LIGHT_REQUEST_SET) == (len == 4 && header == 2));
            CHECK(got != STATUS_LIGHT_REQUEST_GET);

            frame[0] = 0xEE;
            got = status_light_parse_request(frame, len, &wanted);
            CHECK((got == STATUS_LIGHT_REQUEST_GET) == (len == 2 && header == 0));
            CHECK(got != STATUS_LIGHT_REQUEST_SET);
        }
    }
    CHECK(status_light_parse_request(NULL, 0, &wanted) == STATUS_LIGHT_REQUEST_BAD);

    /* Any other type is not a request of this module. */
    for (unsigned type = 0; type < 256; type++) {
        const uint8_t a[] = { (uint8_t)type, 0x00 };
        const uint8_t b[] = { (uint8_t)type, 0x02, 0x00, 0x00 };

        if (type == 0xEE || type == 0xEF) {
            continue;
        }
        CHECK(status_light_parse_request(a, sizeof(a), &wanted) == STATUS_LIGHT_REQUEST_BAD);
        CHECK(status_light_parse_request(b, sizeof(b), &wanted) == STATUS_LIGHT_REQUEST_BAD);
    }
}

static void test_answer(void)
{
    uint8_t frame[STATUS_LIGHT_STATE_FRAME_LEN + 1];
    const struct status_light_settings quiet_reduced = { STATUS_LIGHT_MODE_QUIET, STATUS_LIGHT_MOTION_REDUCED };
    const struct status_light_settings defaults = { 0, 0 };
    static const uint8_t ok[] = { 0xF0, 0x03, 0x00, 0x02, 0x01 };
    static const uint8_t refused[] = { 0xF0, 0x03, 0x06, 0x00, 0x00 };
    static const uint8_t unsaved[] = { 0xF0, 0x03, 0x05, 0x02, 0x01 };

    memset(frame, 0xAA, sizeof(frame));
    CHECK(status_light_build_state(frame, STATUS_LIGHT_WIRE_OK, &quiet_reduced) == 5);
    CHECK(memcmp(frame, ok, sizeof(ok)) == 0);
    CHECK(frame[5] == 0xAA);
    CHECK(status_light_build_state(frame, STATUS_LIGHT_WIRE_BAD_REQUEST, &defaults) == 5);
    CHECK(memcmp(frame, refused, sizeof(refused)) == 0);
    CHECK(status_light_build_state(frame, STATUS_LIGHT_WIRE_NOT_SAVED, &quiet_reduced) == 5);
    CHECK(memcmp(frame, unsaved, sizeof(unsaved)) == 0);
}

static void test_names(void)
{
    static const char *const modes[] = { "normal", "dim", "quiet", "dark" };
    static const char *const motions[] = { "on", "reduced" };
    uint8_t v = 9;

    for (uint8_t i = 0; i < 4; i++) {
        CHECK(strcmp(status_light_mode_name(i), modes[i]) == 0);
        v = 9;
        CHECK(status_light_mode_from_name(modes[i], strlen(modes[i]), &v) && v == i);
    }
    for (uint8_t i = 0; i < 2; i++) {
        CHECK(strcmp(status_light_motion_name(i), motions[i]) == 0);
        v = 9;
        CHECK(status_light_motion_from_name(motions[i], strlen(motions[i]), &v) && v == i);
    }
    CHECK(strcmp(status_light_mode_name(4), "?") == 0);
    CHECK(strcmp(status_light_motion_name(2), "?") == 0);

    /* Exact names only; the length bounds the comparison (the console
     * passes a slice of a longer line). */
    v = 9;
    CHECK(!status_light_mode_from_name("di", 2, &v));
    CHECK(!status_light_mode_from_name("dimmer", 6, &v));
    CHECK(!status_light_mode_from_name("Dim", 3, &v));
    CHECK(!status_light_mode_from_name("", 0, &v));
    CHECK(!status_light_mode_from_name("?", 1, &v));
    CHECK(!status_light_motion_from_name("off", 3, &v));
    CHECK(!status_light_motion_from_name("reduce", 6, &v));
    CHECK(v == 9);
    CHECK(status_light_mode_from_name("quiet\",\"motion\"", 5, &v) && v == STATUS_LIGHT_MODE_QUIET);
    CHECK(status_light_motion_from_name("reduced\"}", 7, &v) && v == STATUS_LIGHT_MOTION_REDUCED);
}

int main(void)
{
    test_numbers();
    test_state_priority();
    test_defaults_match_previous_behaviour();
    test_table_motion_on();
    test_table_motion_reduced();
    test_all_combinations_over_time();
    test_dark_is_dark();
    test_undefined_values();
    test_reduced_states_distinct();
    test_erase_look_is_its_own();
    test_boot_blinks();
    test_stored_form();
    test_requests();
    test_answer();
    test_names();
    if (failures != 0) {
        printf("status light logic test: %d of %d checks FAILED\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("status light logic test: %d checks passed\n", checks);
    return EXIT_SUCCESS;
}
