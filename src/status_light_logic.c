/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP status light: what to show for a state, a setting and a time.
 * No hardware or operating system dependency; see status_light_logic.h.
 *
 * Motion on, normal brightness (the appearance the board shipped with):
 *
 *   phone connected and unlocked   white, steady, dim
 *   no phone connected             red, steady, dim
 *   phone connected, not unlocked  white, slow breathing
 *   pairing window open            white and red alternating
 *   security-key touch wanted      white, bright, quick blink
 *   the phone's request wants a    white, medium, two blinks and a pause
 *     press (and no computer's)
 *   the phone's erase wants its    red, bright, two blinks and a pause
 *     hold (and no computer's)
 *   start-up error                 red, bright, steady
 *   button held 10 s (forget)      red, bright, fast flash
 *
 * Motion reduced: nothing may change over time, so the three animated
 * states need a steady look of their own. Two LEDs give three colours
 * (white, red, both), and there are more states than colours, so a colour
 * is used again only at levels that are far apart: where two looks light
 * the same LEDs, each LED is either at the same level in both or at least
 * 2.5 times apart, never at two levels that are close. The two states a
 * press could be confused between (pairing, touch wanted) differ in colour,
 * not only in level:
 *
 *   phone connected and unlocked   white, dim             (unchanged)
 *   no phone connected             red, dim               (unchanged)
 *   phone connected, not unlocked  white and red, dim
 *   pairing window open            red, medium
 *   security-key touch wanted      white and red, bright
 *   the phone's request wants a    white, medium
 *     press (and no computer's)
 *   the phone's erase wants its    white medium and red bright
 *     hold (and no computer's)
 *   start-up error                 red, bright            (unchanged)
 *   button held 10 s (forget)      white and red, medium
 *
 * A press while the phone's request waits goes to the phone; a press while
 * a computer's waits goes to that computer. Those two looks differ in
 * colour (and, with motion on, in level and rhythm), so a person told by
 * the app to press can see whether the press is the phone's.
 *
 * An erase of a key slot is the one phone request that destroys something,
 * so it has a look used for nothing else: the phone's rhythm in red with
 * motion on, the phone's white with bright red added when motion is
 * reduced. It differs in colour from the phone's other requests and from
 * pairing, and from every other state as the rule above requires. With
 * motion reduced it differs from the forget warning in red (bright against
 * medium): a phone's erase can start waiting while the button is already
 * held, and the warning that replaces it at 10 s must still be seen.
 *
 * Steady white at full drive is deliberately absent from that list: it is
 * what the bootloader shows in USB update mode, and the application must
 * never look like it. White alone goes no higher than 300.
 */

#include "status_light_logic.h"

/* Brightness in parts per thousand of full drive. */
#define LEVEL_OFF            0U
#define LEVEL_WHITE_STEADY   120U   /* connected and unlocked */
#define LEVEL_WHITE_BREATHE  300U   /* peak while waiting to unlock */
#define LEVEL_WHITE_BRIGHT   1000U  /* touch wanted */
#define LEVEL_WHITE_PHONE    300U   /* the phone's request wants a press */
#define LEVEL_RED_STEADY     60U    /* no phone */
#define LEVEL_RED_PAIRING    400U
#define LEVEL_RED_BRIGHT     1000U  /* error; erase; touch wanted and erase with
                                       motion reduced */
#define LEVEL_WHITE_FORGET   300U   /* with LEVEL_RED_PAIRING, motion reduced */

#define BREATHE_PERIOD_MS    2400
#define PAIRING_HALF_MS      250
#define TOUCH_HALF_MS        150
#define PHONE_PERIOD_MS      1000   /* blink 150, gap 150, blink 150, pause */
#define PHONE_BLINK_MS       150
#define FORGET_HALF_MS       100

/* The driver squares the level to follow the eye's response, so half the
 * level is a quarter of the light: plainly dimmer, and the dimmest steady
 * state (red, no phone) still has a pulse the PWM can produce. */
#define DIM_DIVISOR          2U

void status_light_settings_default(struct status_light_settings *out)
{
    out->mode = STATUS_LIGHT_MODE_NORMAL;
    out->motion = STATUS_LIGHT_MOTION_ON;
}

bool status_light_settings_valid(const struct status_light_settings *s)
{
    return s->mode < STATUS_LIGHT_MODE_COUNT && s->motion < STATUS_LIGHT_MOTION_COUNT;
}

enum status_light_state status_light_state_of(const struct status_light_inputs *in)
{
    if (in->error) {
        return STATUS_LIGHT_STATE_ERROR;
    }
    if (in->forget_armed) {
        return STATUS_LIGHT_STATE_FORGET;
    }
    if (in->touch_wanted) {
        return STATUS_LIGHT_STATE_TOUCH;
    }
    if (in->erase_touch_wanted) {
        return STATUS_LIGHT_STATE_ERASE_TOUCH;
    }
    if (in->phone_touch_wanted) {
        return STATUS_LIGHT_STATE_PHONE_TOUCH;
    }
    if (in->pairing_open) {
        return STATUS_LIGHT_STATE_PAIRING;
    }
    if (in->phone_connected && in->phone_unlocked) {
        return STATUS_LIGHT_STATE_UNLOCKED;
    }
    if (in->phone_connected) {
        return STATUS_LIGHT_STATE_LOCKED;
    }
    return STATUS_LIGHT_STATE_IDLE;
}

/* Triangle wave between a floor and the given peak. */
static uint16_t breathe(int64_t now_ms, uint16_t peak)
{
    const uint16_t floor = (uint16_t)(peak / 6U);
    uint32_t phase = (uint32_t)(now_ms % BREATHE_PERIOD_MS);
    uint32_t half = BREATHE_PERIOD_MS / 2U;
    uint32_t up = (phase < half) ? phase : (BREATHE_PERIOD_MS - phase);

    return (uint16_t)(floor + ((uint32_t)(peak - floor) * up) / half);
}

static void set(struct status_light_levels *out, uint16_t white, uint16_t red)
{
    out->white = white;
    out->red = red;
}

/* The phone's rhythm: blink 150, gap 150, blink 150, pause. */
static bool phone_rhythm_on(int64_t now_ms)
{
    int64_t phase = now_ms % PHONE_PERIOD_MS;

    return phase < PHONE_BLINK_MS || (phase >= 2 * PHONE_BLINK_MS && phase < 3 * PHONE_BLINK_MS);
}

/* Normal brightness, patterns allowed to move. */
static void levels_moving(enum status_light_state state, int64_t now_ms,
                          struct status_light_levels *out)
{
    switch (state) {
    case STATUS_LIGHT_STATE_ERROR:
        set(out, LEVEL_OFF, LEVEL_RED_BRIGHT);
        break;
    case STATUS_LIGHT_STATE_FORGET: {
        bool on = ((now_ms / FORGET_HALF_MS) % 2) == 0;

        set(out, LEVEL_OFF, on ? LEVEL_RED_BRIGHT : LEVEL_OFF);
        break;
    }
    case STATUS_LIGHT_STATE_TOUCH: {
        bool on = ((now_ms / TOUCH_HALF_MS) % 2) == 0;

        set(out, on ? LEVEL_WHITE_BRIGHT : LEVEL_OFF, LEVEL_OFF);
        break;
    }
    case STATUS_LIGHT_STATE_PHONE_TOUCH:
        set(out, phone_rhythm_on(now_ms) ? LEVEL_WHITE_PHONE : LEVEL_OFF, LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_ERASE_TOUCH:
        set(out, LEVEL_OFF, phone_rhythm_on(now_ms) ? LEVEL_RED_BRIGHT : LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_PAIRING: {
        bool white_turn = ((now_ms / PAIRING_HALF_MS) % 2) == 0;

        set(out, white_turn ? LEVEL_WHITE_BREATHE : LEVEL_OFF,
            white_turn ? LEVEL_OFF : LEVEL_RED_PAIRING);
        break;
    }
    case STATUS_LIGHT_STATE_UNLOCKED:
        set(out, LEVEL_WHITE_STEADY, LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_LOCKED:
        set(out, breathe(now_ms, LEVEL_WHITE_BREATHE), LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_IDLE:
    default:
        set(out, LEVEL_OFF, LEVEL_RED_STEADY);
        break;
    }
}

/* Normal brightness, nothing changing over time. */
static void levels_steady(enum status_light_state state, struct status_light_levels *out)
{
    switch (state) {
    case STATUS_LIGHT_STATE_ERROR:
        set(out, LEVEL_OFF, LEVEL_RED_BRIGHT);
        break;
    case STATUS_LIGHT_STATE_FORGET:
        set(out, LEVEL_WHITE_FORGET, LEVEL_RED_PAIRING);
        break;
    case STATUS_LIGHT_STATE_TOUCH:
        set(out, LEVEL_WHITE_BRIGHT, LEVEL_RED_BRIGHT);
        break;
    case STATUS_LIGHT_STATE_PHONE_TOUCH:
        set(out, LEVEL_WHITE_PHONE, LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_ERASE_TOUCH:
        set(out, LEVEL_WHITE_PHONE, LEVEL_RED_BRIGHT);
        break;
    case STATUS_LIGHT_STATE_PAIRING:
        set(out, LEVEL_OFF, LEVEL_RED_PAIRING);
        break;
    case STATUS_LIGHT_STATE_UNLOCKED:
        set(out, LEVEL_WHITE_STEADY, LEVEL_OFF);
        break;
    case STATUS_LIGHT_STATE_LOCKED:
        set(out, LEVEL_WHITE_STEADY, LEVEL_RED_STEADY);
        break;
    case STATUS_LIGHT_STATE_IDLE:
    default:
        set(out, LEVEL_OFF, LEVEL_RED_STEADY);
        break;
    }
}

/* States that ask something of the person, or report a failure. The other
 * three only describe the connection and are what quiet mode leaves out. */
static bool needs_the_person(enum status_light_state state)
{
    return state == STATUS_LIGHT_STATE_ERROR || state == STATUS_LIGHT_STATE_FORGET ||
           state == STATUS_LIGHT_STATE_TOUCH || state == STATUS_LIGHT_STATE_PHONE_TOUCH ||
           state == STATUS_LIGHT_STATE_ERASE_TOUCH || state == STATUS_LIGHT_STATE_PAIRING;
}

void status_light_levels(const struct status_light_inputs *in,
                         const struct status_light_settings *settings,
                         int64_t now_ms, struct status_light_levels *out)
{
    struct status_light_settings use = *settings;
    enum status_light_state state = status_light_state_of(in);

    /* Each field on its own: an undefined motion value must not turn a dark
     * stick back on by discarding the mode along with it. */
    if (use.mode >= STATUS_LIGHT_MODE_COUNT) {
        use.mode = STATUS_LIGHT_MODE_NORMAL;
    }
    if (use.motion >= STATUS_LIGHT_MOTION_COUNT) {
        use.motion = STATUS_LIGHT_MOTION_ON;
    }

    /* Forgetting every phone is the one moment that removes trust, and the
     * person is holding the button, so its signal shows even in dark mode:
     * letting go must never forget the phones without a warning first. */
    if ((use.mode == STATUS_LIGHT_MODE_DARK && state != STATUS_LIGHT_STATE_FORGET) ||
        (use.mode == STATUS_LIGHT_MODE_QUIET && !needs_the_person(state))) {
        set(out, LEVEL_OFF, LEVEL_OFF);
        return;
    }

    if (use.motion == STATUS_LIGHT_MOTION_REDUCED) {
        levels_steady(state, out);
    } else {
        levels_moving(state, now_ms, out);
    }

    if (use.mode == STATUS_LIGHT_MODE_DIM) {
        out->white = (uint16_t)(out->white / DIM_DIVISOR);
        out->red = (uint16_t)(out->red / DIM_DIVISOR);
    }
}

bool status_light_boot_blinks_allowed(const struct status_light_settings *s)
{
    return s->mode == STATUS_LIGHT_MODE_NORMAL && s->motion == STATUS_LIGHT_MOTION_ON;
}

bool status_light_any_light_allowed(const struct status_light_settings *s)
{
    return s->mode != STATUS_LIGHT_MODE_DARK;
}

/* ---- Stored form ------------------------------------------------------- */

#define STORED_MODE          0
#define STORED_FLAGS         1
#define STORED_FLAG_REDUCED  0x01U

void status_light_settings_from_stored(const uint8_t stored[STATUS_LIGHT_STORED_LEN],
                                       struct status_light_settings *out)
{
    status_light_settings_default(out);
    if (stored[STORED_MODE] < STATUS_LIGHT_MODE_COUNT) {
        out->mode = stored[STORED_MODE];
    }
    if ((stored[STORED_FLAGS] & STORED_FLAG_REDUCED) != 0U) {
        out->motion = STATUS_LIGHT_MOTION_REDUCED;
    }
}

bool status_light_settings_to_stored(const struct status_light_settings *in,
                                     uint8_t stored[STATUS_LIGHT_STORED_LEN])
{
    if (!status_light_settings_valid(in)) {
        return false;
    }
    stored[STORED_MODE] = in->mode;
    if (in->motion == STATUS_LIGHT_MOTION_REDUCED) {
        stored[STORED_FLAGS] = (uint8_t)(stored[STORED_FLAGS] | STORED_FLAG_REDUCED);
    } else {
        stored[STORED_FLAGS] = (uint8_t)(stored[STORED_FLAGS] & (uint8_t)~STORED_FLAG_REDUCED);
    }
    return true;
}

/* ---- Bluetooth commands ------------------------------------------------ */

#define FRAME_HEADER_LEN 2

enum status_light_request status_light_parse_request(const uint8_t *frame, size_t frame_len,
                                                     struct status_light_settings *wanted)
{
    if (frame == NULL || frame_len < FRAME_HEADER_LEN ||
        (size_t)frame[1] != frame_len - FRAME_HEADER_LEN) {
        return STATUS_LIGHT_REQUEST_BAD;
    }
    if (frame[0] == STATUS_LIGHT_CMD_GET && frame_len == FRAME_HEADER_LEN) {
        return STATUS_LIGHT_REQUEST_GET;
    }
    if (frame[0] == STATUS_LIGHT_CMD_SET &&
        frame_len == FRAME_HEADER_LEN + STATUS_LIGHT_SET_PAYLOAD_LEN) {
        struct status_light_settings s = { .mode = frame[2], .motion = frame[3] };

        if (status_light_settings_valid(&s)) {
            *wanted = s;
            return STATUS_LIGHT_REQUEST_SET;
        }
    }
    return STATUS_LIGHT_REQUEST_BAD;
}

size_t status_light_build_state(uint8_t *out, enum status_light_wire_status status,
                                const struct status_light_settings *in_force)
{
    out[0] = STATUS_LIGHT_CMD_STATE;
    out[1] = STATUS_LIGHT_STATE_FRAME_LEN - FRAME_HEADER_LEN;
    out[2] = (uint8_t)status;
    out[3] = in_force->mode;
    out[4] = in_force->motion;
    return STATUS_LIGHT_STATE_FRAME_LEN;
}

/* ---- Names ------------------------------------------------------------- */

static const char *const mode_names[STATUS_LIGHT_MODE_COUNT] = {
    [STATUS_LIGHT_MODE_NORMAL] = "normal",
    [STATUS_LIGHT_MODE_DIM] = "dim",
    [STATUS_LIGHT_MODE_QUIET] = "quiet",
    [STATUS_LIGHT_MODE_DARK] = "dark",
};

static const char *const motion_names[STATUS_LIGHT_MOTION_COUNT] = {
    [STATUS_LIGHT_MOTION_ON] = "on",
    [STATUS_LIGHT_MOTION_REDUCED] = "reduced",
};

const char *status_light_mode_name(uint8_t mode)
{
    return mode < STATUS_LIGHT_MODE_COUNT ? mode_names[mode] : "?";
}

const char *status_light_motion_name(uint8_t motion)
{
    return motion < STATUS_LIGHT_MOTION_COUNT ? motion_names[motion] : "?";
}

static bool name_is(const char *name, size_t len, const char *candidate)
{
    size_t i = 0;

    while (i < len && candidate[i] != '\0' && name[i] == candidate[i]) {
        i++;
    }
    return i == len && candidate[i] == '\0';
}

bool status_light_mode_from_name(const char *name, size_t len, uint8_t *mode)
{
    for (uint8_t i = 0; i < STATUS_LIGHT_MODE_COUNT; i++) {
        if (name_is(name, len, mode_names[i])) {
            *mode = i;
            return true;
        }
    }
    return false;
}

bool status_light_motion_from_name(const char *name, size_t len, uint8_t *motion)
{
    for (uint8_t i = 0; i < STATUS_LIGHT_MOTION_COUNT; i++) {
        if (name_is(name, len, motion_names[i])) {
            *motion = i;
            return true;
        }
    }
    return false;
}
