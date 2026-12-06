/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP status light: what to show, with no hardware dependency.
 *
 * Everything here is plain C so that it builds and is tested on the host
 * (scripts/check_status_light.sh). The device side (status_light.c) only
 * reads the clock, drives the two PWM outputs and stores the settings.
 *
 * Appearance tables, the Bluetooth commands and the limits of the feature
 * are in docs/STATUS-LIGHT.md.
 */
#ifndef STATUS_LIGHT_LOGIC_H
#define STATUS_LIGHT_LOGIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* What the device is doing. Several can be true at once; the state shown is
 * the first that applies, in the order status_light_state_of() checks them:
 * error, forget, touch, erase, phone touch, pairing, unlocked, locked, idle. */
struct status_light_inputs {
    bool error;            /* start-up failed */
    bool touch_wanted;     /* a security-key request from a computer waits for a press */
    bool pairing_open;     /* a new phone may pair */
    bool phone_connected;  /* a phone holds a Bluetooth connection */
    bool phone_unlocked;   /* that phone has an authenticated session */
    bool phone_touch_wanted; /* the phone's own request (a PIN set or change, a key
                              * slot change) waits for a press */
    bool erase_touch_wanted; /* the phone's key slot erase waits for its hold */
    bool forget_armed;     /* the button has been held long enough that
                              letting go forgets every phone */
};

/* The one state shown. The first six are in priority order, as the stored
 * form's per-state bytes are. The three added later take the values after
 * them, so those values and the stored bytes stay where they were; they are
 * shown in this order (status_light_state_of): FORGET second, after ERROR;
 * the erase wait and then the phone's wait after TOUCH, before PAIRING. */
enum status_light_state {
    STATUS_LIGHT_STATE_ERROR = 0,
    STATUS_LIGHT_STATE_TOUCH,
    STATUS_LIGHT_STATE_PAIRING,
    STATUS_LIGHT_STATE_UNLOCKED,   /* phone connected and unlocked */
    STATUS_LIGHT_STATE_LOCKED,     /* phone connected, not yet unlocked */
    STATUS_LIGHT_STATE_IDLE,       /* no phone connected */
    STATUS_LIGHT_STATE_PHONE_TOUCH, /* only the phone's request waits for a press */
    STATUS_LIGHT_STATE_ERASE_TOUCH, /* only the phone's erase waits, for a long hold */
    STATUS_LIGHT_STATE_FORGET,     /* let go now to forget every phone */
    STATUS_LIGHT_STATE_COUNT
};

/* How much light. The values are the stored and transmitted encoding. */
enum status_light_mode {
    STATUS_LIGHT_MODE_NORMAL = 0,  /* the appearance the board shipped with */
    STATUS_LIGHT_MODE_DIM    = 1,  /* same patterns, half the level */
    STATUS_LIGHT_MODE_QUIET  = 2,  /* lit only when the person is needed */
    STATUS_LIGHT_MODE_DARK   = 3,  /* never lit */
    STATUS_LIGHT_MODE_COUNT
};

/* Whether patterns may change over time. Stored and transmitted encoding. */
enum status_light_motion {
    STATUS_LIGHT_MOTION_ON      = 0,  /* blinking, breathing, alternating */
    STATUS_LIGHT_MOTION_REDUCED = 1,  /* every state is a steady light */
    STATUS_LIGHT_MOTION_COUNT
};

struct status_light_settings {
    uint8_t mode;    /* enum status_light_mode */
    uint8_t motion;  /* enum status_light_motion */
};

/* Brightness of each LED in parts per thousand of full drive, before the
 * perceptual correction the driver applies. */
struct status_light_levels {
    uint16_t white;
    uint16_t red;
};

/* The settings of a device that has never been configured. */
void status_light_settings_default(struct status_light_settings *out);

/* True if both fields hold a defined value. */
bool status_light_settings_valid(const struct status_light_settings *s);

enum status_light_state status_light_state_of(const struct status_light_inputs *in);

/*
 * The two LED levels for the given inputs and settings at time now_ms
 * (milliseconds since start, not negative). With motion reduced the result
 * does not depend on now_ms. A field holding an undefined value is treated
 * as that field's default; the other field still applies, so dark stays
 * dark whatever the motion byte holds.
 */
void status_light_levels(const struct status_light_inputs *in,
                         const struct status_light_settings *settings,
                         int64_t now_ms, struct status_light_levels *out);

/*
 * Start-up shows progress by blinking at full drive before the status light
 * takes over (see main.c). Those blinks can be neither dimmed nor made
 * steady, so they are shown only with the settings they are consistent
 * with: normal brightness and motion on.
 */
bool status_light_boot_blinks_allowed(const struct status_light_settings *s);

/* Whether the application may light anything at all. */
bool status_light_any_light_allowed(const struct status_light_settings *s);

/* ---- Stored form -------------------------------------------------------
 *
 * Eight bytes of the configuration record:
 *
 *   [0]     mode (enum status_light_mode)
 *   [1]     flags: bit0 = motion reduced; bits 1-7 not yet assigned
 *   [2..7]  one byte for each of the first six states (ERROR to IDLE,
 *           values 0-5 of enum status_light_state), set aside for a
 *           per-state appearance (pattern, colour); 0 = the built-in
 *           appearance of the mode. The phone's wait, the erase wait and
 *           FORGET have no byte: they keep their built-in appearances.
 *
 * All zero is "normal, motion on, built-in appearances", which is what a
 * record written before this feature holds in these bytes, so such a record
 * needs no conversion. Bits and bytes this firmware does not interpret are
 * kept as found when the settings are rewritten, so a later firmware can
 * give them meaning without changing the record's layout, and they survive
 * a spell on an earlier firmware.
 */
#define STATUS_LIGHT_STORED_LEN 8

/* Reads the stored form. A mode this firmware does not know reads as normal. */
void status_light_settings_from_stored(const uint8_t stored[STATUS_LIGHT_STORED_LEN],
                                       struct status_light_settings *out);

/* Writes valid settings into the stored form, keeping the parts described
 * above. Returns false, leaving stored[] alone, if the settings are not valid. */
bool status_light_settings_to_stored(const struct status_light_settings *in,
                                     uint8_t stored[STATUS_LIGHT_STORED_LEN]);

/* ---- Bluetooth commands ------------------------------------------------ */

#define STATUS_LIGHT_CMD_GET    0xEE  /* request: no payload */
#define STATUS_LIGHT_CMD_SET    0xEF  /* request: mode u8, motion u8 */
#define STATUS_LIGHT_CMD_STATE  0xF0  /* answer: status u8, mode u8, motion u8 */

#define STATUS_LIGHT_SET_PAYLOAD_LEN   2
#define STATUS_LIGHT_STATE_FRAME_LEN   5  /* type, length, three payload bytes */

enum status_light_wire_status {
    STATUS_LIGHT_WIRE_OK          = 0x00,
    STATUS_LIGHT_WIRE_NOT_SAVED   = 0x05,  /* storage failed; nothing changed */
    STATUS_LIGHT_WIRE_BAD_REQUEST = 0x06,  /* length or value; nothing changed */
};

enum status_light_request {
    STATUS_LIGHT_REQUEST_GET,
    STATUS_LIGHT_REQUEST_SET,
    STATUS_LIGHT_REQUEST_BAD,
};

/*
 * Classifies a whole command frame (type, length, payload) whose type is
 * one of the two request types. The frame must be exactly as long as its
 * request, with the header's length equal to the bytes that follow, and a
 * set request must carry defined values; anything else is BAD. For SET the
 * requested settings are written to *wanted.
 */
enum status_light_request status_light_parse_request(const uint8_t *frame, size_t frame_len,
                                                     struct status_light_settings *wanted);

/* Builds the answer frame; out must hold STATUS_LIGHT_STATE_FRAME_LEN bytes.
 * Returns the frame length. */
size_t status_light_build_state(uint8_t *out, enum status_light_wire_status status,
                                const struct status_light_settings *in_force);

/* ---- Names (serial console) -------------------------------------------- */

const char *status_light_mode_name(uint8_t mode);      /* "?" if undefined */
const char *status_light_motion_name(uint8_t motion);  /* "?" if undefined */

/* Exact match of name[0..len) against the names above. */
bool status_light_mode_from_name(const char *name, size_t len, uint8_t *mode);
bool status_light_motion_from_name(const char *name, size_t len, uint8_t *motion);

#endif /* STATUS_LIGHT_LOGIC_H */
