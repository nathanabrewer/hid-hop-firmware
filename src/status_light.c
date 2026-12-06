/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP status light: the device side.
 *
 * What to show for a state, a setting and a moment is decided by
 * status_light_logic.c, which has no hardware dependency and is tested on
 * the host. This file reads the clock, drives the two PWM outputs, and keeps
 * the settings: in force in memory, stored in the configuration record.
 */

#include <zephyr/kernel.h>
#include <zephyr/drivers/pwm.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>

#include "status_light.h"
#include "config.h"
#include "gpio_control.h"
#include "protocol.h"

LOG_MODULE_REGISTER(status_light, LOG_LEVEL_INF);

BUILD_ASSERT(STATUS_LIGHT_STORED_LEN == CONFIG_LIGHT_SETTINGS_LEN,
             "the configuration record must hold the stored light settings");
BUILD_ASSERT(STATUS_LIGHT_CMD_GET == CMD_LIGHT_GET && STATUS_LIGHT_CMD_SET == CMD_LIGHT_SET &&
             STATUS_LIGHT_CMD_STATE == CMD_LIGHT_STATE,
             "command numbers must match protocol.h");

static const struct pwm_dt_spec white = PWM_DT_SPEC_GET(DT_NODELABEL(pwm_led_white));
static const struct pwm_dt_spec red = PWM_DT_SPEC_GET(DT_NODELABEL(pwm_led_red));

/* The settings in force, mode in the low byte and motion in the next. They
 * are read every pass of the main loop and written from the Bluetooth and
 * serial threads; one atomic word keeps the pair consistent without a lock.
 * Zero is the defaults, so they apply before anything is loaded. */
static atomic_t in_force;

static void in_force_set(const struct status_light_settings *s)
{
    atomic_set(&in_force, (atomic_val_t)(s->mode | ((uint32_t)s->motion << 8)));
}

void status_light_get_settings(struct status_light_settings *out)
{
    uint32_t v = (uint32_t)atomic_get(&in_force);

    out->mode = (uint8_t)(v & 0xFFU);
    out->motion = (uint8_t)((v >> 8) & 0xFFU);
}

void status_light_load_settings(void)
{
    uint8_t stored[STATUS_LIGHT_STORED_LEN];
    struct status_light_settings s;

    config_get_light_settings(stored);
    status_light_settings_from_stored(stored, &s);
    in_force_set(&s);
    LOG_INF("status light: mode %s, motion %s",
            status_light_mode_name(s.mode), status_light_motion_name(s.motion));
}

static bool ready;
static uint16_t shown_white = UINT16_MAX;
static uint16_t shown_red = UINT16_MAX;

static void drive(const struct pwm_dt_spec *led, uint16_t *shown, uint16_t level)
{
    if (!ready || *shown == level) {
        return;
    }
    /* Eye response is far from linear: square the level so low settings
     * are usefully dim instead of looking nearly as bright as full. */
    uint32_t pulse = (uint32_t)(((uint64_t)led->period * level * level) / 1000000U);

    if (level != 0U && pulse == 0U) {
        pulse = 1U;
    }
    if (pwm_set_pulse_dt(led, pulse) == 0) {
        *shown = level;
    }
}

static void show(uint16_t white_level, uint16_t red_level)
{
    drive(&white, &shown_white, white_level);
    drive(&red, &shown_red, red_level);
}

bool status_light_init(void)
{
    if (!pwm_is_ready_dt(&white) || !pwm_is_ready_dt(&red)) {
        LOG_ERR("status light: PWM not ready");
        return false;
    }
    ready = true;
    show(0U, 0U);
    return true;
}

static void show_inputs(const struct status_light_inputs *in)
{
    struct status_light_settings settings;
    struct status_light_levels levels;

    status_light_get_settings(&settings);
    status_light_levels(in, &settings, k_uptime_get(), &levels);
    show(levels.white, levels.red);
}

void status_light_error(void)
{
    const struct status_light_inputs in = { .error = true };

    show_inputs(&in);
}

void status_light_update(const struct status_light_inputs *in)
{
    show_inputs(in);
}

enum status_light_wire_status status_light_set_settings(const struct status_light_settings *wanted)
{
    uint8_t stored[STATUS_LIGHT_STORED_LEN];

    config_get_light_settings(stored);
    if (!status_light_settings_to_stored(wanted, stored)) {
        return STATUS_LIGHT_WIRE_BAD_REQUEST;
    }
    if (!config_set_light_settings(stored)) {
        return STATUS_LIGHT_WIRE_NOT_SAVED;
    }
    in_force_set(wanted);
    if (!status_light_any_light_allowed(wanted)) {
        /* The LEDs can also be switched as plain outputs by the GPIO
         * commands; anything left on that way goes out with the rest. */
        gpio_led_set_all(0);
    }
    LOG_INF("status light set: mode %s, motion %s",
            status_light_mode_name(wanted->mode), status_light_motion_name(wanted->motion));
    return STATUS_LIGHT_WIRE_OK;
}

size_t status_light_handle_command(const uint8_t *frame, size_t frame_len, uint8_t *response)
{
    struct status_light_settings settings;
    enum status_light_wire_status status = STATUS_LIGHT_WIRE_OK;

    switch (status_light_parse_request(frame, frame_len, &settings)) {
    case STATUS_LIGHT_REQUEST_GET:
        break;
    case STATUS_LIGHT_REQUEST_SET:
        status = status_light_set_settings(&settings);
        break;
    default:
        status = STATUS_LIGHT_WIRE_BAD_REQUEST;
        break;
    }
    /* Always what is in force now, whatever was asked for. */
    status_light_get_settings(&settings);
    return status_light_build_state(response, status, &settings);
}

bool status_light_boot_blinks(void)
{
    struct status_light_settings settings;

    status_light_get_settings(&settings);
    return status_light_boot_blinks_allowed(&settings);
}

bool status_light_any_light(void)
{
    struct status_light_settings settings;

    status_light_get_settings(&settings);
    return status_light_any_light_allowed(&settings);
}
