/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * RC drive: joystick vectors to the two PWM outputs (see inc/rc_drive.h).
 * Moved out of the mesh module so that it works in builds without mesh.
 */
#include "rc_drive.h"
#include "mesh_hid.h"
#include "gpio_control.h"

#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(rc_drive, LOG_LEVEL_INF);

static uint8_t rc_drive_mode = MESH_RC_MODE_SKID_STEER;  /* Default: skid steer */
static uint8_t rc_invert_flags = 0;                       /* No inversion by default */

/* ========== RC PWM CONTROL ========== */

/**
 * Convert joystick value (-1000 to +1000) to PWM microseconds (1000-2000)
 */
static inline uint16_t rc_value_to_pwm(int16_t value)
{
    /* Clamp input */
    if (value < MESH_RC_VECTOR_MIN) value = MESH_RC_VECTOR_MIN;
    if (value > MESH_RC_VECTOR_MAX) value = MESH_RC_VECTOR_MAX;

    /* Convert: -1000 -> 1000us, 0 -> 1500us, +1000 -> 2000us */
    return (uint16_t)(1500 + (value / 2));
}

/**
 * Apply drive mode mixing and inversion, then set PWM outputs
 */
void rc_drive_apply_vector(int16_t x, int16_t y)
{
    int16_t ch0_value, ch1_value;

    if (rc_drive_mode == MESH_RC_MODE_SKID_STEER) {
        /* Skid steer: left = Y + X, right = Y - X */
        ch0_value = y + x;  /* Left motor */
        ch1_value = y - x;  /* Right motor */

        /* Clamp to valid range */
        if (ch0_value < MESH_RC_VECTOR_MIN) ch0_value = MESH_RC_VECTOR_MIN;
        if (ch0_value > MESH_RC_VECTOR_MAX) ch0_value = MESH_RC_VECTOR_MAX;
        if (ch1_value < MESH_RC_VECTOR_MIN) ch1_value = MESH_RC_VECTOR_MIN;
        if (ch1_value > MESH_RC_VECTOR_MAX) ch1_value = MESH_RC_VECTOR_MAX;
    } else {
        /* Normal mode: CH0 = X (steering), CH1 = Y (throttle) */
        ch0_value = x;
        ch1_value = y;
    }

    /* Apply channel inversion */
    if (rc_invert_flags & MESH_RC_INVERT_CH0) {
        ch0_value = -ch0_value;
    }
    if (rc_invert_flags & MESH_RC_INVERT_CH1) {
        ch1_value = -ch1_value;
    }

    /* Swap channels if requested */
    if (rc_invert_flags & MESH_RC_SWAP_CHANNELS) {
        int16_t tmp = ch0_value;
        ch0_value = ch1_value;
        ch1_value = tmp;
    }

    /* Convert to PWM and set outputs */
    uint16_t pwm0 = rc_value_to_pwm(ch0_value);
    uint16_t pwm1 = rc_value_to_pwm(ch1_value);

    gpio_rc_set(0, pwm0);
    gpio_rc_set(1, pwm1);

    LOG_DBG("RC vector x=%d y=%d -> ch0=%d ch1=%d (pwm %d, %d us)",
            x, y, ch0_value, ch1_value, pwm0, pwm1);
}

/* ========== RC CONFIG ========== */

void rc_drive_set_mode(uint8_t mode)
{
    if (mode <= MESH_RC_MODE_SKID_STEER) {
        rc_drive_mode = mode;
        LOG_INF("RC mode set to %s",
                mode == MESH_RC_MODE_SKID_STEER ? "skid_steer" : "normal");
    }
}

uint8_t rc_drive_get_mode(void)
{
    return rc_drive_mode;
}

void rc_drive_set_invert(uint8_t invert)
{
    rc_invert_flags = invert;
    LOG_INF("RC invert flags set to 0x%02x", invert);
}

uint8_t rc_drive_get_invert(void)
{
    return rc_invert_flags;
}
