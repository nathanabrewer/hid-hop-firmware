/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP status light: one appearance per state, adjustable by the person
 * who owns the stick (brightness mode and reduced motion). What is shown is
 * decided in status_light_logic.c; docs/STATUS-LIGHT.md has the tables.
 */
#ifndef STATUS_LIGHT_H
#define STATUS_LIGHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "status_light_logic.h"

/* Read the stored settings. Needs config_init() to have run; does not need
 * the outputs, so start-up can ask about its own blinks before
 * status_light_init(). Until this is called the defaults are in force. */
void status_light_load_settings(void);

/* Prepare the outputs. Returns false if the PWM device is not ready. */
bool status_light_init(void);

/* Show the given state. Call regularly (every 50 ms or faster): animated
 * patterns advance from the system uptime, steady ones are simply held. */
void status_light_update(const struct status_light_inputs *in);

/* Show the error appearance immediately (usable before the main loop). */
void status_light_error(void);

/* The settings now in force. */
void status_light_get_settings(struct status_light_settings *out);

/* Store new settings and put them in force. They take effect only if they
 * were stored, so what the stick shows never differs from what it will show
 * after the next power-up. Returns the status for the answer frame. */
enum status_light_wire_status status_light_set_settings(const struct status_light_settings *wanted);

/* Handle a CMD_LIGHT_GET or CMD_LIGHT_SET frame and build the answer, which
 * always reports the settings in force afterwards. response must hold
 * STATUS_LIGHT_STATE_FRAME_LEN bytes. Returns the answer's length. */
size_t status_light_handle_command(const uint8_t *frame, size_t frame_len, uint8_t *response);

/* Start-up progress blinks are shown only with normal brightness and motion. */
bool status_light_boot_blinks(void);

/* False in dark mode: no part of the application may light an LED. */
bool status_light_any_light(void);

#endif /* STATUS_LIGHT_H */
