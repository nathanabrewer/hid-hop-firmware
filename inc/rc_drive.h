/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * RC drive: joystick vectors to the two PWM outputs (XIAO), with drive-mode
 * mixing and channel inversion. Local only: the phone reaches it over the
 * Bluetooth GATT link, and a bench build with mesh reaches it over the mesh.
 * The modes and flags are the MESH_RC_* values in mesh_hid.h, which the
 * phone protocol shares.
 */
#ifndef RC_DRIVE_H
#define RC_DRIVE_H

#include <stdint.h>

/* Drive mode: MESH_RC_MODE_NORMAL or MESH_RC_MODE_SKID_STEER. */
void rc_drive_set_mode(uint8_t mode);
uint8_t rc_drive_get_mode(void);

/* Channel inversion and swap: MESH_RC_INVERT_* / MESH_RC_SWAP_CHANNELS. */
void rc_drive_set_invert(uint8_t invert);
uint8_t rc_drive_get_invert(void);

/* Mix x and y (-1000..+1000) for the current mode and set both outputs. */
void rc_drive_apply_vector(int16_t x, int16_t y);

#endif /* RC_DRIVE_H */
