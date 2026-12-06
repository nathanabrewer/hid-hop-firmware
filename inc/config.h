/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP - Configuration Storage
 *
 * Persistent storage for device name, PIN, and other settings.
 */

#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include <stdbool.h>
#include "protocol.h"

/**
 * Initialize configuration module
 * Loads settings from persistent storage
 * @return true on success
 */
bool config_init(void);

/**
 * Get device name
 * @param name Buffer to store name (must be at least MAX_DEVICE_NAME_LENGTH + 1)
 * @return Length of name, or 0 if using default
 */
uint8_t config_get_name(char *name);

/**
 * Set device name
 * @param name New device name
 * @param length Length of name
 * @return true on success
 */
bool config_set_name(const char *name, uint8_t length);

/**
 * Check if PIN is enabled
 * @return true if PIN protection is active
 */
bool config_pin_enabled(void);

/**
 * Get current PIN (for key derivation)
 * @param pin Buffer to store PIN (must be at least MAX_PIN_LENGTH + 1)
 * @return Length of PIN, or 0 if not set
 */
uint8_t config_get_pin(char *pin);

/**
 * Set PIN
 * @param pin PIN digits (ASCII)
 * @param length PIN length
 * @return true on success
 */
bool config_set_pin(const char *pin, uint8_t length);

/**
 * Clear PIN (disable PIN protection)
 * @return true on success
 */
bool config_clear_pin(void);

/**
 * True while the access PIN is the factory value, or disabled or empty: a
 * value every stick shares. Safe to call from any thread.
 */
bool config_pin_is_factory(void);

/**
 * Verify PIN
 * @param pin PIN to verify
 * @param length PIN length
 * @param attempts_left Output: remaining attempts before lockout
 * @return true if PIN matches
 */
bool config_verify_pin(const char *pin, uint8_t length, uint8_t *attempts_left);

/**
 * Reset failed attempt counter (called after successful PIN entry)
 */
void config_reset_attempts(void);

/**
 * Check if device is locked out due to too many failed attempts
 * @return true if locked out
 */
bool config_is_locked_out(void);

/**
 * Reset all configuration to defaults
 */
void config_reset_defaults(void);

/**
 * Get mouse-to-RC routing enabled state
 * @return true if mouse commands should route to RC PWM outputs
 */
bool config_get_mouse_to_rc(void);

/**
 * Set mouse-to-RC routing enabled state
 * @param enabled true to enable, false to disable
 * @return true on success
 */
bool config_set_mouse_to_rc(bool enabled);

/**
 * Get the persisted default host OS for Unicode injection.
 * Used when CMD_KEYBOARD_UNICODE is sent with os_mode = HOST_OS_DEFAULT (0xFF).
 * @return host_os_t value (defaults to HOST_OS_LINUX_IBUS)
 */
uint8_t config_get_default_host_os(void);

/**
 * Set the persisted default host OS for Unicode injection.
 * @param os_mode host_os_t (LINUX_IBUS / MACOS_HEX / WINDOWS_HEX)
 * @return true on success
 */
bool config_set_default_host_os(uint8_t os_mode);

/*
 * Status light settings, as the bytes kept in the configuration record
 * (layout: status_light_logic.h). The record is common to every board, so
 * these bytes are carried by all of them; only a board with the adjustable
 * light gives them a meaning. All zero is the default.
 */
#define CONFIG_LIGHT_SETTINGS_LEN 8

void config_get_light_settings(uint8_t out[CONFIG_LIGHT_SETTINGS_LEN]);

/**
 * Store the status light bytes.
 * @return true if they were written; on failure the previous bytes stay.
 */
bool config_set_light_settings(const uint8_t in[CONFIG_LIGHT_SETTINGS_LEN]);

/**
 * Unit number assigned when the board was programmed, or 0 if the board has
 * none (boards other than Stick A, or a Stick A not yet numbered).
 */
uint32_t config_unit_number(void);

#endif /* CONFIG_H */
