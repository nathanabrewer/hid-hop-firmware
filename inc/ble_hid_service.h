/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP - BLE GATT Service
 */

#ifndef BLE_HID_SERVICE_H
#define BLE_HID_SERVICE_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Custom service UUID: f8b34000-XXXX-XXXX-XXXX-XXXXXXXXXXXX */
#define BLE_HID_SERVICE_UUID \
    BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0xf8b34000, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00))

/* Command characteristic - write to send commands */
#define BLE_HID_CMD_CHAR_UUID \
    BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0xf8b34001, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00))

/* Response characteristic - notify for responses */
#define BLE_HID_RESP_CHAR_UUID \
    BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0xf8b34002, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00))

/* Keyboard LED state characteristic - read/notify for NumLock/CapsLock/ScrollLock */
#define BLE_HID_KBD_LEDS_CHAR_UUID \
    BT_UUID_DECLARE_128(BT_UUID_128_ENCODE(0xf8b34003, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00))

/**
 * Callback type for received commands
 * @param data Command data
 * @param length Data length
 */
struct bt_conn;

typedef void (*ble_hid_cmd_callback_t)(const uint8_t *data, size_t length);

/**
 * Initialize BLE subsystem and start advertising
 * @param cmd_callback Callback for received commands
 * @return true on success
 */
bool ble_hid_service_init(ble_hid_cmd_callback_t cmd_callback);

/**
 * Send response/notification to connected device
 * @param data Response data
 * @param length Data length
 * @return true on success
 */
bool ble_hid_service_send_response(const uint8_t *data, size_t length);

/**
 * Check if a device is connected
 * @return true if connected
 */
bool ble_hid_service_is_connected(void);

/* Notify one specific connection on the response characteristic, if it
 * subscribed. The _retry form waits out a full TX queue (not from BT
 * callbacks). */
struct bt_conn;
bool ble_hid_service_notify_to(struct bt_conn *conn, const uint8_t *data, size_t length);
bool ble_hid_service_notify_to_retry(struct bt_conn *conn, const uint8_t *data, size_t length);

/* Connection whose command is being handled right now (NULL otherwise). */
struct bt_conn *ble_hid_service_command_conn(void);

/* Allow one new bond for 30 s (button hold). The passkey is typed on the
 * USB host; the phone enters it. */
void ble_hid_service_open_pairing_window(void);
bool ble_hid_service_pairing_window_open(void);

/* Delete every bond and drop every link: for a lost phone or a full bond
 * table. Called only from a deliberate physical action (a long button
 * hold); never from a command. */
void ble_hid_service_forget_all_phones(void);

/* How many times every phone has been forgotten on this stick (stored). */
uint32_t ble_hid_service_phones_forgotten(void);

/* State of the one-time wipe of bonds stored by earlier firmware:
 * "done", "unfinished" (repeated at every start until it can be recorded)
 * or "not_begun" (the store refused to record its start; old bonds kept). */
const char *ble_hid_service_bond_wipe_state(void);

/**
 * Get connection RSSI (signal strength)
 * @return RSSI value or 0 if not connected
 */
int8_t ble_hid_service_get_rssi(void);

/**
 * Disconnect from current device
 */
void ble_hid_service_disconnect(void);

/**
 * Update the BLE device name
 * Note: Takes effect on next advertising cycle (after disconnect)
 * @param name New device name (max 20 chars)
 * @return true on success
 */
bool ble_hid_service_set_name(const char *name);

/**
 * Send a JSONL message to every authenticated phone that subscribed
 * Used for routing serial messages to BLE
 * @param json_line The JSON line to send (null-terminated)
 * @param len Length of the JSON string
 * @return true on success
 */
bool ble_hid_service_send_jsonl(const char *json_line, size_t len);

/**
 * Check and notify keyboard LED state changes
 * Call this periodically from main loop to send notifications on state change.
 * Sends notification when NumLock, CapsLock, or ScrollLock state changes.
 * @return true if a notification was sent
 */
bool ble_hid_service_check_kbd_leds(void);

#endif /* BLE_HID_SERVICE_H */
