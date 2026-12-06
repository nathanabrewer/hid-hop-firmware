/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP - BLE GATT Service Implementation
 *
 * Implements a custom GATT service for receiving HID commands
 * from the iOS app and sending responses.
 */

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/settings/settings.h>
#include <errno.h>

#include "ble_hid_service.h"
#include "config.h"
#include "hid_keyboard.h"
#include "security.h"

LOG_MODULE_REGISTER(ble_hid_service, LOG_LEVEL_INF);

/* Buffer for dynamic device name */
static char device_name_buf[MAX_DEVICE_NAME_LENGTH + 1];

/* Service and characteristic UUIDs */
static struct bt_uuid_128 hid_service_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34000, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));

static struct bt_uuid_128 cmd_char_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34001, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));

static struct bt_uuid_128 resp_char_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34002, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));

/* Keyboard LED state characteristic - notifications for NumLock/CapsLock/ScrollLock */
static struct bt_uuid_128 kbd_leds_char_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34003, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));

/* State */
static ble_hid_cmd_callback_t cmd_callback = NULL;
static uint8_t last_kbd_led_state = 0xFF;  /* Invalid initial value to force first notification */
static bool initialized = false;

/*
 * Every connection the stack hands us is kept here with a reference held, so
 * a second phone connecting never overwrites (and leaks) the first one's
 * reference. A connection counts as a phone only once its link reaches
 * BT_SECURITY_L4 (LE Secure Connections with MITM protection, i.e. a bond
 * made with the passkey). Nothing on this device is readable or writable
 * without it, so a link that has not reached it in time is dropped: within
 * AUTH_DEADLINE_MS of connecting (a bonded phone encrypts within a second),
 * or, for the one connection pairing in an open window, when the window
 * closes. Two idle links can therefore not hold both connection slots.
 */
#define AUTH_DEADLINE_MS 10000

struct conn_slot {
    struct bt_conn *conn;          /* reference held while set */
    bool authenticated;            /* link reached BT_SECURITY_L4 */
    int64_t authenticated_at;      /* uptime when it did; picks the latest */
    struct k_work_delayable deadline;
};
static struct conn_slot conn_slots[CONFIG_BT_MAX_CONN];
/* Guards conn_slots: written on the Bluetooth thread, read from the main
 * loop, the serial thread and work items. */
static struct k_spinlock conn_slots_lock;

/*
 * NOTE: Advertising data is built dynamically in start_advertising_with_name()
 * to include the device name in BOTH ad data AND scan response.
 * This ensures iOS picks up the correct name (iOS caches BLE names aggressively).
 */

/* Forward declarations */
static int start_advertising_with_name(void);
static ssize_t cmd_write_handler(struct bt_conn *conn,
                                  const struct bt_gatt_attr *attr,
                                  const void *buf, uint16_t len,
                                  uint16_t offset, uint8_t flags);
static void resp_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value);
static void kbd_leds_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value);
static ssize_t kbd_leds_read_handler(struct bt_conn *conn,
                                      const struct bt_gatt_attr *attr,
                                      void *buf, uint16_t len, uint16_t offset);

static struct bt_conn *command_conn;
static void close_pairing_window(void);
static bool holds_pairing_claim(struct bt_conn *conn);
static void release_pairing_claim(struct bt_conn *conn);

struct bt_conn *ble_hid_service_command_conn(void)
{
    return command_conn;
}

/* A new reference to the most recently authenticated connection, or NULL.
 * The caller releases it with bt_conn_unref(). */
static struct bt_conn *latest_authenticated_conn_ref(void)
{
    struct bt_conn *conn = NULL;
    int64_t latest = -1;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn && conn_slots[i].authenticated &&
            conn_slots[i].authenticated_at > latest) {
            conn = conn_slots[i].conn;
            latest = conn_slots[i].authenticated_at;
        }
    }
    if (conn) {
        conn = bt_conn_ref(conn);
    }
    k_spin_unlock(&conn_slots_lock, key);
    return conn;
}

/* New references to every authenticated connection; returns how many. */
static size_t authenticated_conn_refs(struct bt_conn *out[CONFIG_BT_MAX_CONN])
{
    size_t n = 0;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn && conn_slots[i].authenticated) {
            out[n++] = bt_conn_ref(conn_slots[i].conn);
        }
    }
    k_spin_unlock(&conn_slots_lock, key);
    return n;
}

struct bond_lookup {
    const bt_addr_le_t *addr;
    bool found;
};

static void bond_lookup_cb(const struct bt_bond_info *info, void *user_data)
{
    struct bond_lookup *lookup = user_data;
    if (bt_addr_le_eq(&info->addr, lookup->addr)) {
        lookup->found = true;
    }
}

/* Whether the peer of conn is a stored bond. The host resolves a phone's
 * private address to its identity with the stored key, so this finds a
 * bonded phone whatever address it advertises from. */
static bool peer_is_bonded(struct bt_conn *conn)
{
    struct bond_lookup lookup = { .addr = bt_conn_get_dst(conn), .found = false };
    bt_foreach_bond(BT_ID_DEFAULT, bond_lookup_cb, &lookup);
    return lookup.found;
}

static void auth_deadline_expired(struct k_work *work)
{
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct conn_slot *slot = CONTAINER_OF(dwork, struct conn_slot, deadline);
    struct bt_conn *conn = NULL;

    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    if (slot->conn && !slot->authenticated) {
        conn = bt_conn_ref(slot->conn);
    }
    k_spin_unlock(&conn_slots_lock, key);

    if (conn) {
        if (bt_conn_get_security(conn) < BT_SECURITY_L4) {
            LOG_WRN("Link not authenticated after %d s: disconnecting",
                    AUTH_DEADLINE_MS / 1000);
            bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        }
        bt_conn_unref(conn);
    }
}

/* GATT Service Definition */
BT_GATT_SERVICE_DEFINE(hid_bridge_svc,
    /* Primary Service */
    BT_GATT_PRIMARY_SERVICE(&hid_service_uuid),

    /* Every attribute of this service needs an encrypted link from a bond
     * made with MITM protection (LE Secure Connections passkey).
     *
     * Command Characteristic - Write without response for low latency.
     * Commands can type on the host. */
    BT_GATT_CHARACTERISTIC(&cmd_char_uuid.uuid,
                           BT_GATT_CHRC_WRITE | BT_GATT_CHRC_WRITE_WITHOUT_RESP,
                           BT_GATT_PERM_WRITE_AUTHEN,
                           NULL, cmd_write_handler, NULL),

    /* Response Characteristic - Notify for async responses. It has no read
     * property; the read permission is what the stack checks before sending
     * a notification, so none goes to a link that is not authenticated. */
    BT_GATT_CHARACTERISTIC(&resp_char_uuid.uuid,
                           BT_GATT_CHRC_NOTIFY,
                           BT_GATT_PERM_READ_AUTHEN,
                           NULL, NULL, NULL),
    BT_GATT_CCC(resp_ccc_changed,
                BT_GATT_PERM_READ_AUTHEN | BT_GATT_PERM_WRITE_AUTHEN),

    /* Keyboard LED State Characteristic - Read + Notify for NumLock/CapsLock/ScrollLock */
    BT_GATT_CHARACTERISTIC(&kbd_leds_char_uuid.uuid,
                           BT_GATT_CHRC_READ | BT_GATT_CHRC_NOTIFY,
                           BT_GATT_PERM_READ_AUTHEN,
                           kbd_leds_read_handler, NULL, NULL),
    BT_GATT_CCC(kbd_leds_ccc_changed,
                BT_GATT_PERM_READ_AUTHEN | BT_GATT_PERM_WRITE_AUTHEN),
);

/**
 * Handle writes to command characteristic
 */
static ssize_t cmd_write_handler(struct bt_conn *conn,
                                  const struct bt_gatt_attr *attr,
                                  const void *buf, uint16_t len,
                                  uint16_t offset, uint8_t flags)
{
    ARG_UNUSED(attr);
    ARG_UNUSED(offset);
    ARG_UNUSED(flags);

    LOG_INF(">>> CMD RECEIVED: %u bytes", len);

    /* Log first few bytes for debugging */
    const uint8_t *data = (const uint8_t *)buf;
    if (len >= 2) {
        LOG_INF("    CMD type=0x%02X, len=%u", data[0], data[1]);
    }

    /* Defence in depth: the attribute permission already requires an
     * authenticated link; Secure Connections with MITM is level 4. */
    if (bt_conn_get_security(conn) < BT_SECURITY_L4) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    }

    if (cmd_callback != NULL) {
        /* Commands are handled synchronously; sessions are bound to the
         * connection that is writing (see security.c). */
        command_conn = conn;
        cmd_callback(buf, len);
        command_conn = NULL;
    } else {
        LOG_WRN("    No callback registered!");
    }

    return len;
}

/**
 * Handle CCC changes for response characteristic
 */
static void resp_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
    ARG_UNUSED(attr);

    /* The value is the combination over all connections; each send checks
     * its own connection's subscription. */
    LOG_INF("Response notifications %s",
            value == BT_GATT_CCC_NOTIFY ? "enabled" : "disabled");
}

/**
 * Handle reads of keyboard LED state characteristic
 */
static ssize_t kbd_leds_read_handler(struct bt_conn *conn,
                                      const struct bt_gatt_attr *attr,
                                      void *buf, uint16_t len, uint16_t offset)
{
    ARG_UNUSED(conn);
    ARG_UNUSED(attr);

    uint8_t led_state = hid_keyboard_get_led_state();
    return bt_gatt_attr_read(conn, attr, buf, len, offset, &led_state, sizeof(led_state));
}

/**
 * Handle CCC changes for keyboard LED state characteristic
 */
static void kbd_leds_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
    ARG_UNUSED(attr);

    LOG_INF("Keyboard LED notifications %s",
            value == BT_GATT_CCC_NOTIFY ? "enabled" : "disabled");

    /* Send the current state to the new subscriber on the next check (the
     * callback does not say which connection subscribed; every subscribed,
     * authenticated connection gets it). */
    if (value == BT_GATT_CCC_NOTIFY) {
        last_kbd_led_state = 0xFF;
    }
}

/**
 * Connection callback
 */
static void connected_cb(struct bt_conn *conn, uint8_t err)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));

    if (err) {
        LOG_ERR("Connection failed (err %u): %s", err, addr);
        return;
    }

    LOG_INF("Connected: %s", addr);

    struct conn_slot *slot = NULL;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn == NULL) {
            slot = &conn_slots[i];
            slot->conn = bt_conn_ref(conn);
            slot->authenticated = false;
            slot->authenticated_at = 0;
            break;
        }
    }
    k_spin_unlock(&conn_slots_lock, key);
    if (slot == NULL) {
        /* More links than CONFIG_BT_MAX_CONN cannot happen; refuse rather
         * than serve a link that is not tracked. */
        LOG_ERR("No slot for connection %s: disconnecting", addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
        return;
    }

#ifdef CONFIG_BT_MESH
    /* Bench builds with mesh: mesh proxy and provisioning links are not
     * encrypted at the link layer, so they are neither asked for security
     * nor dropped. This service's attributes still need an authenticated
     * bond. */
#else
    /* The deadline runs from the moment the link exists, whatever happens
     * below: no path leaves a link without one. */
    k_work_reschedule(&slot->deadline, K_MSEC(AUTH_DEADLINE_MS));

    /* Outside the pairing window a device that is not bonded has no next
     * step (pairing would be refused), so it is dropped at once instead of
     * holding one of the two connection slots. */
    if (!ble_hid_service_pairing_window_open() && !peer_is_bonded(conn)) {
        LOG_INF("Not a bonded phone and no pairing window: disconnecting %s", addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        return;
    }

    /* Ask for an authenticated link straight away: a bonded phone encrypts
     * with its bond, and a new phone in the window is asked to pair. */
    int sec_err = bt_conn_set_security(conn, BT_SECURITY_L4);
    if (sec_err) {
        LOG_WRN("Security request failed (%d): disconnecting %s", sec_err, addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        return;
    }
#endif

    /* Request higher connection parameters for better latency */
    struct bt_le_conn_param param = {
        .interval_min = 6,   /* 7.5ms */
        .interval_max = 12,  /* 15ms */
        .latency = 0,
        .timeout = 400,      /* 4s */
    };
    bt_conn_le_param_update(conn, &param);
}

/**
 * Disconnection callback
 */
static void adv_restart_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    start_advertising_with_name();
}
static K_WORK_DELAYABLE_DEFINE(adv_restart_work, adv_restart_fn);

static void disconnected_cb(struct bt_conn *conn, uint8_t reason)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
    LOG_INF("Disconnected: %s (reason %u)", addr, reason);

    struct bt_conn *released = NULL;
    struct conn_slot *slot = NULL;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn == conn) {
            slot = &conn_slots[i];
            released = slot->conn;
            slot->conn = NULL;
            slot->authenticated = false;
            break;
        }
    }
    k_spin_unlock(&conn_slots_lock, key);
    if (slot) {
        /* A deadline already running finds the slot empty. */
        (void)k_work_cancel_delayable(&slot->deadline);
    }

    /* A pairing cut off by the link dropping ends the window, as a failed
     * one does. */
    if (holds_pairing_claim(conn)) {
        release_pairing_claim(conn);
        close_pairing_window();
    }

    /* A session belongs to one connection; others leaving must not end it,
     * and it never outlives its own connection. */
    security_end_session_for(conn);

    if (released) {
        bt_conn_unref(released);
    }

    /* Restart advertising with the current name. Done from a work item a
     * moment later, not here: the stack is still unwinding this connection
     * and resuming its own advertiser when this callback runs. */
    k_work_reschedule(&adv_restart_work, K_MSEC(100));
}

/**
 * Security changed callback
 * SECURITY: Disconnect if encryption not established
 */
static void security_changed_cb(struct bt_conn *conn, bt_security_t level,
                                 enum bt_security_err err)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));

    if (err) {
        LOG_WRN("Security failed: %s (err %d) - disconnecting", addr, err);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        return;
    }

    LOG_INF("Security changed: %s level %u", addr, level);

    if (level < BT_SECURITY_L4) {
        /* Encrypted, but not with a bond made with MITM protection under
         * LE Secure Connections. Nothing here may be used over such a link. */
        LOG_WRN("Security level %u is below L4: disconnecting %s", level, addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        return;
    }

    struct conn_slot *slot = NULL;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn == conn) {
            slot = &conn_slots[i];
            slot->authenticated = true;
            slot->authenticated_at = k_uptime_get();
            break;
        }
    }
    k_spin_unlock(&conn_slots_lock, key);
    if (slot) {
        (void)k_work_cancel_delayable(&slot->deadline);
    }
}

/* Connection callbacks struct */
BT_CONN_CB_DEFINE(conn_callbacks) = {
    .connected = connected_cb,
    .disconnected = disconnected_cb,
    .security_changed = security_changed_cb,
};

/* Pairing window: new bonds are accepted only for PAIRING_WINDOW_MS after a
 * deliberate button hold. Bonded phones reconnect at any time.
 *
 * The window is claimed by one connection: the first whose pairing request
 * arrives while it is open. Every other connection's request is refused, so
 * one button hold gives at most one bond and only one passkey is typed on
 * the computer. The window closes when that pairing ends, whether it bonds,
 * fails or is cancelled (a new attempt needs a new button hold), and when it
 * expires; a pairing still running then is ended by dropping its link, since
 * the stack has no way to cancel a pairing whose passkey is being shown. A
 * pairing that completes without holding the claim is not kept.
 */
#define PAIRING_WINDOW_MS 30000
static struct k_spinlock pairing_lock;
static bool pairing_open;               /* guarded by pairing_lock */
static struct bt_conn *pairing_conn;    /* guarded; reference held while set */

static void pairing_window_expired(struct k_work *work)
{
    ARG_UNUSED(work);
    close_pairing_window();
}
static K_WORK_DELAYABLE_DEFINE(pairing_window_work, pairing_window_expired);

static void close_pairing_window(void)
{
    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    bool was_open = pairing_open;
    struct bt_conn *claimer = pairing_conn;
    pairing_open = false;
    pairing_conn = NULL;
    k_spin_unlock(&pairing_lock, key);

    (void)k_work_cancel_delayable(&pairing_window_work);
    if (was_open) {
        LOG_INF("Pairing window closed");
    }
    if (claimer) {
        /* Its pairing has not finished: end it. */
        LOG_WRN("Pairing still running when the window closed: disconnecting");
        bt_conn_disconnect(claimer, BT_HCI_ERR_AUTH_FAIL);
        bt_conn_unref(claimer);
    }
}

void ble_hid_service_open_pairing_window(void)
{
    /* Links that are not authenticated when the window opens were made
     * before anyone asked to pair; dropping them means a device has to
     * connect after the button hold to take the window. */
    struct bt_conn *stale[CONFIG_BT_MAX_CONN];
    size_t n = 0;
    k_spinlock_key_t slots_key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn && !conn_slots[i].authenticated) {
            stale[n++] = bt_conn_ref(conn_slots[i].conn);
        }
    }
    k_spin_unlock(&conn_slots_lock, slots_key);
    for (size_t i = 0; i < n; i++) {
        bt_conn_disconnect(stale[i], BT_HCI_ERR_AUTH_FAIL);
        bt_conn_unref(stale[i]);
    }

    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    pairing_open = true;
    k_spin_unlock(&pairing_lock, key);
    k_work_reschedule(&pairing_window_work, K_MSEC(PAIRING_WINDOW_MS));
    LOG_INF("Pairing window open for %d s", PAIRING_WINDOW_MS / 1000);
}

bool ble_hid_service_pairing_window_open(void)
{
    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    bool open = pairing_open;
    k_spin_unlock(&pairing_lock, key);
    return open;
}

/* Whether conn holds the window's claim. */
static bool holds_pairing_claim(struct bt_conn *conn)
{
    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    bool holds = pairing_conn != NULL && pairing_conn == conn;
    k_spin_unlock(&pairing_lock, key);
    return holds;
}

/* Gives the claim back without disconnecting (the pairing has ended). */
static void release_pairing_claim(struct bt_conn *conn)
{
    struct bt_conn *released = NULL;
    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    if (pairing_conn != NULL && pairing_conn == conn) {
        released = pairing_conn;
        pairing_conn = NULL;
    }
    k_spin_unlock(&pairing_lock, key);
    if (released) {
        bt_conn_unref(released);
    }
}

/* The claimer may stay unauthenticated while the window lasts; the window
 * closing drops it if it has not finished. Runs on the Bluetooth thread, as
 * do connected_cb() and disconnected_cb(), so the slot cannot change under
 * it. */
static void extend_auth_deadline(struct bt_conn *conn)
{
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn == conn) {
            k_work_reschedule(&conn_slots[i].deadline, K_MSEC(PAIRING_WINDOW_MS));
            return;
        }
    }
}

/* A bond that did not come through the claim is deleted after its link is
 * dropped; deleting keys from inside the pairing callback is avoided. */
static bt_addr_le_t unclaimed_bond_addr;
static void delete_unclaimed_bond(struct k_work *work)
{
    ARG_UNUSED(work);
    int err = bt_unpair(BT_ID_DEFAULT, &unclaimed_bond_addr);
    if (err) {
        LOG_ERR("Deleting an unclaimed bond failed (err %d)", err);
    }
}
static K_WORK_DEFINE(unclaimed_bond_work, delete_unclaimed_bond);

/**
 * Pairing callbacks
 */
static void auth_cancel(struct bt_conn *conn)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
    LOG_INF("Pairing cancelled: %s", addr);
    if (holds_pairing_claim(conn)) {
        release_pairing_claim(conn);
        close_pairing_window();
    }
}

static void pairing_complete(struct bt_conn *conn, bool bonded)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
    LOG_INF("Pairing complete: %s, bonded: %d", addr, bonded);

    if (!holds_pairing_claim(conn)) {
        /* Every pairing request goes through pairing_accept(), which only
         * lets the claiming connection pair, so this should not happen. If
         * it does, the result is not kept. */
        LOG_ERR("Pairing completed outside the window's claim: "
                "disconnecting %s and deleting its bond", addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        if (bonded) {
            bt_addr_le_copy(&unclaimed_bond_addr, bt_conn_get_dst(conn));
            k_work_submit(&unclaimed_bond_work);
        }
        return;
    }

    /* One pairing per window, whatever its outcome. */
    release_pairing_claim(conn);
    close_pairing_window();
    if (!bonded) {
        /* A pairing that stored no bond would give this connection an
         * authenticated link that nothing remembers: the phone could not
         * reconnect. Refuse it outright. */
        LOG_WRN("Pairing without a bond: disconnecting %s", addr);
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
    }
}

static void pairing_failed(struct bt_conn *conn, enum bt_security_err reason)
{
    char addr[BT_ADDR_LE_STR_LEN];

    bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
    LOG_WRN("Pairing failed: %s, reason %d", addr, reason);
    if (holds_pairing_claim(conn)) {
        /* A failed attempt closes the window: each try needs a button hold,
         * so a device in range cannot keep typing passkeys on the computer. */
        release_pairing_claim(conn);
        close_pairing_window();
    }
}

static enum bt_security_err pairing_accept(struct bt_conn *conn,
                                           const struct bt_conn_pairing_feat *const feat)
{
    const char *refusal = NULL;

    k_spinlock_key_t key = k_spin_lock(&pairing_lock);
    if (feat->oob_data_flag) {
        /* This device has no out-of-band channel and can never complete
         * such a pairing; it must not use up the window. */
        refusal = "out-of-band pairing is not supported";
    } else if (pairing_conn != NULL) {
        /* One pairing per window; a repeated request on the claiming link
         * is refused too. */
        refusal = "another pairing is under way";
    } else if (!pairing_open) {
        refusal = "hold the button 2 s to allow a new phone";
    } else {
        pairing_conn = bt_conn_ref(conn);
    }
    k_spin_unlock(&pairing_lock, key);

    if (refusal) {
        LOG_WRN("Pairing refused: %s", refusal);
        return BT_SECURITY_ERR_PAIR_NOT_ALLOWED;
    }
    extend_auth_deadline(conn);
    return BT_SECURITY_ERR_SUCCESS;
}

/* The dongle has no display, so it "displays" the passkey by typing it on
 * the computer it is plugged into, from a work item (typing blocks and must
 * not run on the Bluetooth thread). */
static char passkey_text[8];
static void type_passkey(struct k_work *work)
{
    ARG_UNUSED(work);
    hid_keyboard_type(passkey_text, strlen(passkey_text));
}
static K_WORK_DEFINE(passkey_work, type_passkey);

static void passkey_display(struct bt_conn *conn, unsigned int passkey)
{
    if (!holds_pairing_claim(conn)) {
        /* Only the claiming connection's passkey is typed. */
        bt_conn_disconnect(conn, BT_HCI_ERR_AUTH_FAIL);
        return;
    }
    snprintk(passkey_text, sizeof(passkey_text), "%06u", passkey);
    k_work_submit(&passkey_work);
    LOG_INF("Passkey typed on the USB host for pairing");
}

static struct bt_conn_auth_cb auth_cb = {
    .pairing_accept = pairing_accept,
    .passkey_display = passkey_display,
    .cancel = auth_cancel,
};

static struct bt_conn_auth_info_cb auth_info_cb = {
    .pairing_complete = pairing_complete,
    .pairing_failed = pairing_failed,
};

/**
 * Start advertising with the current device name.
 * Includes name in BOTH advertising data AND scan response for iOS compatibility.
 * iOS caches names aggressively, so we include the name in ad data where iOS
 * is more likely to pick it up fresh.
 */
static int start_advertising_with_name(void)
{
    size_t name_len = strlen(device_name_buf);

    /* Safety: if name is empty, use default */
    if (name_len == 0) {
        LOG_WRN("Empty device name, using default");
        strncpy(device_name_buf, CONFIG_BT_DEVICE_NAME, MAX_DEVICE_NAME_LENGTH);
        device_name_buf[MAX_DEVICE_NAME_LENGTH] = '\0';
        name_len = strlen(device_name_buf);
    }

    /*
     * Build advertising data with flags and name
     * AD packet has limited space (~31 bytes), so we need to be careful.
     * Flags = 3 bytes, Name = 2 + name_len bytes
     */
    struct bt_data ad[] = {
        BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
        BT_DATA(BT_DATA_NAME_COMPLETE, device_name_buf, name_len),
    };

    /*
     * Scan response: the service UUID, then the name again (iOS is more
     * likely to pick up a fresh name when it is in both packets). A legacy
     * scan response holds 31 bytes and the 128-bit UUID takes 18 of them,
     * leaving 11 for name text. A longer name is sent shortened here so the
     * packet stays valid; the complete name is still in the advertising data.
     * An oversized packet makes bt_le_adv_start() fail and the device never
     * advertises at all.
     */
    const size_t sd_name_max = 31 - 18 - 2;
    const bool sd_name_fits = name_len <= sd_name_max;
    struct bt_data sd[] = {
        BT_DATA_BYTES(BT_DATA_UUID128_ALL,
            BT_UUID_128_ENCODE(0xf8b34000, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00)),
        BT_DATA(sd_name_fits ? BT_DATA_NAME_COMPLETE : BT_DATA_NAME_SHORTENED,
                device_name_buf, sd_name_fits ? name_len : sd_name_max),
    };

    /*
     * Always stop first. After a disconnect the stack resumes this
     * advertiser by itself, and bt_le_adv_start() on a running advertiser
     * fails with -EALREADY and, on that error path, discards the host's
     * record of the advertising set while the controller keeps advertising.
     * The next connection then arrives on a set the host cannot look up
     * ("No valid adv"): the controller holds a connection the host never
     * learns about, the phone hangs, and nothing is connectable until that
     * link times out. Stopping tears the set down on both sides, so the
     * start below always begins from a known state. Stopping an advertiser
     * that is not running is harmless.
     */
    (void)bt_le_adv_stop();

    int err = bt_le_adv_start(BT_LE_ADV_CONN, ad, ARRAY_SIZE(ad), sd, ARRAY_SIZE(sd));
    if (err) {
        LOG_ERR("Failed to start advertising (err %d)", err);
    } else {
        LOG_INF("Advertising started with name '%s' in AD and SD", device_name_buf);
    }

    return err;
}

/*
 * Bonds stored by earlier firmware were made without this pairing gate
 * (Just Works, at any time, by any device in range). They can never reach
 * the security level this firmware requires, yet they would hold the bond
 * slots for good. The first start of this firmware deletes every stored bond
 * once, and records that it has; phones are paired again in a window.
 * BOND_GENERATION goes up only if a later change must do the same again.
 */
#define BOND_GENERATION 1
static uint8_t stored_bond_generation;  /* "hhbond/gen": the wipe was done */
static uint8_t stored_wipe_started;     /* "hhbond/wipe": the wipe was begun */
/* How many times every phone has been forgotten on this stick: a lasting
 * record of a deliberate act that removes trust. Reported in the serial
 * info reply. */
static uint32_t phones_forgotten;

static int bond_generation_set(const char *name, size_t len,
                               settings_read_cb read_cb, void *cb_arg)
{
    const char *next;
    if (settings_name_steq(name, "gen", &next) && !next && len == 1) {
        if (read_cb(cb_arg, &stored_bond_generation, 1) != 1) {
            stored_bond_generation = 0;
        }
    } else if (settings_name_steq(name, "wipe", &next) && !next && len == 1) {
        if (read_cb(cb_arg, &stored_wipe_started, 1) != 1) {
            stored_wipe_started = 0;
        }
    } else if (settings_name_steq(name, "forgot", &next) && !next &&
               len == sizeof(phones_forgotten)) {
        if (read_cb(cb_arg, &phones_forgotten, sizeof(phones_forgotten)) !=
            sizeof(phones_forgotten)) {
            phones_forgotten = 0;
        }
    }
    return 0;
}

uint32_t ble_hid_service_phones_forgotten(void)
{
    return phones_forgotten;
}

const char *ble_hid_service_bond_wipe_state(void)
{
    if (stored_bond_generation == BOND_GENERATION) {
        return "done";
    }
    /* Begun but "done" not stored: the wipe is repeated at every start
     * until the store accepts the record. Not begun: the store refused even
     * the first record, so the bonds from earlier firmware are still kept. */
    return stored_wipe_started == BOND_GENERATION ? "unfinished" : "not_begun";
}
SETTINGS_STATIC_HANDLER_DEFINE(hidhop_bonds, "hhbond", NULL, bond_generation_set,
                               NULL, NULL);

static void clear_bonds_from_earlier_firmware(void)
{
    if (stored_bond_generation == BOND_GENERATION) {
        return;
    }
    /*
     * Two records around the delete, so that it is finished whatever stops
     * it. "Begun" is written before anything is deleted: if it cannot be
     * written, nothing is deleted and the wipe is tried at the next start, so
     * a store that refuses writes never wipes the phones at every start.
     * Once begun, every start deletes again until "done" is written, so a
     * power cut or a failed delete in between cannot leave the old bonds
     * trusted for good.
     */
    uint8_t gen = BOND_GENERATION;
    int err;

    if (stored_wipe_started != BOND_GENERATION) {
        err = settings_save_one("hhbond/wipe", &gen, sizeof(gen));
        if (err) {
            LOG_WRN("Recording the start of the bond wipe failed (err %d): "
                    "bonds from earlier firmware kept for now", err);
            return;
        }
        stored_wipe_started = gen;
    }
    err = bt_unpair(BT_ID_DEFAULT, BT_ADDR_LE_ANY);
    if (err) {
        LOG_WRN("Deleting bonds from earlier firmware failed (err %d): "
                "tried again at the next start", err);
        return;
    }
    err = settings_save_one("hhbond/gen", &gen, sizeof(gen));
    if (err) {
        LOG_WRN("Recording the end of the bond wipe failed (err %d): "
                "it is repeated at the next start", err);
        return;
    }
    stored_bond_generation = gen;
    LOG_WRN("Bonds from earlier firmware deleted: pair phones again");
}

void ble_hid_service_forget_all_phones(void)
{
    close_pairing_window();
    /* Deleting a bond also drops its link; sessions end with their links. */
    int err = bt_unpair(BT_ID_DEFAULT, BT_ADDR_LE_ANY);
    if (err) {
        LOG_ERR("Forgetting phones failed (err %d)", err);
        return;
    }
    ble_hid_service_disconnect();
    phones_forgotten++;
    err = settings_save_one("hhbond/forgot", &phones_forgotten, sizeof(phones_forgotten));
    if (err) {
        LOG_WRN("Recording the forget failed (err %d)", err);
    }
    LOG_WRN("All phones forgotten (%u time(s) on this stick)", phones_forgotten);
}

/**
 * Initialize BLE subsystem
 */
bool ble_hid_service_init(ble_hid_cmd_callback_t callback)
{
    int err;

    if (initialized) {
        LOG_WRN("BLE already initialized");
        return true;
    }

    cmd_callback = callback;

    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        k_work_init_delayable(&conn_slots[i].deadline, auth_deadline_expired);
    }

    /* Enable Bluetooth */
    err = bt_enable(NULL);
    if (err) {
        LOG_ERR("Bluetooth init failed (err %d)", err);
        return false;
    }

    LOG_INF("Bluetooth initialized");

    /* Load settings (bonding info) */
    if (IS_ENABLED(CONFIG_SETTINGS)) {
        settings_load();
        clear_bonds_from_earlier_firmware();
    }

    /* Get saved device name from config and apply it */
    uint8_t name_len = config_get_name(device_name_buf);
    LOG_INF("Got name from config: '%s' (len=%d)", device_name_buf, name_len);

    if (name_len > 0) {
        err = bt_set_name(device_name_buf);
        if (err) {
            LOG_ERR("bt_set_name failed (err %d)", err);
        } else {
            LOG_INF("bt_set_name SUCCESS: '%s'", device_name_buf);
        }
    } else {
        LOG_WRN("No name from config, using default");
        strncpy(device_name_buf, CONFIG_BT_DEVICE_NAME, MAX_DEVICE_NAME_LENGTH);
    }

    /*
     * Always bondable; the pairing window is enforced in pairing_accept().
     * The stack latches the bondable setting per connection when security
     * is first requested, which happens at connect. Toggling it with the
     * window therefore raced: a phone already connected when the window
     * opened was accepted for pairing with the setting latched "off", and
     * paired without a bond. Such a phone worked until it disconnected and
     * could never reconnect. Bonding is also required of the peer
     * (CONFIG_BT_BONDING_REQUIRED), and pairing_complete() drops any
     * pairing that still ends without one.
     */
    bt_set_bondable(true);

    /* Register auth callbacks */
    err = bt_conn_auth_cb_register(&auth_cb);
    if (err) {
        LOG_ERR("Failed to register auth callbacks (err %d)", err);
        return false;
    }

    err = bt_conn_auth_info_cb_register(&auth_info_cb);
    if (err) {
        LOG_ERR("Failed to register auth info callbacks (err %d)", err);
        return false;
    }

    /* Start advertising with the device name in both AD and scan response */
    err = start_advertising_with_name();
    if (err) {
        return false;
    }

    initialized = true;
    return true;
}

/**
 * Send response to connected device
 */
bool ble_hid_service_notify_to(struct bt_conn *conn, const uint8_t *data, size_t length)
{
    if (!initialized || conn == NULL) {
        return false;
    }
    const struct bt_gatt_attr *attr = &hid_bridge_svc.attrs[4];
    /* Only to an authenticated link (the stack also refuses, from the
     * attribute's permission), and only one that subscribed. */
    if (bt_conn_get_security(conn) < BT_SECURITY_L4) {
        return false;
    }
    if (!bt_gatt_is_subscribed(conn, attr, BT_GATT_CCC_NOTIFY)) {
        return false;
    }
    int err = bt_gatt_notify(conn, attr, data, length);
    if (err) {
        LOG_DBG("notify failed (err %d)", err);
        return false;
    }
    return true;
}

bool ble_hid_service_notify_to_retry(struct bt_conn *conn, const uint8_t *data, size_t length)
{
    /* Off the BT threads, PDU allocation doesn't wait: on a full TX queue
     * notify fails at once. Retry briefly rather than drop part of a
     * multi-packet message. Must not be called from a BT callback. */
    for (int attempt = 0; attempt < 40; attempt++) {
        if (ble_hid_service_notify_to(conn, data, length)) {
            return true;
        }
        if (!conn || !bt_gatt_is_subscribed(conn, &hid_bridge_svc.attrs[4], BT_GATT_CCC_NOTIFY)) {
            return false;
        }
        k_msleep(5);
    }
    return false;
}

bool ble_hid_service_send_response(const uint8_t *data, size_t length)
{
    /* A reply goes to the connection whose command is being handled and
     * nowhere else. Data nobody asked for goes to a chosen connection
     * through ble_hid_service_notify_to() (for example the one holding the
     * PIN session), never to "the latest" link. */
    if (command_conn == NULL) {
        LOG_DBG("Response outside a command: not sent");
        return false;
    }
    return ble_hid_service_notify_to(command_conn, data, length);
}

/**
 * Check if connected
 */
bool ble_hid_service_is_connected(void)
{
    /* A phone is connected once its link is authenticated; a link that is
     * still pairing, or will be dropped, does not count. */
    struct bt_conn *conn = latest_authenticated_conn_ref();
    if (conn == NULL) {
        return false;
    }
    bt_conn_unref(conn);
    return true;
}

/**
 * Get connection RSSI
 */
int8_t ble_hid_service_get_rssi(void)
{
    /* Note: Getting RSSI requires vendor-specific implementation on nRF */
    return 0;
}

/**
 * Disconnect from current device
 */
void ble_hid_service_disconnect(void)
{
    struct bt_conn *conns[CONFIG_BT_MAX_CONN] = {0};
    size_t n = 0;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        if (conn_slots[i].conn) {
            conns[n++] = bt_conn_ref(conn_slots[i].conn);
        }
    }
    k_spin_unlock(&conn_slots_lock, key);
    for (size_t i = 0; i < n; i++) {
        bt_conn_disconnect(conns[i], BT_HCI_ERR_REMOTE_USER_TERM_CONN);
        bt_conn_unref(conns[i]);
    }
}

/**
 * Update the BLE device name
 * Updates immediately if not connected, otherwise takes effect after disconnect
 */
bool ble_hid_service_set_name(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return false;
    }

    int err = bt_set_name(name);
    if (err) {
        LOG_ERR("Failed to set BLE name (err %d)", err);
        return false;
    }

    /* Store in our buffer for advertising */
    strncpy(device_name_buf, name, MAX_DEVICE_NAME_LENGTH);
    device_name_buf[MAX_DEVICE_NAME_LENGTH] = '\0';

    LOG_INF("BLE name set to: '%s'", name);

    /* If not connected, restart advertising with new name immediately */
    bool any_conn = false;
    k_spinlock_key_t key = k_spin_lock(&conn_slots_lock);
    for (size_t i = 0; i < ARRAY_SIZE(conn_slots); i++) {
        any_conn = any_conn || conn_slots[i].conn != NULL;
    }
    k_spin_unlock(&conn_slots_lock, key);
    if (!any_conn) {
        bt_le_adv_stop();
        err = start_advertising_with_name();
        if (err) {
            return false;
        }
    } else {
        LOG_INF("Name will take effect after disconnect");
    }

    return true;
}

/**
 * Send a JSONL message to the connected phone
 * Used for routing serial messages to BLE
 */
bool ble_hid_service_send_jsonl(const char *json_line, size_t len)
{
    /* Sent as a notification on the response characteristic to every
     * phone whose link is authenticated (a bond made in the pairing window)
     * and that subscribed. Never chosen by which link came last: a device
     * that connects later cannot take the messages away from the phone,
     * and a link that is not authenticated never receives them. */
    struct bt_conn *conns[CONFIG_BT_MAX_CONN];
    size_t n = authenticated_conn_refs(conns);
    bool sent = false;
    for (size_t i = 0; i < n; i++) {
        sent |= ble_hid_service_notify_to(conns[i], (const uint8_t *)json_line, len);
        bt_conn_unref(conns[i]);
    }
    if (!sent) {
        LOG_DBG("JSONL not sent: no subscribed, authenticated phone");
    }
    return sent;
}

/**
 * Check and notify keyboard LED state changes
 * Call this periodically from main loop to send notifications on state change
 * Returns true if a notification was sent
 */
bool ble_hid_service_check_kbd_leds(void)
{
    if (!initialized) {
        return false;
    }

    uint8_t current_state = hid_keyboard_get_led_state();

    /* Only notify if state changed */
    if (current_state == last_kbd_led_state) {
        return false;
    }

    /*
     * GATT attribute layout:
     * [0] Primary Service declaration
     * [1] Command characteristic declaration
     * [2] Command characteristic value
     * [3] Response characteristic declaration
     * [4] Response characteristic value
     * [5] Response CCC descriptor
     * [6] Keyboard LED characteristic declaration
     * [7] Keyboard LED characteristic value  <-- This is what we need
     * [8] Keyboard LED CCC descriptor
     */
    const struct bt_gatt_attr *led_attr = &hid_bridge_svc.attrs[7];
    struct bt_conn *conns[CONFIG_BT_MAX_CONN];
    size_t n = authenticated_conn_refs(conns);
    size_t sent = 0;
    for (size_t i = 0; i < n; i++) {
        if (bt_gatt_is_subscribed(conns[i], led_attr, BT_GATT_CCC_NOTIFY) &&
            bt_gatt_notify(conns[i], led_attr, &current_state,
                           sizeof(current_state)) == 0) {
            sent++;
        }
        bt_conn_unref(conns[i]);
    }
    if (sent == 0) {
        /* Nobody heard it; try again on the next check. */
        return false;
    }

    last_kbd_led_state = current_state;

    LOG_INF("LED state changed: Num=%d Caps=%d Scroll=%d",
            (current_state >> 0) & 0x01,
            (current_state >> 1) & 0x01,
            (current_state >> 2) & 0x01);

    return true;
}
