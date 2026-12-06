/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Key slots from the phone: the GATT service F8B34100 in front of the state
 * machine of src/fido_slots.c.
 *
 *   4101 command  write with response only, no read; authenticated link
 *   4102 info     read; authenticated link, then the access-PIN session
 *                 and an access PIN that is not the factory one:
 *                 version 3, 11 bytes (fido_slots.h)
 *   4103 count    read; the same gates: the BEGINs since power-up that got
 *                 no press (unpressed, or refused by the limit), u32
 *                 little-endian
 *
 * Every handler checks the link itself (design section 2, gate 1): LE
 * Secure Connections, authenticated, a 128-bit key (level 4), and a peer
 * this stick holds a bond for. The attribute permissions ask for an
 * authenticated link first, so the first read is what makes a phone pair.
 * The access-PIN session (gate 2) must be held by this very connection,
 * and the access PIN must not be the factory value (gate 3: a command is
 * answered 0x88, a read ATT 0x08 as without the session).
 *
 * What the session is not: protection against another app on the same
 * phone, or a second bonded phone, that knows the PIN; an iOS bond is
 * phone-wide. What limits those is the press rules of fido_slots.c.
 *
 * Nothing here applies a change or decides a BEGIN. A BEGIN is queued, and
 * the handler waits at most FS_BEGIN_DECISION_MS for the FIDO worker to
 * decide it (no flash is involved: an unpressed BEGIN writes nothing); a
 * COMMIT is queued and answered at once. No Bluetooth thread waits on flash.
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/sys/byteorder.h>

#include "config.h"
#include "fido_slots.h"
#include "fido_slots_gatt.h"
#include "random_compat.h"
#include "security.h"

/* info keeps the latest change of FS_CONNS connections. With no more
 * connections than that, a record is never taken from another connection,
 * least of all from an op's owner while the op runs. */
BUILD_ASSERT(CONFIG_BT_MAX_CONN <= FS_CONNS, "raise FS_CONNS to CONFIG_BT_MAX_CONN");

static struct fs slots;  /* under slots_lock */
static K_MUTEX_DEFINE(slots_lock);
/* Given by the worker once it has decided the queued BEGIN. */
static K_SEM_DEFINE(begin_decided, 0, 1);
/* fs_pairing_hold_blocked, as of the last call that could change it. Both
 * sides write it under slots_lock: the Bluetooth side as soon as a BEGIN is
 * queued, before the worker has seen it, and the worker on every turn.
 * main.c reads it at button-down, without the lock. */
static atomic_t pairing_blocked;

static void note_pairing(uint32_t now)
{
    atomic_set(&pairing_blocked, fs_pairing_hold_blocked(&slots, now) ? 1 : 0);
}

static int fido_slots_init(void)
{
    /* A build where a serial line counts as a press refuses every command
     * (review K14). The begin_id seed comes later, from the worker
     * (fido_slots_seed): the random source may not be ready this early. */
    fs_init(&slots, IS_ENABLED(CONFIG_HIDHOP_FIDO2_DEV_TOUCH), 0U);
    return 0;
}
SYS_INIT(fido_slots_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);

void fido_slots_seed(void)
{
    /* begin_id starts at a random value, so that an id the phone kept from
     * before a power cycle is not taken for a new change's. It is no
     * secret: if the random source fails, the cycle counter does. */
    uint16_t seed = 0U;

    if (sys_csrand_get(&seed, sizeof(seed)) != 0) {
        seed = (uint16_t)k_cycle_get_32();
    }
    k_mutex_lock(&slots_lock, K_FOREVER);
    (void)fs_seed_begin_id(&slots, seed);
    k_mutex_unlock(&slots_lock);
}

struct bond_find {
    const bt_addr_le_t *addr;
    bool found;
};

static void bond_match(const struct bt_bond_info *info, void *user_data)
{
    struct bond_find *find = user_data;

    if (bt_addr_le_eq(&info->addr, find->addr)) {
        find->found = true;
    }
}

/* Gate 1: an encrypted, authenticated LE Secure Connections bond. */
static bool link_ok(struct bt_conn *conn)
{
    struct bt_conn_info info;

    if (conn == NULL || bt_conn_get_info(conn, &info) != 0 || info.type != BT_CONN_TYPE_LE) {
        return false;
    }
    if (info.security.level < BT_SECURITY_L4 ||
        (info.security.flags & BT_SECURITY_FLAG_SC) == 0 || info.security.enc_key_size < 16U) {
        return false;
    }
    struct bond_find find = { .addr = bt_conn_get_dst(conn), .found = false };

    bt_foreach_bond(info.id, bond_match, &find);
    return find.found;
}

/* Gates 2 and 3 for `conn` (NULL: none held). */
static void gates_for(const void *conn, struct fs_gates *out)
{
    out->session = security_conn_holds_session((const struct bt_conn *)conn);
    out->factory_pin = config_pin_is_factory();
}

static ssize_t command_write(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                             const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    ARG_UNUSED(attr);
    if (!link_ok(conn)) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    }
    /* A write request, whole: a write command has no answer to carry the
     * outcome, and no frame is long enough to need a long write. */
    if ((flags & (BT_GATT_WRITE_FLAG_CMD | BT_GATT_WRITE_FLAG_PREPARE |
                  BT_GATT_WRITE_FLAG_EXECUTE)) != 0U) {
        return BT_GATT_ERR(FS_ERR_MALFORMED);
    }
    if (offset != 0U) {
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    }

    struct fs_gates gates;
    uint32_t ticket = 0U;

    k_mutex_lock(&slots_lock, K_FOREVER);
    gates_for(conn, &gates);
    const uint32_t now = k_uptime_get_32();
    int rc = fs_command(&slots, conn, &gates, buf, len, now, &ticket);
    if (rc == FS_QUEUED) {
        /* Still under the lock, so the worker cannot have decided this
         * BEGIN yet: only its decision can wake the wait below. */
        k_sem_reset(&begin_decided);
    }
    /* A queued BEGIN holds off the pairing hold from now, not from the
     * worker's next turn: a button going down in between must not count
     * towards pairing either. */
    note_pairing(now);
    k_mutex_unlock(&slots_lock);

    if (rc == FS_QUEUED) {
        /* The worker decides (review K11). Whatever it has not decided by
         * now is dropped, so an accepted BEGIN always means the op is this
         * connection's and info already shows WAIT_TOUCH. */
        (void)k_sem_take(&begin_decided, K_MSEC(FS_BEGIN_DECISION_MS));
        k_mutex_lock(&slots_lock, K_FOREVER);
        rc = fs_begin_answer(&slots, ticket, k_uptime_get_32());
        k_mutex_unlock(&slots_lock);
    }
    if (rc != FS_OK) {
        return BT_GATT_ERR(rc);
    }
    /* An accepted slot frame is activity of the session that sent it. */
    security_refresh_session();
    return len;
}

/* Gates 2 and 3 for a read. Without them nothing about the slots is shown
 * (review, question 1): which identities exist, which is in use, whether an
 * op waits for a press. A session opened with the factory PIN proves
 * nothing about who opened it (config.c), so it reads nothing either. */
static bool reads_allowed(struct bt_conn *conn)
{
    struct fs_gates g;

    gates_for(conn, &g);
    return g.session && !g.factory_pin;
}

static ssize_t info_read(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
                         uint16_t len, uint16_t offset)
{
    if (!link_ok(conn)) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    }
    uint8_t info[FS_INFO_LEN];

    k_mutex_lock(&slots_lock, K_FOREVER);
    bool allowed = reads_allowed(conn);
    if (allowed) {
        fs_info(&slots, conn, k_uptime_get_32(), info);
    }
    k_mutex_unlock(&slots_lock);
    if (!allowed) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
    }
    return bt_gatt_attr_read(conn, attr, buf, len, offset, info, sizeof(info));
}

static ssize_t count_read(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
                          uint16_t len, uint16_t offset)
{
    if (!link_ok(conn)) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    }
    uint8_t count[FS_COUNT_LEN];

    k_mutex_lock(&slots_lock, K_FOREVER);
    bool allowed = reads_allowed(conn);
    sys_put_le32(fs_unanswered_total(&slots), count);
    k_mutex_unlock(&slots_lock);
    if (!allowed) {
        return BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
    }
    return bt_gatt_attr_read(conn, attr, buf, len, offset, count, sizeof(count));
}

static struct bt_uuid_128 slots_service_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34100, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));
static struct bt_uuid_128 slots_command_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34101, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));
static struct bt_uuid_128 slots_info_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34102, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));
static struct bt_uuid_128 slots_count_uuid = BT_UUID_INIT_128(
    BT_UUID_128_ENCODE(0xf8b34103, 0x6e8b, 0x4b5a, 0x9f3e, 0x2c1d4a8e7f00));

BT_GATT_SERVICE_DEFINE(fido_slots_svc,
    BT_GATT_PRIMARY_SERVICE(&slots_service_uuid),
    /* Write with response only, and no read: the app checks both. */
    BT_GATT_CHARACTERISTIC(&slots_command_uuid.uuid, BT_GATT_CHRC_WRITE,
                           BT_GATT_PERM_WRITE_AUTHEN, NULL, command_write, NULL),
    BT_GATT_CHARACTERISTIC(&slots_info_uuid.uuid, BT_GATT_CHRC_READ,
                           BT_GATT_PERM_READ_AUTHEN, info_read, NULL, NULL),
    BT_GATT_CHARACTERISTIC(&slots_count_uuid.uuid, BT_GATT_CHRC_READ,
                           BT_GATT_PERM_READ_AUTHEN, count_read, NULL, NULL),
);

/* An op its connection owns ends with the connection. */
static void slots_disconnected(struct bt_conn *conn, uint8_t reason)
{
    ARG_UNUSED(reason);
    k_mutex_lock(&slots_lock, K_FOREVER);
    const uint32_t now = k_uptime_get_32();
    fs_disconnected(&slots, conn, now);
    note_pairing(now);
    k_mutex_unlock(&slots_lock);
}
BT_CONN_CB_DEFINE(fido_slots_conn_cb) = { .disconnected = slots_disconnected };

struct fs *fido_slots_lock(void)
{
    k_mutex_lock(&slots_lock, K_FOREVER);
    return &slots;
}

void fido_slots_unlock(void)
{
    k_mutex_unlock(&slots_lock);
}

void fido_slots_owner_gates(const struct fs *s, struct fs_gates *out)
{
    gates_for(fs_owner(s), out);
}

void fido_slots_begin_decided(void)
{
    k_sem_give(&begin_decided);
}

void fido_slots_note_pairing(uint32_t now)
{
    note_pairing(now);
}

bool fido_slots_pairing_blocked(void)
{
    return atomic_get(&pairing_blocked) != 0;
}

bool fido_slots_counts_held(void)
{
    k_mutex_lock(&slots_lock, K_FOREVER);
    bool held = fs_counts_held(&slots);
    k_mutex_unlock(&slots_lock);
    return held;
}
