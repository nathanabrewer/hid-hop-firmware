/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element over Bluetooth: request handling.
 *
 * Contract: docs/SECURE-ELEMENT-BLE.md. Layouts: se_ble_proto.c (host-tested).
 *
 * WHAT THIS CAN DO. It reports what the driver can see (atecc608_identify),
 * returns the public key of the challenge key, and has the element sign one
 * thing: the challenge digest of the contract, which binds a fixed prefix,
 * this element's serial number, the slot and the caller's 32 bytes. It never
 * passes bytes of the caller's choosing to the element as a digest, and it
 * signs only with the slot whose locked configuration is the reviewed one
 * (atecc608_reviewed_sign_slot). It cannot generate or replace a key, write
 * to the element or lock it: the driver has no such command.
 *
 * Built and host-tested. The signing path has not been run on a part.
 *
 * WHY A SEPARATE THREAD. Every answer needs one identification pass, which
 * is an I2C conversation with sleeps in it: about 0.1 s with a part fitted,
 * about 0.5 s if a bus line is stuck. A signature adds about 0.2 s. Commands arrive on the Bluetooth
 * receive thread, and stalling that thread stalls the whole link (every
 * connection, including HID traffic). The system work queue is no better a
 * place: it carries the audit-log pushes, the security-key replies and the
 * serial console. So requests are handed to a small work queue of their own.
 *
 * Why not a result cached at start-up instead: the answer would be whatever
 * was true at boot. A part that failed to wake once, or that is swapped or
 * provisioned on the bench, would be misreported until the next reset, and
 * this protocol exists to show the element's actual state. A fresh pass per
 * request costs one 2 KB stack and is never stale.
 *
 * One request is in flight at a time. A second one arriving meanwhile is
 * answered "busy" at once, so nothing queues up behind a slow bus and no
 * request is silently dropped.
 */
#include "se_service.h"

#include "atecc608.h"
#include "ble_hid_service.h"
#include "protocol.h"
#include "security.h"

#include <zephyr/bluetooth/conn.h>
#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>
#include <string.h>

LOG_MODULE_REGISTER(se_service, LOG_LEVEL_INF);

BUILD_ASSERT(CMD_SE_INFO == SE_BLE_CMD_INFO && CMD_SE_INFO_RESP == SE_BLE_CMD_INFO_RESP &&
             CMD_SE_CHALLENGE == SE_BLE_CMD_CHALLENGE &&
             CMD_SE_CHALLENGE_RESP == SE_BLE_CMD_CHALLENGE_RESP &&
             CMD_SE_PUBKEY == SE_BLE_CMD_PUBKEY && CMD_SE_PUBKEY_RESP == SE_BLE_CMD_PUBKEY_RESP,
             "protocol.h and se_ble_proto.h must number the commands alike");
/* A notification carries the ATT MTU less three bytes. */
BUILD_ASSERT(CONFIG_BT_L2CAP_TX_MTU - 3 >= SE_BLE_NOTIFY_MAX,
             "secure element frames are sized for a 62-byte notification");
BUILD_ASSERT(SE_BLE_FRAME_MAX <= SE_BLE_NOTIFY_MAX, "every frame must fit one notification");
BUILD_ASSERT(SE_BLE_SLOT_NONE == ATECC608_SLOT_NONE && SE_BLE_SLOT_COUNT == ATECC608_SLOT_COUNT,
             "the protocol and the driver must number slots alike");
BUILD_ASSERT(2 * SE_BLE_HALF_LEN == ATECC608_SIGNATURE_LEN &&
             2 * SE_BLE_HALF_LEN == ATECC608_PUBKEY_LEN &&
             SE_BLE_DIGEST_LEN == ATECC608_DIGEST_LEN,
             "a signature or public key is two halves; the digest is what the element signs");

/* The pass keeps its 128-byte buffer and the report off the stack; what is
 * left is the I2C driver, one SHA-256 state, the 65-byte challenge message,
 * the command and response buffers of a key operation (about 110 bytes) and
 * logging. */
#define SE_WORKQ_STACK_SIZE 3072
/* The least time between two signatures. A signature costs the element
 * about 0.2 s, so this does not slow honest use; it bounds how many
 * signatures anything holding a session (or the bench console) can collect
 * per second, and keeps a runaway caller from occupying the element. */
#define SE_SIGN_MIN_SPACING_MS 1000
/* Below the cooperative Bluetooth threads and at the bottom of the
 * preemptible range: this is never urgent. */
#define SE_WORKQ_PRIORITY (CONFIG_NUM_PREEMPT_PRIORITIES - 1)

K_THREAD_STACK_DEFINE(se_workq_stack, SE_WORKQ_STACK_SIZE);
static struct k_work_q se_workq;
static struct k_work se_work;

/* The request in flight. `busy` is taken on the Bluetooth receive thread and
 * released by the worker; the other fields belong to whoever holds it. */
static atomic_t busy;
static struct bt_conn *pending_conn;       /* NULL for a console request */
static se_service_console_done_t pending_done; /* set for a console request */
static struct se_ble_request pending;
/* Uptime of the last signature attempt. Worker thread only. */
static int64_t last_sign_at = -SE_SIGN_MIN_SPACING_MS;

static bool sha256_tc(const uint8_t *data, size_t len, uint8_t out[SE_BLE_DIGEST_LEN])
{
    struct tc_sha256_state_struct sha;

    return tc_sha256_init(&sha) == TC_CRYPTO_SUCCESS &&
           tc_sha256_update(&sha, data, len) == TC_CRYPTO_SUCCESS &&
           tc_sha256_final(out, &sha) == TC_CRYPTO_SUCCESS;
}

/*
 * How a failed key operation is reported. The contract has one value for
 * every fault of the element or the bus, 0x05, and that is what all of them
 * map to.
 *
 * "Not provisioned" (0x02) is NOT inferred from a refusal. What the element
 * answers for a slot whose configuration is right but whose key was never
 * generated is not stated in any document available (ATECC608A datasheet
 * 11.7 and 11.20 list the configuration reasons for an error and the ECC
 * fault, and are silent on an empty slot), and guessing a code would turn a
 * real fault into "not provisioned" or the reverse. The Info command's
 * KeyValid mode would answer the question directly; it is not in this
 * driver's reviewed command set. Until one of the two is settled on the
 * real part, an empty slot reads as 0x05, and the element's own status byte
 * is logged here so that the first hardware run shows what it is.
 */
static enum se_ble_status key_op_status(const char *what, enum atecc608_err err,
                                        const struct atecc608_detail *detail)
{
    if (err == ATECC608_OK) {
        return SE_BLE_STATUS_OK;
    }
    if (detail->have_status) {
        LOG_WRN("secure element %s: %s refused with status 0x%02x (%s)", what,
                detail->stage ? detail->stage : "?", detail->status, atecc608_err_str(err));
    } else {
        LOG_WRN("secure element %s: failed at %s (%s)", what,
                detail->stage ? detail->stage : "?", atecc608_err_str(err));
    }
    return SE_BLE_STATUS_ELEMENT_ERROR;
}

/*
 * BACKEND: which slot may hold the challenge key on this element.
 *
 * Slot 0, and only when the configuration zone is locked and the slot's
 * SlotConfig and KeyConfig are exactly the reviewed values; otherwise none.
 * A slot with any other rules is not signed with, whatever it contains: the
 * meaning of a signature depends on those rules (who may use the key, and
 * whether it can also sign internally generated statements).
 */
static uint8_t se_challenge_key_slot(const struct atecc608_report *report)
{
    return atecc608_reviewed_sign_slot(&report->config);
}

/*
 * BACKEND: the public key of the challenge key in `slot`, X then Y,
 * big-endian, computed by the element from the stored private key (GenKey in
 * public-key mode; nothing is created or changed).
 *
 * `report` is the identification pass just made (present and complete).
 */
static enum se_ble_status se_pubkey_backend(const struct atecc608_report *report,
                                            uint8_t slot, uint8_t key[2 * SE_BLE_HALF_LEN])
{
    struct atecc608_detail detail;

    if (slot != se_challenge_key_slot(report)) {
        return SE_BLE_STATUS_NOT_PROVISIONED;
    }
    return key_op_status("public key", atecc608_public_key(slot, key, &detail), &detail);
}

/*
 * BACKEND: sign a challenge with the key in `slot`.
 *
 *   1. Refuse unless `slot` is the reviewed challenge slot.
 *   2. Refuse (busy) if the previous signature was less than
 *      SE_SIGN_MIN_SPACING_MS ago.
 *   3. digest = SHA-256(prefix || serial || slot || challenge). The serial
 *      is the one the element itself just reported. This is the only digest
 *      ever handed to the driver: the 32 bytes the caller sent are an input
 *      to it, never the thing signed.
 *   4. The element signs the digest; r then s go to `signature`.
 *
 * Whether a button press must come first is an open review question. None is
 * required here. If the answer becomes yes, the wait goes between steps 2
 * and 3 and returns SE_BLE_STATUS_DECLINED when the press does not come; the
 * status value and its path to the phone and the console already exist.
 */
static enum se_ble_status se_challenge_backend(const struct atecc608_report *report,
                                               uint8_t slot,
                                               const uint8_t challenge[SE_BLE_CHALLENGE_LEN],
                                               uint8_t signature[2 * SE_BLE_HALF_LEN])
{
    uint8_t digest[SE_BLE_DIGEST_LEN];
    struct atecc608_detail detail;
    int64_t now = k_uptime_get();

    if (slot != se_challenge_key_slot(report)) {
        return SE_BLE_STATUS_NOT_PROVISIONED;
    }
    if (now - last_sign_at < SE_SIGN_MIN_SPACING_MS) {
        return SE_BLE_STATUS_BUSY;
    }
    if (!se_ble_challenge_digest(sha256_tc, report->config.serial, slot, challenge, digest)) {
        return SE_BLE_STATUS_ELEMENT_ERROR;
    }
    last_sign_at = now;

    enum atecc608_err err = atecc608_sign_digest(slot, digest, signature, &detail);

    memset(digest, 0, sizeof(digest));
    return key_op_status("challenge", err, &detail);
}

/* The slot to announce in the info response: the reviewed slot, and only if
 * the element can actually produce that key's public key right now. The app
 * offers the challenge on the strength of this flag, so it is set by asking
 * the element, not by reading its configuration alone. */
static uint8_t se_announced_slot(const struct atecc608_report *report)
{
    uint8_t key[2 * SE_BLE_HALF_LEN];
    uint8_t slot = se_challenge_key_slot(report);

    if (slot != SE_BLE_SLOT_NONE && se_pubkey_backend(report, slot, key) != SE_BLE_STATUS_OK) {
        slot = SE_BLE_SLOT_NONE;
    }
    return slot;
}

/* A request that has passed validation: look at the element, then ask the
 * backend. An absent or faulty element is reported as such and the backend
 * is not consulted. */
static enum se_ble_status run_keyed(const struct se_ble_request *req,
                                    struct atecc608_report *report,
                                    uint8_t out[2 * SE_BLE_HALF_LEN])
{
    (void)atecc608_identify(report);

    enum se_ble_status status = se_ble_element_status(report);

    if (status != SE_BLE_STATUS_OK) {
        return status;
    }
    return req->type == SE_BLE_CMD_CHALLENGE
               ? se_challenge_backend(report, req->slot, req->challenge, out)
               : se_pubkey_backend(report, req->slot, out);
}

/* The answer goes to the connection that asked, and only while that
 * connection still holds the live session: if it disconnected, or its
 * session ended, while the element was being read, the answer is dropped
 * rather than sent to whichever phone happens to be connected now. */
static bool requester_still_entitled(void)
{
    struct bt_conn *owner = security_session_conn_ref();
    bool same = owner != NULL && owner == pending_conn;

    if (owner != NULL) {
        bt_conn_unref(owner);
    }
    return same;
}

static void se_work_fn(struct k_work *work)
{
    /* Static: kept off the worker's stack. Only this function, one run at a
     * time, touches it. */
    static struct atecc608_report report;
    uint8_t frame[SE_BLE_FRAME_MAX];
    uint8_t halves[2 * SE_BLE_HALF_LEN];
    uint8_t response_type = se_ble_response_type(pending.type);
    enum se_ble_status status;
    size_t len;

    ARG_UNUSED(work);

    if (pending.type == SE_BLE_CMD_INFO) {
        (void)atecc608_identify(&report);
        status = se_ble_element_status(&report);
        len = se_ble_build_info_resp(frame, status, &report,
                                     status == SE_BLE_STATUS_OK ? se_announced_slot(&report)
                                                                : SE_BLE_SLOT_NONE);
        if (requester_still_entitled()) {
            (void)ble_hid_service_notify_to_retry(pending_conn, frame, len);
        }
    } else {
        status = run_keyed(&pending, &report, halves);
        if (pending_done != NULL) {
            /* Bench request from the console: no connection is involved. */
            pending_done(pending.type, status, pending.slot,
                         status == SE_BLE_STATUS_OK ? halves : NULL);
        } else if (!requester_still_entitled()) {
            /* Nothing is sent. */
        } else if (status != SE_BLE_STATUS_OK) {
            len = se_ble_build_short_resp(frame, response_type, status, pending.slot);
            (void)ble_hid_service_notify_to_retry(pending_conn, frame, len);
        } else {
            /* 64 bytes do not fit one notification: two frames, in order.
             * If the first cannot be sent the second is not, so the phone
             * never holds a second half without its first. */
            for (uint8_t part = 0; part < 2; part++) {
                len = se_ble_build_part_resp(frame, response_type, pending.slot, part,
                                             &halves[part * SE_BLE_HALF_LEN]);
                if (len == 0 || !ble_hid_service_notify_to_retry(pending_conn, frame, len)) {
                    break;
                }
            }
        }
    }
    LOG_INF("secure element request 0x%02x: status %u (%s)", pending.type, status,
            se_ble_status_str(status));

    memset(halves, 0, sizeof(halves));
    memset(frame, 0, sizeof(frame));
    memset(&pending, 0, sizeof(pending));
    if (pending_conn != NULL) {
        bt_conn_unref(pending_conn);
        pending_conn = NULL;
    }
    pending_done = NULL;
    atomic_clear(&busy);
}

void se_service_handle_command(const uint8_t *frame, size_t len)
{
    uint8_t out[SE_BLE_FRAME_MAX];
    struct se_ble_request req;
    enum se_ble_status status = se_ble_parse_request(frame, len, &req);
    struct bt_conn *conn = ble_hid_service_command_conn();

    if (conn == NULL || req.type == 0) {
        /* Not reached from the command handler: it calls this for the three
         * request types only, while a connection's command is being handled. */
        return;
    }

    /* Whichever way this goes, the phone is using its session. */
    security_refresh_session();

    if (status == SE_BLE_STATUS_OK && !atomic_cas(&busy, 0, 1)) {
        status = SE_BLE_STATUS_BUSY;
    }
    if (status != SE_BLE_STATUS_OK) {
        /* Refusals need nothing from the element and are answered here, on
         * the receive thread, like any other command's status. */
        size_t n = req.type == SE_BLE_CMD_INFO
                       ? se_ble_build_info_resp(out, status, NULL, SE_BLE_SLOT_NONE)
                       : se_ble_build_short_resp(out, se_ble_response_type(req.type), status,
                                                 req.slot);

        (void)ble_hid_service_send_response(out, n);
        return;
    }

    /* The reference keeps the connection object alive until the worker has
     * answered, even if the phone disconnects in the meantime. */
    pending_conn = bt_conn_ref(conn);
    pending_done = NULL;
    pending = req;
    k_work_submit_to_queue(&se_workq, &se_work);
}

enum se_ble_status se_service_console_request(uint8_t request_type, uint8_t slot,
                                              const uint8_t *challenge,
                                              se_service_console_done_t done)
{
    struct se_ble_request req = { .type = request_type, .slot = slot };
    bool is_challenge = request_type == SE_BLE_CMD_CHALLENGE;

    if ((!is_challenge && request_type != SE_BLE_CMD_PUBKEY) || slot >= SE_BLE_SLOT_COUNT ||
        done == NULL || (challenge != NULL) != is_challenge) {
        return SE_BLE_STATUS_BAD_REQUEST;
    }
    /* The same single slot as a Bluetooth request: the element does one
     * thing at a time, whoever asked. */
    if (!atomic_cas(&busy, 0, 1)) {
        return SE_BLE_STATUS_BUSY;
    }
    if (is_challenge) {
        memcpy(req.challenge, challenge, SE_BLE_CHALLENGE_LEN);
    }
    pending_conn = NULL;
    pending_done = done;
    pending = req;
    if (k_work_submit_to_queue(&se_workq, &se_work) < 0) {
        pending_done = NULL;
        atomic_clear(&busy);
        return SE_BLE_STATUS_ELEMENT_ERROR;
    }
    return SE_BLE_STATUS_OK;
}

static int se_service_init(void)
{
    k_work_queue_init(&se_workq);
    k_work_queue_start(&se_workq, se_workq_stack, K_THREAD_STACK_SIZEOF(se_workq_stack),
                       SE_WORKQ_PRIORITY, NULL);
    k_thread_name_set(&se_workq.thread, "se_service");
    k_work_init(&se_work, se_work_fn);
    return 0;
}

SYS_INIT(se_service_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
