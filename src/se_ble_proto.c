/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element over Bluetooth: payload layouts. See se_ble_proto.h and
 * docs/SECURE-ELEMENT-BLE.md. No hardware or operating-system dependency:
 * this file is also compiled and tested on the host.
 */
#include "se_ble_proto.h"

#include <string.h>

uint8_t se_ble_response_type(uint8_t request_type)
{
    switch (request_type) {
    case SE_BLE_CMD_INFO:
        return SE_BLE_CMD_INFO_RESP;
    case SE_BLE_CMD_CHALLENGE:
        return SE_BLE_CMD_CHALLENGE_RESP;
    case SE_BLE_CMD_PUBKEY:
        return SE_BLE_CMD_PUBKEY_RESP;
    default:
        return 0;
    }
}

enum se_ble_status se_ble_parse_request(const uint8_t *frame, size_t len,
                                        struct se_ble_request *req)
{
    if (req == NULL) {
        return SE_BLE_STATUS_BAD_REQUEST;
    }
    memset(req, 0, sizeof(*req));
    req->slot = SE_BLE_SLOT_NONE;
    if (frame == NULL || len < SE_BLE_HEADER_LEN || se_ble_response_type(frame[0]) == 0) {
        return SE_BLE_STATUS_BAD_REQUEST;
    }
    req->type = frame[0];

    size_t payload_len = len - SE_BLE_HEADER_LEN;
    size_t want = req->type == SE_BLE_CMD_INFO ? 0
                : req->type == SE_BLE_CMD_PUBKEY ? 1
                : 1 + SE_BLE_CHALLENGE_LEN;

    /* Echo the slot byte whenever one arrived, so that a refusal can be
     * matched to the request that caused it. */
    if (want > 0 && payload_len > 0) {
        req->slot = frame[SE_BLE_HEADER_LEN];
    }
    /* Exact lengths only, and the header must agree with what arrived: a
     * frame that is longer than the layout is a different layout, not this
     * one with padding. */
    if (frame[1] != payload_len || payload_len != want) {
        return SE_BLE_STATUS_BAD_REQUEST;
    }
    if (want > 0 && req->slot >= SE_BLE_SLOT_COUNT) {
        return SE_BLE_STATUS_BAD_REQUEST;
    }
    if (req->type == SE_BLE_CMD_CHALLENGE) {
        memcpy(req->challenge, &frame[SE_BLE_HEADER_LEN + 1], SE_BLE_CHALLENGE_LEN);
    }
    return SE_BLE_STATUS_OK;
}

enum se_ble_status se_ble_element_status(const struct atecc608_report *report)
{
    if (report == NULL) {
        return SE_BLE_STATUS_ELEMENT_ERROR;
    }
    if (!report->present) {
        /* A bus that is not ready or is stuck is a fault of this board, not
         * the absence of a part, and is reported as one. Everything else
         * here means nothing recognisable answered the wake pulse. */
        if (report->error == ATECC608_ERR_BUS_NOT_READY ||
            report->error == ATECC608_ERR_BUS_TIMEOUT) {
            return SE_BLE_STATUS_ELEMENT_ERROR;
        }
        return SE_BLE_STATUS_NO_ELEMENT;
    }
    if (report->error != ATECC608_OK || !report->have_revision || !report->have_config) {
        return SE_BLE_STATUS_ELEMENT_ERROR;
    }
    return SE_BLE_STATUS_OK;
}

size_t se_ble_build_info_resp(uint8_t frame[SE_BLE_FRAME_MAX], enum se_ble_status status,
                              const struct atecc608_report *report, uint8_t challenge_slot)
{
    uint8_t *p = &frame[SE_BLE_HEADER_LEN];

    memset(frame, 0, SE_BLE_HEADER_LEN + SE_BLE_INFO_PAYLOAD_LEN);
    frame[0] = SE_BLE_CMD_INFO_RESP;
    frame[1] = SE_BLE_INFO_PAYLOAD_LEN;
    p[47] = SE_BLE_SLOT_NONE;

    if (status == SE_BLE_STATUS_OK && report == NULL) {
        status = SE_BLE_STATUS_ELEMENT_ERROR;
    }
    p[0] = (uint8_t)status;
    if (status != SE_BLE_STATUS_OK) {
        return SE_BLE_HEADER_LEN + SE_BLE_INFO_PAYLOAD_LEN;
    }

    uint8_t flags = SE_BLE_FLAG_PRESENT;

    if (report->config.config_locked) {
        flags |= SE_BLE_FLAG_CONFIG_LOCKED;
    }
    if (report->config.data_locked) {
        flags |= SE_BLE_FLAG_DATA_LOCKED;
    }
    if (atecc608_expected_blank(report, NULL)) {
        flags |= SE_BLE_FLAG_EXPECTED_BLANK;
    }
    if (challenge_slot < SE_BLE_SLOT_COUNT) {
        flags |= SE_BLE_FLAG_CHALLENGE_KEY;
        p[47] = challenge_slot;
    }
    if (report->random == ATECC608_RANDOM_TEST_PATTERN) {
        flags |= SE_BLE_FLAG_TEST_PATTERN;
    }
    p[1] = flags;
    memcpy(&p[2], report->revision, ATECC608_REVISION_LEN);
    memcpy(&p[6], report->config.serial, ATECC608_SERIAL_LEN);
    memcpy(&p[15], report->config_sha256, 32);
    return SE_BLE_HEADER_LEN + SE_BLE_INFO_PAYLOAD_LEN;
}

static bool is_keyed_response(uint8_t response_type)
{
    return response_type == SE_BLE_CMD_CHALLENGE_RESP || response_type == SE_BLE_CMD_PUBKEY_RESP;
}

size_t se_ble_build_short_resp(uint8_t frame[SE_BLE_FRAME_MAX], uint8_t response_type,
                               enum se_ble_status status, uint8_t slot)
{
    if (!is_keyed_response(response_type)) {
        return 0;
    }
    if (status == SE_BLE_STATUS_OK) {
        status = SE_BLE_STATUS_ELEMENT_ERROR;
    }
    frame[0] = response_type;
    frame[1] = SE_BLE_SHORT_PAYLOAD_LEN;
    frame[2] = (uint8_t)status;
    frame[3] = slot;
    return SE_BLE_HEADER_LEN + SE_BLE_SHORT_PAYLOAD_LEN;
}

size_t se_ble_build_part_resp(uint8_t frame[SE_BLE_FRAME_MAX], uint8_t response_type,
                              uint8_t slot, uint8_t part,
                              const uint8_t half[SE_BLE_HALF_LEN])
{
    if (!is_keyed_response(response_type) || slot >= SE_BLE_SLOT_COUNT || part > 1 ||
        half == NULL) {
        return 0;
    }
    frame[0] = response_type;
    frame[1] = SE_BLE_PART_PAYLOAD_LEN;
    frame[2] = SE_BLE_STATUS_OK;
    frame[3] = slot;
    frame[4] = part;
    memcpy(&frame[5], half, SE_BLE_HALF_LEN);
    return SE_BLE_HEADER_LEN + SE_BLE_PART_PAYLOAD_LEN;
}

void se_ble_challenge_message(const uint8_t serial[ATECC608_SERIAL_LEN], uint8_t slot,
                              const uint8_t challenge[SE_BLE_CHALLENGE_LEN],
                              uint8_t msg[SE_BLE_CHALLENGE_MSG_LEN])
{
    /* Fixed-width fields in a fixed order, so no two different inputs can
     * produce the same message. The prefix is copied without its string
     * terminator. */
    _Static_assert(sizeof(SE_BLE_CHALLENGE_PREFIX) - 1 == SE_BLE_CHALLENGE_PREFIX_LEN,
                   "prefix length");
    uint8_t *p = msg;

    memcpy(p, SE_BLE_CHALLENGE_PREFIX, SE_BLE_CHALLENGE_PREFIX_LEN);
    p += SE_BLE_CHALLENGE_PREFIX_LEN;
    memcpy(p, serial, ATECC608_SERIAL_LEN);
    p += ATECC608_SERIAL_LEN;
    *p++ = slot;
    memcpy(p, challenge, SE_BLE_CHALLENGE_LEN);
}

bool se_ble_challenge_digest(se_ble_sha256_fn sha256,
                             const uint8_t serial[ATECC608_SERIAL_LEN], uint8_t slot,
                             const uint8_t challenge[SE_BLE_CHALLENGE_LEN],
                             uint8_t digest[SE_BLE_DIGEST_LEN])
{
    uint8_t msg[SE_BLE_CHALLENGE_MSG_LEN];

    if (sha256 == NULL || serial == NULL || challenge == NULL || digest == NULL ||
        slot >= SE_BLE_SLOT_COUNT) {
        return false;
    }
    se_ble_challenge_message(serial, slot, challenge, msg);
    return sha256(msg, sizeof(msg), digest);
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

bool se_ble_parse_hex(const char *text, uint8_t *out, size_t n)
{
    if (text == NULL || out == NULL) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        /* A terminator in the first position stops the second lookup. */
        int hi = hex_digit(text[2 * i]);
        int lo = hi < 0 ? -1 : hex_digit(text[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return text[2 * n] == '"';
}

const char *se_ble_status_str(enum se_ble_status status)
{
    switch (status) {
    case SE_BLE_STATUS_OK:              return "ok";
    case SE_BLE_STATUS_NO_ELEMENT:      return "no secure element";
    case SE_BLE_STATUS_NOT_PROVISIONED: return "not provisioned";
    case SE_BLE_STATUS_BUSY:            return "busy";
    case SE_BLE_STATUS_DECLINED:        return "declined";
    case SE_BLE_STATUS_ELEMENT_ERROR:   return "element or bus error";
    case SE_BLE_STATUS_BAD_REQUEST:     return "bad request";
    default:                            return "unknown";
    }
}
