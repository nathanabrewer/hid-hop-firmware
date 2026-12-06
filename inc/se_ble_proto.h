/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element over Bluetooth: payload layouts with no hardware dependency.
 *
 * The contract is docs/SECURE-ELEMENT-BLE.md; this file is its firmware half.
 * Everything here is pure computation (request validation, response frames,
 * the bytes a challenge signature covers), so it is compiled both into the
 * firmware and into a host test (scripts/check_atecc.sh). The phone app
 * implements the same document independently, which is why the layouts and
 * the digest are pinned by tests here and not left to the handler.
 *
 * Nothing in this file talks to the element, and nothing in it is secret:
 * every field of every frame is public.
 */
#ifndef SE_BLE_PROTO_H
#define SE_BLE_PROTO_H

#include "atecc608_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Frame types. protocol.h carries the same numbers in command_type_t; the
 * firmware build asserts that the two agree. */
#define SE_BLE_CMD_INFO           0xE8
#define SE_BLE_CMD_INFO_RESP      0xE9
#define SE_BLE_CMD_CHALLENGE      0xEA
#define SE_BLE_CMD_CHALLENGE_RESP 0xEB
#define SE_BLE_CMD_PUBKEY         0xEC
#define SE_BLE_CMD_PUBKEY_RESP    0xED

enum se_ble_status {
    SE_BLE_STATUS_OK = 0,
    SE_BLE_STATUS_NO_ELEMENT = 1,      /* not fitted, or nothing answered */
    SE_BLE_STATUS_NOT_PROVISIONED = 2, /* the element holds no challenge key */
    SE_BLE_STATUS_BUSY = 3,            /* an earlier request is still running */
    SE_BLE_STATUS_DECLINED = 4,        /* the required button press did not come */
    SE_BLE_STATUS_ELEMENT_ERROR = 5,   /* element or bus error */
    SE_BLE_STATUS_BAD_REQUEST = 6,     /* length or slot */
};

/* Flags byte of the info response, by bit number. */
#define SE_BLE_FLAG_PRESENT        (1u << 0)
#define SE_BLE_FLAG_CONFIG_LOCKED  (1u << 1)
#define SE_BLE_FLAG_DATA_LOCKED    (1u << 2)
#define SE_BLE_FLAG_EXPECTED_BLANK (1u << 3)
#define SE_BLE_FLAG_CHALLENGE_KEY  (1u << 4)
#define SE_BLE_FLAG_TEST_PATTERN   (1u << 5)

#define SE_BLE_HEADER_LEN 2    /* type, payload length */
#define SE_BLE_SLOT_COUNT 16   /* the element has key slots 0..15 */
#define SE_BLE_SLOT_NONE 0xFF  /* "no slot": no challenge key, or none given */
#define SE_BLE_CHALLENGE_LEN 32
#define SE_BLE_DIGEST_LEN 32
#define SE_BLE_HALF_LEN 32     /* r or s; X or Y */

#define SE_BLE_INFO_PAYLOAD_LEN 48
#define SE_BLE_SHORT_PAYLOAD_LEN 2 /* status, slot */
#define SE_BLE_PART_PAYLOAD_LEN (3 + SE_BLE_HALF_LEN) /* status, slot, part, half */

/* The response characteristic carries at most 62 bytes: the build fixes the
 * ATT MTU at 65 (the L2CAP transmit MTU option; se_service.c asserts it) and
 * a notification spends 3 of them.
 * A 64-byte signature or public key plus status, slot and the frame header
 * is 68, so a successful challenge or public-key answer is sent as two
 * frames of one 32-byte half each. Every frame built here fits one
 * notification; the host test checks that against this constant. */
#define SE_BLE_NOTIFY_MAX 62
#define SE_BLE_FRAME_MAX (SE_BLE_HEADER_LEN + SE_BLE_INFO_PAYLOAD_LEN)

struct se_ble_request {
    uint8_t type;                            /* SE_BLE_CMD_INFO / _CHALLENGE / _PUBKEY */
    uint8_t slot;                            /* SE_BLE_SLOT_NONE when the request carries none */
    uint8_t challenge[SE_BLE_CHALLENGE_LEN]; /* CHALLENGE only, otherwise zero */
};

/* Validates one whole frame as received (header included) and fills `req`.
 * Returns SE_BLE_STATUS_OK or SE_BLE_STATUS_BAD_REQUEST. `req` is always
 * filled far enough to build the refusal: its type is the frame's, and its
 * slot is the slot byte if the frame had one. A frame whose type is not one
 * of the three requests is a bad request with type 0. */
enum se_ble_status se_ble_parse_request(const uint8_t *frame, size_t len,
                                        struct se_ble_request *req);

/* The response type that answers `request_type`, or 0. */
uint8_t se_ble_response_type(uint8_t request_type);

/* What one identification pass says about the element, in protocol terms:
 * OK (present and fully read), NO_ELEMENT (nothing answered the wake), or
 * ELEMENT_ERROR (the bus itself failed, or a part answered and then an
 * exchange failed). */
enum se_ble_status se_ble_element_status(const struct atecc608_report *report);

/* Info response. With a status other than OK every field after it is zero,
 * except challenge_slot, which is SE_BLE_SLOT_NONE whenever the challenge-key
 * flag is clear. `challenge_slot` is the slot holding a provisioned challenge
 * key, or SE_BLE_SLOT_NONE; anything outside 0..15 counts as none. `report`
 * may be NULL when status is not OK. Returns the frame length. */
size_t se_ble_build_info_resp(uint8_t frame[SE_BLE_FRAME_MAX], enum se_ble_status status,
                              const struct atecc608_report *report, uint8_t challenge_slot);

/* The whole answer to a challenge or public-key request that did not
 * succeed: status and slot. `status` must not be OK (OK is answered with two
 * part frames); OK is sent as ELEMENT_ERROR so that a caller's mistake can
 * never read as success. Returns the frame length, or 0 for a response type
 * that has no such frame. */
size_t se_ble_build_short_resp(uint8_t frame[SE_BLE_FRAME_MAX], uint8_t response_type,
                               enum se_ble_status status, uint8_t slot);

/* One half of a successful answer: part 0 is r (or X), part 1 is s (or Y).
 * Returns the frame length, or 0 for a bad response type, slot or part. */
size_t se_ble_build_part_resp(uint8_t frame[SE_BLE_FRAME_MAX], uint8_t response_type,
                              uint8_t slot, uint8_t part,
                              const uint8_t half[SE_BLE_HALF_LEN]);

/* What a challenge signature covers. The element is never asked to sign
 * bytes a caller chose freely: the message is a fixed prefix, this
 * element's serial number, the slot and the challenge, and the element
 * signs its SHA-256. */
#define SE_BLE_CHALLENGE_PREFIX "HID-HOP SE challenge v1"
#define SE_BLE_CHALLENGE_PREFIX_LEN 23
#define SE_BLE_CHALLENGE_MSG_LEN \
    (SE_BLE_CHALLENGE_PREFIX_LEN + ATECC608_SERIAL_LEN + 1 + SE_BLE_CHALLENGE_LEN)

void se_ble_challenge_message(const uint8_t serial[ATECC608_SERIAL_LEN], uint8_t slot,
                              const uint8_t challenge[SE_BLE_CHALLENGE_LEN],
                              uint8_t msg[SE_BLE_CHALLENGE_MSG_LEN]);

/* SHA-256 is supplied by the caller (TinyCrypt on the device, a reference
 * implementation in the host test) so this file stays free of dependencies. */
typedef bool (*se_ble_sha256_fn)(const uint8_t *data, size_t len,
                                 uint8_t out[SE_BLE_DIGEST_LEN]);

bool se_ble_challenge_digest(se_ble_sha256_fn sha256,
                             const uint8_t serial[ATECC608_SERIAL_LEN], uint8_t slot,
                             const uint8_t challenge[SE_BLE_CHALLENGE_LEN],
                             uint8_t digest[SE_BLE_DIGEST_LEN]);

/* Reads exactly `n` bytes written as 2n hex digits followed by a closing
 * double quote, as in a console line. False for anything else. */
bool se_ble_parse_hex(const char *text, uint8_t *out, size_t n);

/* Short fixed text for a status, safe inside a JSON string. */
const char *se_ble_status_str(enum se_ble_status status);

#endif /* SE_BLE_PROTO_H */
