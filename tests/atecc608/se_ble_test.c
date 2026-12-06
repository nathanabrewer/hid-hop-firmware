/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host test for the secure element's Bluetooth payloads (src/se_ble_proto.c).
 * Built and run by scripts/check_atecc.sh with the system compiler.
 *
 * The layouts checked here are the ones in docs/SECURE-ELEMENT-BLE.md; the
 * phone app is written against the same document, so a change that makes
 * this test fail is a change to the contract.
 *
 * Where the expected bytes come from:
 * - Frame layouts: written out by hand from the document's tables.
 * - Challenge digests: computed with Python's hashlib over the message bytes
 *   listed in the document and pasted here as constants. The SHA-256 below is
 *   a plain reference implementation used only by this test (the firmware
 *   uses TinyCrypt); it is checked first against the FIPS 180-2 "abc" vector.
 * - Element reports: SYNTHETIC, in the shape the driver produces.
 */
#include "se_ble_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond) \
    do { \
        checks++; \
        if (!(cond)) { \
            failures++; \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        } \
    } while (0)

static void check_bytes(const char *what, const uint8_t *got, const uint8_t *want, size_t n)
{
    checks++;
    if (memcmp(got, want, n) != 0) {
        failures++;
        printf("FAIL %s:\n  got ", what);
        for (size_t i = 0; i < n; i++) { printf(" %02X", got[i]); }
        printf("\n  want");
        for (size_t i = 0; i < n; i++) { printf(" %02X", want[i]); }
        printf("\n");
    }
}

static void print_hex(const char *label, const uint8_t *bytes, size_t n)
{
    printf("  %s", label);
    for (size_t i = 0; i < n; i++) { printf("%02x", bytes[i]); }
    printf("\n");
}

#include "ref_sha256.h"

static bool failing_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    (void)data; (void)len; (void)out;
    return false;
}

/* ---- fixtures ---- */

static const uint8_t SERIAL[ATECC608_SERIAL_LEN] = {
    0x01, 0x23, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0xEE,
};

/* A blank ATECC608B as the driver reports it. */
static struct atecc608_report blank_report(void)
{
    struct atecc608_report r;

    memset(&r, 0, sizeof(r));
    r.present = true;
    r.error = ATECC608_OK;
    r.have_revision = true;
    r.revision[2] = 0x60;
    r.revision[3] = 0x03;
    r.have_config = true;
    memcpy(r.config.serial, SERIAL, sizeof(SERIAL));
    r.config.i2c_addr = ATECC608_DEFAULT_ADDR_BYTE;
    r.config.lock_value = ATECC608_UNLOCKED;
    r.config.lock_config = ATECC608_UNLOCKED;
    r.config.slot_locked = 0xFFFF;
    for (size_t i = 0; i < 32; i++) { r.config_sha256[i] = (uint8_t)(0xA0 + i); }
    r.random = ATECC608_RANDOM_TEST_PATTERN;
    return r;
}

/* ---- tests ---- */

static void test_numbers(void)
{
    /* The numbers in the document. */
    CHECK(SE_BLE_CMD_INFO == 0xE8 && SE_BLE_CMD_INFO_RESP == 0xE9);
    CHECK(SE_BLE_CMD_CHALLENGE == 0xEA && SE_BLE_CMD_CHALLENGE_RESP == 0xEB);
    CHECK(SE_BLE_CMD_PUBKEY == 0xEC && SE_BLE_CMD_PUBKEY_RESP == 0xED);
    CHECK(SE_BLE_STATUS_OK == 0 && SE_BLE_STATUS_NO_ELEMENT == 1);
    CHECK(SE_BLE_STATUS_NOT_PROVISIONED == 2 && SE_BLE_STATUS_BUSY == 3);
    CHECK(SE_BLE_STATUS_DECLINED == 4 && SE_BLE_STATUS_ELEMENT_ERROR == 5);
    CHECK(SE_BLE_STATUS_BAD_REQUEST == 6);
    CHECK(se_ble_response_type(0xE8) == 0xE9);
    CHECK(se_ble_response_type(0xEA) == 0xEB);
    CHECK(se_ble_response_type(0xEC) == 0xED);
    /* Only the three requests have a response; a response is not a request. */
    for (unsigned t = 0; t < 256; t++) {
        if (t != 0xE8 && t != 0xEA && t != 0xEC) {
            CHECK(se_ble_response_type((uint8_t)t) == 0);
        }
    }
    /* Every frame fits one notification on a link with ATT MTU 65. */
    CHECK(SE_BLE_HEADER_LEN + SE_BLE_INFO_PAYLOAD_LEN <= SE_BLE_NOTIFY_MAX);
    CHECK(SE_BLE_HEADER_LEN + SE_BLE_PART_PAYLOAD_LEN <= SE_BLE_NOTIFY_MAX);
    CHECK(SE_BLE_HEADER_LEN + SE_BLE_PART_PAYLOAD_LEN <= SE_BLE_FRAME_MAX);
    for (int s = -1; s < 16; s++) {
        const char *text = se_ble_status_str((enum se_ble_status)s);

        CHECK(text != NULL && strchr(text, '"') == NULL && strchr(text, '\\') == NULL);
    }
}

static void test_parse_requests(void)
{
    struct se_ble_request req;
    uint8_t frame[2 + 1 + 32 + 2];

    /* Info: no payload. */
    frame[0] = 0xE8; frame[1] = 0;
    CHECK(se_ble_parse_request(frame, 2, &req) == SE_BLE_STATUS_OK);
    CHECK(req.type == 0xE8 && req.slot == SE_BLE_SLOT_NONE);
    /* Info with a payload, or with a header that disagrees. */
    frame[1] = 1; frame[2] = 0;
    CHECK(se_ble_parse_request(frame, 3, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(req.type == 0xE8 && req.slot == SE_BLE_SLOT_NONE);
    frame[1] = 1;
    CHECK(se_ble_parse_request(frame, 2, &req) == SE_BLE_STATUS_BAD_REQUEST);
    frame[1] = 0;
    CHECK(se_ble_parse_request(frame, 3, &req) == SE_BLE_STATUS_BAD_REQUEST);

    /* Challenge: slot and 32 bytes. */
    frame[0] = 0xEA; frame[1] = 33; frame[2] = 5;
    for (size_t i = 0; i < 32; i++) { frame[3 + i] = (uint8_t)(0x40 + i); }
    CHECK(se_ble_parse_request(frame, 35, &req) == SE_BLE_STATUS_OK);
    CHECK(req.type == 0xEA && req.slot == 5);
    check_bytes("challenge copied", req.challenge, &frame[3], 32);
    /* Every slot 0..15 is accepted, nothing above. */
    for (unsigned slot = 0; slot < 256; slot++) {
        frame[2] = (uint8_t)slot;
        CHECK((se_ble_parse_request(frame, 35, &req) == SE_BLE_STATUS_OK) == (slot < 16));
        CHECK(req.slot == slot);
    }
    frame[2] = 5;
    /* One byte short, one byte long, header disagreeing, header only. */
    frame[1] = 32;
    CHECK(se_ble_parse_request(frame, 34, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(req.type == 0xEA && req.slot == 5);
    /* A refused request leaves no challenge bytes behind. */
    {
        static const uint8_t zero[32];

        check_bytes("no challenge on refusal", req.challenge, zero, 32);
    }
    frame[1] = 34;
    CHECK(se_ble_parse_request(frame, 36, &req) == SE_BLE_STATUS_BAD_REQUEST);
    frame[1] = 33;
    CHECK(se_ble_parse_request(frame, 36, &req) == SE_BLE_STATUS_BAD_REQUEST);
    frame[1] = 34;
    CHECK(se_ble_parse_request(frame, 35, &req) == SE_BLE_STATUS_BAD_REQUEST);
    frame[1] = 0;
    CHECK(se_ble_parse_request(frame, 2, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(req.type == 0xEA && req.slot == SE_BLE_SLOT_NONE);

    /* Public key: slot only. */
    frame[0] = 0xEC; frame[1] = 1; frame[2] = 15;
    CHECK(se_ble_parse_request(frame, 3, &req) == SE_BLE_STATUS_OK);
    CHECK(req.type == 0xEC && req.slot == 15);
    frame[2] = 16;
    CHECK(se_ble_parse_request(frame, 3, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(req.slot == 16);
    frame[2] = 0; frame[1] = 2;
    CHECK(se_ble_parse_request(frame, 4, &req) == SE_BLE_STATUS_BAD_REQUEST);
    frame[1] = 0;
    CHECK(se_ble_parse_request(frame, 2, &req) == SE_BLE_STATUS_BAD_REQUEST);

    /* Not a request at all. */
    frame[0] = 0xE9; frame[1] = 0;
    CHECK(se_ble_parse_request(frame, 2, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(req.type == 0);
    frame[0] = 0xE8;
    CHECK(se_ble_parse_request(frame, 1, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(se_ble_parse_request(frame, 0, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(se_ble_parse_request(NULL, 2, &req) == SE_BLE_STATUS_BAD_REQUEST);
    CHECK(se_ble_parse_request(frame, 2, NULL) == SE_BLE_STATUS_BAD_REQUEST);
}

static void test_element_status(void)
{
    struct atecc608_report r = blank_report();

    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_OK);
    CHECK(se_ble_element_status(NULL) == SE_BLE_STATUS_ELEMENT_ERROR);

    /* Nothing answered: no element. */
    memset(&r, 0, sizeof(r));
    r.error = ATECC608_ERR_NO_WAKE;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_NO_ELEMENT);
    r.error = ATECC608_ERR_BAD_WAKE;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_NO_ELEMENT);
    /* The bus itself failed: an error, not an absence. */
    r.error = ATECC608_ERR_BUS_TIMEOUT;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_ELEMENT_ERROR);
    r.error = ATECC608_ERR_BUS_NOT_READY;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_ELEMENT_ERROR);

    /* A part answered and then something failed. */
    r = blank_report();
    r.error = ATECC608_ERR_CRC;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_ELEMENT_ERROR);
    r = blank_report();
    r.have_config = false;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_ELEMENT_ERROR);
    memset(&r, 0, sizeof(r));
    r.present = true;
    r.error = ATECC608_ERR_SELF_TEST;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_ELEMENT_ERROR);

    /* A failed generator check does not undo the identification. */
    r = blank_report();
    r.random = ATECC608_RANDOM_ERROR;
    CHECK(se_ble_element_status(&r) == SE_BLE_STATUS_OK);
}

static void test_info_resp(void)
{
    struct atecc608_report r = blank_report();
    uint8_t frame[SE_BLE_FRAME_MAX];
    uint8_t want[50];

    /* Blank part, no challenge key: the whole frame, byte for byte. */
    memset(want, 0, sizeof(want));
    want[0] = 0xE9; want[1] = 48;
    want[2] = 0x00;                   /* status */
    want[3] = 0x29;                   /* present | expected blank | test pattern */
    want[4 + 2] = 0x60; want[4 + 3] = 0x03;
    memcpy(&want[8], SERIAL, 9);
    for (size_t i = 0; i < 32; i++) { want[17 + i] = (uint8_t)(0xA0 + i); }
    want[49] = 0xFF;
    memset(frame, 0x5A, sizeof(frame));
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, SE_BLE_SLOT_NONE) == 50);
    check_bytes("info, blank part", frame, want, 50);
    CHECK((frame[3] & SE_BLE_FLAG_CHALLENGE_KEY) == 0);

    /* Each flag on its own bit. */
    r = blank_report();
    r.config.config_locked = true;
    r.config.data_locked = true;
    r.random = ATECC608_RANDOM_VARIED;
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, SE_BLE_SLOT_NONE) == 50);
    CHECK(frame[3] == 0x07); /* present | configuration locked | data locked */
    r.config.data_locked = false;
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, SE_BLE_SLOT_NONE) == 50);
    CHECK(frame[3] == 0x03);
    r = blank_report();
    r.random = ATECC608_RANDOM_ERROR;
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, SE_BLE_SLOT_NONE) == 50);
    CHECK(frame[3] == 0x01);
    r = blank_report();
    r.revision[3] = 0x02; /* a 608A is present but is not the expected part */
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, SE_BLE_SLOT_NONE) == 50);
    CHECK(frame[3] == 0x21);

    /* The challenge-key flag and slot move together, and only for a real slot. */
    r = blank_report();
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, 3) == 50);
    CHECK((frame[3] & SE_BLE_FLAG_CHALLENGE_KEY) != 0 && frame[49] == 3);
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, &r, 16) == 50);
    CHECK((frame[3] & SE_BLE_FLAG_CHALLENGE_KEY) == 0 && frame[49] == 0xFF);

    /* Any other status: nothing about the element leaks into the frame. */
    for (int s = 1; s <= 6; s++) {
        memset(want, 0, sizeof(want));
        want[0] = 0xE9; want[1] = 48; want[2] = (uint8_t)s; want[49] = 0xFF;
        memset(frame, 0x5A, sizeof(frame));
        r = blank_report();
        CHECK(se_ble_build_info_resp(frame, (enum se_ble_status)s, &r, 3) == 50);
        check_bytes("info, not ok", frame, want, 50);
        memset(frame, 0x5A, sizeof(frame));
        CHECK(se_ble_build_info_resp(frame, (enum se_ble_status)s, NULL, SE_BLE_SLOT_NONE) == 50);
        check_bytes("info, not ok, no report", frame, want, 50);
    }
    /* OK without a report cannot be built as OK. */
    CHECK(se_ble_build_info_resp(frame, SE_BLE_STATUS_OK, NULL, SE_BLE_SLOT_NONE) == 50);
    CHECK(frame[2] == SE_BLE_STATUS_ELEMENT_ERROR && frame[3] == 0);
}

static void test_keyed_resp(void)
{
    uint8_t frame[SE_BLE_FRAME_MAX];
    uint8_t half[32];

    for (size_t i = 0; i < 32; i++) { half[i] = (uint8_t)(0xC0 + i); }

    /* What the firmware answers today. */
    {
        static const uint8_t want_challenge[] = { 0xEB, 0x02, 0x02, 0x00 };
        static const uint8_t want_pubkey[] = { 0xED, 0x02, 0x02, 0x07 };
        static const uint8_t want_absent[] = { 0xEB, 0x02, 0x01, 0x00 };
        static const uint8_t want_bad[] = { 0xEB, 0x02, 0x06, 0xFF };

        CHECK(se_ble_build_short_resp(frame, 0xEB, SE_BLE_STATUS_NOT_PROVISIONED, 0) == 4);
        check_bytes("challenge, not provisioned", frame, want_challenge, 4);
        CHECK(se_ble_build_short_resp(frame, 0xED, SE_BLE_STATUS_NOT_PROVISIONED, 7) == 4);
        check_bytes("public key, not provisioned", frame, want_pubkey, 4);
        CHECK(se_ble_build_short_resp(frame, 0xEB, SE_BLE_STATUS_NO_ELEMENT, 0) == 4);
        check_bytes("challenge, no element", frame, want_absent, 4);
        CHECK(se_ble_build_short_resp(frame, 0xEB, SE_BLE_STATUS_BAD_REQUEST, 0xFF) == 4);
        check_bytes("challenge, bad request", frame, want_bad, 4);
    }
    /* A short frame never says OK, and exists only for the two keyed types. */
    CHECK(se_ble_build_short_resp(frame, 0xEB, SE_BLE_STATUS_OK, 0) == 4);
    CHECK(frame[2] == SE_BLE_STATUS_ELEMENT_ERROR);
    CHECK(se_ble_build_short_resp(frame, 0xE9, SE_BLE_STATUS_BUSY, 0) == 0);
    CHECK(se_ble_build_short_resp(frame, 0xEA, SE_BLE_STATUS_BUSY, 0) == 0);

    /* A successful answer: two frames of one half each. */
    {
        uint8_t want[37] = { 0xEB, 35, 0x00, 0x04, 0x01 };

        memcpy(&want[5], half, 32);
        memset(frame, 0x5A, sizeof(frame));
        CHECK(se_ble_build_part_resp(frame, 0xEB, 4, 1, half) == 37);
        check_bytes("challenge, second half", frame, want, 37);
        want[0] = 0xED; want[4] = 0x00;
        CHECK(se_ble_build_part_resp(frame, 0xED, 4, 0, half) == 37);
        check_bytes("public key, first half", frame, want, 37);
    }
    CHECK(se_ble_build_part_resp(frame, 0xEB, 4, 2, half) == 0);
    CHECK(se_ble_build_part_resp(frame, 0xEB, 16, 0, half) == 0);
    CHECK(se_ble_build_part_resp(frame, 0xE9, 4, 0, half) == 0);
    CHECK(se_ble_build_part_resp(frame, 0xEB, 4, 0, NULL) == 0);
}

static void test_digest(void)
{
    uint8_t digest[32];

    /* The reference hash itself, against FIPS 180-2 appendix B.1. */
    {
        static const uint8_t abc[] = { 'a', 'b', 'c' };
        static const uint8_t want[32] = {
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE,
            0x5D, 0xAE, 0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
            0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
        };

        CHECK(ref_sha256(abc, sizeof(abc), digest));
        check_bytes("sha256(abc)", digest, want, 32);
    }

    /* Known answer 1: slot 0, challenge 00 01 .. 1f. */
    {
        static const uint8_t want_msg[SE_BLE_CHALLENGE_MSG_LEN] = {
            'H', 'I', 'D', '-', 'H', 'O', 'P', ' ', 'S', 'E', ' ', 'c', 'h', 'a', 'l', 'l',
            'e', 'n', 'g', 'e', ' ', 'v', '1',
            0x01, 0x23, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0xEE,
            0x00,
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
            0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        };
        static const uint8_t want[32] = {
            0x97, 0xE9, 0x23, 0x49, 0x7D, 0x54, 0xFA, 0xAB, 0xC6, 0x0C, 0x7E, 0xE7,
            0xBF, 0x16, 0x46, 0x18, 0xA1, 0x59, 0x4D, 0x2C, 0x40, 0x36, 0xC7, 0x4E,
            0x12, 0x94, 0x1F, 0xB0, 0xFA, 0x58, 0xFC, 0xA9,
        };
        uint8_t challenge[32];
        uint8_t msg[SE_BLE_CHALLENGE_MSG_LEN];

        for (size_t i = 0; i < 32; i++) { challenge[i] = (uint8_t)i; }
        CHECK(SE_BLE_CHALLENGE_MSG_LEN == 65);
        se_ble_challenge_message(SERIAL, 0, challenge, msg);
        check_bytes("challenge message", msg, want_msg, sizeof(msg));
        CHECK(se_ble_challenge_digest(ref_sha256, SERIAL, 0, challenge, digest));
        check_bytes("challenge digest, vector 1", digest, want, 32);

        printf("challenge digest test vector 1:\n");
        printf("  prefix    \"%s\" (23 bytes, no terminator)\n", SE_BLE_CHALLENGE_PREFIX);
        print_hex("serial    ", SERIAL, sizeof(SERIAL));
        printf("  slot      00\n");
        print_hex("challenge ", challenge, sizeof(challenge));
        print_hex("message   ", msg, sizeof(msg));
        print_hex("digest    ", digest, sizeof(digest));

        /* Every input changes the digest. */
        uint8_t other[32];
        uint8_t serial2[ATECC608_SERIAL_LEN];

        CHECK(se_ble_challenge_digest(ref_sha256, SERIAL, 1, challenge, other));
        CHECK(memcmp(other, digest, 32) != 0);
        memcpy(serial2, SERIAL, sizeof(serial2));
        serial2[8] ^= 0x01;
        CHECK(se_ble_challenge_digest(ref_sha256, serial2, 0, challenge, other));
        CHECK(memcmp(other, digest, 32) != 0);
        challenge[31] ^= 0x80;
        CHECK(se_ble_challenge_digest(ref_sha256, SERIAL, 0, challenge, other));
        CHECK(memcmp(other, digest, 32) != 0);
    }

    /* Known answer 2: slot 15, challenge ff x 32. */
    {
        static const uint8_t want[32] = {
            0x04, 0xC8, 0x2B, 0xBD, 0x4F, 0x5E, 0x76, 0x2C, 0x70, 0x62, 0xA9, 0x6A,
            0x8A, 0x8F, 0x74, 0x3B, 0x3F, 0x91, 0xA9, 0x66, 0x8A, 0x3A, 0xA6, 0x0B,
            0x4D, 0xBD, 0xAB, 0x6A, 0x54, 0xA2, 0x18, 0xC4,
        };
        uint8_t challenge[32];

        memset(challenge, 0xFF, sizeof(challenge));
        CHECK(se_ble_challenge_digest(ref_sha256, SERIAL, 15, challenge, digest));
        check_bytes("challenge digest, vector 2", digest, want, 32);

        /* Refusals: a slot that does not exist, a missing input, a hash
         * that reports failure. */
        CHECK(!se_ble_challenge_digest(ref_sha256, SERIAL, 16, challenge, digest));
        CHECK(!se_ble_challenge_digest(NULL, SERIAL, 0, challenge, digest));
        CHECK(!se_ble_challenge_digest(ref_sha256, NULL, 0, challenge, digest));
        CHECK(!se_ble_challenge_digest(ref_sha256, SERIAL, 0, NULL, digest));
        CHECK(!se_ble_challenge_digest(ref_sha256, SERIAL, 0, challenge, NULL));
        CHECK(!se_ble_challenge_digest(failing_sha256, SERIAL, 0, challenge, digest));
    }
}

static void test_hex(void)
{
    static const uint8_t want[4] = { 0x00, 0xAB, 0xCD, 0x9F };
    uint8_t out[4];

    CHECK(se_ble_parse_hex("00abCD9f\"}", out, 4));
    check_bytes("hex", out, want, 4);
    CHECK(!se_ble_parse_hex("00abCD9f", out, 4));    /* not closed */
    CHECK(!se_ble_parse_hex("00abCD9f0\"", out, 4)); /* too long */
    CHECK(!se_ble_parse_hex("00abCD\"", out, 4));    /* too short */
    CHECK(!se_ble_parse_hex("00abCD9\"", out, 4));   /* odd */
    CHECK(!se_ble_parse_hex("00abCDg0\"", out, 4));  /* not hex */
    CHECK(!se_ble_parse_hex("", out, 4));
    CHECK(!se_ble_parse_hex(NULL, out, 4));
    CHECK(!se_ble_parse_hex("00\"", NULL, 1));
}

int main(void)
{
    test_numbers();
    test_parse_requests();
    test_element_status();
    test_info_resp();
    test_keyed_resp();
    test_digest();
    test_hex();
    if (failures != 0) {
        printf("secure element BLE payload test: %d of %d checks FAILED\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("secure element BLE payload test: %d checks passed\n", checks);
    return EXIT_SUCCESS;
}
