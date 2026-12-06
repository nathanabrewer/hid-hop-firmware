/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host test for the ATECC608 protocol logic (src/atecc608_proto.c).
 * Built and run by scripts/check_atecc.sh with the system compiler.
 *
 * Where the expected bytes come from:
 * - Wake response 04 11 33 43: ATECC608A datasheet, status 0x11 "after wake".
 *   Its last two bytes are the checksum of the first two, so it doubles as a
 *   checksum vector produced by the part itself.
 * - Command checksums: computed with a second, differently written
 *   implementation of the datasheet's CRC (reflected-input form, in Python)
 *   and pasted here as constants. 07 30 00 00 00 -> 03 5D for Info/Revision
 *   is also the frame commonly quoted for this part.
 * - Revision values: Microchip AN2237, table 1-1.
 * - Nonce, Sign and GenKey frames: the Sign and GenKey frames are the ones
 *   printed in docs/secure-element/DEV-CONFIG-01.md section E and confirmed
 *   by the review; the Nonce checksums were computed with the independent
 *   Python implementation in tests/atecc608/frames_check.py, which
 *   scripts/check_atecc.sh also runs against this program's --dump output.
 * - Configuration zones: SYNTHETIC, except where a test says it uses the
 *   reviewed image.
 */
#include "atecc608_proto.h"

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

/* Appends the checksum, low byte first, the way a response carries it. */
static void seal(uint8_t *group, size_t count)
{
    uint16_t crc = atecc608_crc16(group, count - 2);

    group[count - 2] = (uint8_t)(crc & 0xFF);
    group[count - 1] = (uint8_t)(crc >> 8);
}

static void test_crc(void)
{
    static const uint8_t wake[] = { 0x04, 0x11 };
    static const uint8_t info[] = { 0x07, 0x30, 0x00, 0x00, 0x00 };
    static const uint8_t random[] = { 0x07, 0x1B, 0x00, 0x00, 0x00 };
    static const uint8_t read0[] = { 0x07, 0x02, 0x80, 0x00, 0x00 };
    static const uint8_t rev_b[] = { 0x07, 0x00, 0x00, 0x60, 0x03 };

    CHECK(atecc608_crc16(wake, sizeof(wake)) == 0x4333);   /* wire: 33 43 */
    CHECK(atecc608_crc16(info, sizeof(info)) == 0x5D03);   /* wire: 03 5D */
    CHECK(atecc608_crc16(random, sizeof(random)) == 0xCD24); /* wire: 24 CD */
    CHECK(atecc608_crc16(read0, sizeof(read0)) == 0xAD09);  /* wire: 09 AD */
    CHECK(atecc608_crc16(rev_b, sizeof(rev_b)) == 0xBB83);  /* wire: 83 BB */
    CHECK(atecc608_crc16(wake, 0) == 0x0000);
}

/* Short form for the commands that take no data. */
static size_t build(enum atecc608_cmd cmd, uint8_t arg, uint8_t *frame)
{
    return atecc608_build_command(cmd, arg, NULL, 0, frame, ATECC608_CMD_FRAME_MAX);
}

static const uint8_t digest_ramp[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};
/* The first challenge digest vector of docs/SECURE-ELEMENT-BLE.md. */
static const uint8_t digest_vector[32] = {
    0x97, 0xe9, 0x23, 0x49, 0x7d, 0x54, 0xfa, 0xab, 0xc6, 0x0c, 0x7e, 0xe7, 0xbf, 0x16, 0x46, 0x18,
    0xa1, 0x59, 0x4d, 0x2c, 0x40, 0x36, 0xc7, 0x4e, 0x12, 0x94, 0x1f, 0xb0, 0xfa, 0x58, 0xfc, 0xa9,
};

static void test_frames(void)
{
    static const uint8_t info[] = { 0x03, 0x07, 0x30, 0x00, 0x00, 0x00, 0x03, 0x5D };
    static const uint8_t random[] = { 0x03, 0x07, 0x1B, 0x00, 0x00, 0x00, 0x24, 0xCD };
    static const uint8_t read[4][8] = {
        { 0x03, 0x07, 0x02, 0x80, 0x00, 0x00, 0x09, 0xAD },
        { 0x03, 0x07, 0x02, 0x80, 0x08, 0x00, 0x0A, 0x4D },
        { 0x03, 0x07, 0x02, 0x80, 0x10, 0x00, 0x0A, 0x1D },
        { 0x03, 0x07, 0x02, 0x80, 0x18, 0x00, 0x09, 0xFD },
    };
    /* DEV-CONFIG-01 section E; both confirmed by the review, section E. */
    static const uint8_t sign[] = { 0x03, 0x07, 0x41, 0xA0, 0x00, 0x00, 0x7B, 0x85 };
    static const uint8_t genkey_public[] = { 0x03, 0x07, 0x40, 0x00, 0x00, 0x00, 0x00, 0x05 };
    /* 03 27 16 43 00 00 <32 bytes> <crc>; checksums from the Python script. */
    static const uint8_t nonce_ramp_crc[] = { 0xD7, 0x6C };
    static const uint8_t nonce_vector_crc[] = { 0x3D, 0x09 };
    static const uint8_t nonce_head[] = { 0x03, 0x27, 0x16, 0x43, 0x00, 0x00 };
    uint8_t frame[ATECC608_CMD_FRAME_MAX];

    CHECK(build(ATECC608_CMD_INFO_REVISION, 0, frame) == 8);
    check_bytes("info frame", frame, info, 8);
    CHECK(build(ATECC608_CMD_RANDOM, 0, frame) == 8);
    check_bytes("random frame", frame, random, 8);
    for (uint8_t block = 0; block < 4; block++) {
        CHECK(build(ATECC608_CMD_READ_CONFIG_BLOCK, block, frame) == 8);
        check_bytes("read frame", frame, read[block], 8);
    }
    CHECK(build(ATECC608_CMD_SIGN_DIGEST, 0, frame) == 8);
    check_bytes("sign frame", frame, sign, 8);
    CHECK(build(ATECC608_CMD_GENKEY_PUBLIC, 0, frame) == 8);
    check_bytes("genkey public frame", frame, genkey_public, 8);

    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_ramp, 32, frame,
                                 sizeof(frame)) == 40);
    check_bytes("nonce head", frame, nonce_head, 6);
    check_bytes("nonce data", &frame[6], digest_ramp, 32);
    check_bytes("nonce crc", &frame[38], nonce_ramp_crc, 2);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_vector, 32, frame,
                                 sizeof(frame)) == 40);
    check_bytes("nonce head", frame, nonce_head, 6);
    check_bytes("nonce data", &frame[6], digest_vector, 32);
    check_bytes("nonce crc", &frame[38], nonce_vector_crc, 2);

    /* Refusals. */
    CHECK(build(ATECC608_CMD_READ_CONFIG_BLOCK, 4, frame) == 0);
    CHECK(build(ATECC608_CMD_INFO_REVISION, 1, frame) == 0);
    CHECK(build(ATECC608_CMD_RANDOM, 1, frame) == 0);
    CHECK(build(ATECC608_CMD_COUNT, 0, frame) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_INFO_REVISION, 0, NULL, 0, NULL, 8) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_INFO_REVISION, 0, NULL, 0, frame, 7) == 0);
    /* Sign and GenKey: slot 0 only. */
    for (unsigned int slot = 1; slot < 256; slot++) {
        CHECK(build(ATECC608_CMD_SIGN_DIGEST, (uint8_t)slot, frame) == 0);
        CHECK(build(ATECC608_CMD_GENKEY_PUBLIC, (uint8_t)slot, frame) == 0);
        CHECK(!atecc608_key_slot_allowed((uint8_t)slot));
    }
    CHECK(atecc608_key_slot_allowed(0));
    /* Nonce: 32 bytes exactly, no argument, and room for the frame. */
    CHECK(build(ATECC608_CMD_NONCE_DIGEST, 0, frame) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_ramp, 20, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_ramp, 31, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_ramp, 33, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 1, digest_ramp, 32, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, NULL, 32, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_NONCE_DIGEST, 0, digest_ramp, 32, frame, 39) == 0);
    /* A command without data refuses a buffer. */
    CHECK(atecc608_build_command(ATECC608_CMD_SIGN_DIGEST, 0, digest_ramp, 32, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_GENKEY_PUBLIC, 0, digest_ramp, 3, frame,
                                 sizeof(frame)) == 0);
    CHECK(atecc608_build_command(ATECC608_CMD_INFO_REVISION, 0, digest_ramp, 0, frame,
                                 sizeof(frame)) == 0);

    CHECK(atecc608_response_len(ATECC608_CMD_INFO_REVISION) == 7);
    CHECK(atecc608_response_len(ATECC608_CMD_READ_CONFIG_BLOCK) == 35);
    CHECK(atecc608_response_len(ATECC608_CMD_RANDOM) == 35);
    /* CryptoAuthLib calib_command.h: NONCE_RSP_SIZE_SHORT 4, SIGN_RSP_SIZE and
     * GENKEY_RSP_SIZE_LONG 64 data bytes + 3. */
    CHECK(atecc608_response_len(ATECC608_CMD_NONCE_DIGEST) == 4);
    CHECK(atecc608_response_len(ATECC608_CMD_SIGN_DIGEST) == 67);
    CHECK(atecc608_response_len(ATECC608_CMD_GENKEY_PUBLIC) == 67);
    CHECK(atecc608_response_len(ATECC608_CMD_COUNT) == 0);
    CHECK(atecc608_exec_ms(ATECC608_CMD_INFO_REVISION) >= 1);
    CHECK(atecc608_exec_ms(ATECC608_CMD_READ_CONFIG_BLOCK) >= 2);
    CHECK(atecc608_exec_ms(ATECC608_CMD_RANDOM) >= 23);
    /* CryptoAuthLib calib_execution.c, device_execution_time_608_m0. */
    CHECK(atecc608_exec_ms(ATECC608_CMD_NONCE_DIGEST) == 20);
    CHECK(atecc608_exec_ms(ATECC608_CMD_SIGN_DIGEST) == 115);
    CHECK(atecc608_exec_ms(ATECC608_CMD_GENKEY_PUBLIC) == 115);
    CHECK(atecc608_exec_ms(ATECC608_CMD_COUNT) == 0);
    CHECK(atecc608_poll_ms(ATECC608_CMD_COUNT) == 0);

    /* The signing sequence must finish inside one wake period: the element
     * cuts it off 0.7 s (minimum) after the wake. */
    uint32_t worst = 0;
    static const enum atecc608_cmd sequence[] = { ATECC608_CMD_RANDOM, ATECC608_CMD_NONCE_DIGEST,
                                                  ATECC608_CMD_SIGN_DIGEST };
    for (size_t i = 0; i < 3; i++) {
        worst += atecc608_exec_ms(sequence[i]) + atecc608_poll_ms(sequence[i]);
    }
    CHECK(worst < 500);
}

/*
 * The allow-list. Drives the frame builder with every command number from
 * well below zero to well past the table, every possible argument byte, and
 * a range of data lengths with and without a buffer, and records every
 * distinct command header that comes out. The driver has no other way to
 * compose a command, so this is the full set of commands the normal firmware
 * can put on the bus. It must be exactly:
 *
 *   30 00 0000        Info, revision
 *   02 80 0000/0008/0010/0018   Read, configuration zone, 32 bytes
 *   1B 00 0000        Random
 *   16 43 0000 + 32   Nonce, pass-through to the Message Digest Buffer
 *   41 A0 0000        Sign, external, from that buffer, slot 0
 *   40 00 0000        GenKey, public key of slot 0
 */
static void test_opcode_allow_list(void)
{
    static const struct { uint8_t op, p1, p2_lo, p2_hi, count; } allowed[] = {
        { 0x30, 0x00, 0x00, 0x00, 0x07 }, { 0x02, 0x80, 0x00, 0x00, 0x07 },
        { 0x02, 0x80, 0x08, 0x00, 0x07 }, { 0x02, 0x80, 0x10, 0x00, 0x07 },
        { 0x02, 0x80, 0x18, 0x00, 0x07 }, { 0x1B, 0x00, 0x00, 0x00, 0x07 },
        { 0x16, 0x43, 0x00, 0x00, 0x27 }, { 0x41, 0xA0, 0x00, 0x00, 0x07 },
        { 0x40, 0x00, 0x00, 0x00, 0x07 },
    };
    enum { ALLOWED = sizeof(allowed) / sizeof(allowed[0]) };
    static const size_t lengths[] = { 0, 1, 3, 4, 20, 31, 32, 33, 36, 64, 72, 255 };
    bool seen[ALLOWED] = { false };
    bool emitted[256] = { false };
    uint8_t data[256];
    unsigned int frames = 0;

    for (size_t i = 0; i < sizeof(data); i++) { data[i] = (uint8_t)(0x5A ^ i); }

    for (int cmd = -8; cmd < 600; cmd++) {
        for (unsigned int arg = 0; arg < 256; arg++) {
            for (size_t l = 0; l < 2 * sizeof(lengths) / sizeof(lengths[0]); l++) {
                /* Each length twice: with a buffer and with NULL. */
                size_t data_len = lengths[l / 2];
                const uint8_t *buf = (l & 1) ? NULL : data;
                uint8_t frame[80];

                memset(frame, 0xA5, sizeof(frame));

                size_t n = atecc608_build_command((enum atecc608_cmd)cmd, (uint8_t)arg, buf,
                                                  data_len, frame, sizeof(frame));

                if (n == 0) {
                    continue;
                }
                frames++;
                emitted[frame[2]] = true;
                CHECK(n == 8 || n == 40);
                CHECK(n <= ATECC608_CMD_FRAME_MAX);
                CHECK(frame[0] == 0x03);       /* command word address */
                CHECK(frame[1] == n - 1);
                CHECK(frame[n] == 0xA5);       /* nothing written past the frame */
                CHECK(atecc608_crc16(&frame[1], n - 3) ==
                      (uint16_t)(frame[n - 2] | (frame[n - 1] << 8)));

                bool known = false;

                for (size_t a = 0; a < ALLOWED; a++) {
                    if (frame[2] == allowed[a].op && frame[3] == allowed[a].p1 &&
                        frame[4] == allowed[a].p2_lo && frame[5] == allowed[a].p2_hi &&
                        frame[1] == allowed[a].count) {
                        seen[a] = true;
                        known = true;
                    }
                }
                if (!known) {
                    failures++;
                    printf("FAIL allow-list: built %02X %02X %02X %02X count %02X\n", frame[2],
                           frame[3], frame[4], frame[5], frame[1]);
                }
                checks++;

                switch (frame[2]) {
                case 0x02:
                    /* Zone byte: configuration zone, 32-byte read. Bits 0-1
                     * select the zone; anything but 00 would be OTP or data. */
                    CHECK((frame[3] & 0x03) == 0x00);
                    break;
                case 0x16:
                    /* Pass-through, 32 bytes, Message Digest Buffer; the data
                     * is the caller's 32 bytes, unchanged. */
                    CHECK(frame[3] == 0x43 && data_len == 32 && buf != NULL);
                    CHECK(memcmp(&frame[6], data, 32) == 0);
                    break;
                case 0x41:
                    CHECK(frame[3] == 0xA0 && arg == 0);
                    break;
                case 0x40:
                    /* Mode 00 exactly. Bit 2 would create a key; bits 3 and 4
                     * would write a digest to TempKey. */
                    CHECK(frame[3] == 0x00 && (frame[3] & 0x04) == 0 && arg == 0);
                    break;
                default:
                    break;
                }
            }
        }
    }
    /* Out of 1.9 million requests, nine are honoured: Info, Random, four
     * blocks, Sign and GenKey (each only with no buffer and length 0), and
     * Nonce (only with a buffer of exactly 32 bytes). */
    CHECK(frames == 9);
    for (size_t a = 0; a < ALLOWED; a++) {
        CHECK(seen[a]);
    }

    unsigned int distinct = 0;

    for (unsigned int op = 0; op < 256; op++) {
        bool ok = op == 0x30 || op == 0x02 || op == 0x1B || op == 0x16 || op == 0x41 ||
                  op == 0x40;

        if (emitted[op]) { distinct++; }
        if (emitted[op] != ok) {
            failures++;
            printf("FAIL allow-list: opcode 0x%02X emitted=%d allowed=%d\n", op,
                   emitted[op], ok);
        }
        checks++;
    }
    CHECK(distinct == 6);

    /* Named, so a regression says which one: commands that change the
     * element or use its keys in ways that were not reviewed. Write, Lock,
     * PrivWrite, DeriveKey, UpdateExtra, Counter, SelfTest, ECDH, KDF, AES,
     * CheckMac, GenDig, MAC, SHA, SecureBoot, Verify. (GenKey is checked
     * above: it exists in mode 00 only.) */
    static const uint8_t forbidden[] = { 0x12, 0x17, 0x46, 0x1C, 0x20, 0x24, 0x77,
                                         0x43, 0x56, 0x51, 0x28, 0x15, 0x08, 0x47,
                                         0x80, 0x45 };
    for (size_t i = 0; i < sizeof(forbidden); i++) {
        CHECK(!emitted[forbidden[i]]);
    }

    /* The only other writes are the one-byte sleep and idle controls. */
    bool control[256] = { false };

    for (int ctl = -8; ctl < 600; ctl++) {
        uint8_t byte = 0xA5;

        if (atecc608_build_control((enum atecc608_ctl)ctl, &byte) == 1) {
            control[byte] = true;
        }
    }
    for (unsigned int b = 0; b < 256; b++) {
        CHECK(control[b] == (b == 0x01 || b == 0x02));
    }
    CHECK(atecc608_build_control(ATECC608_CTL_SLEEP, NULL) == 0);
}

static void test_wake(void)
{
    static const uint8_t good[] = { 0x04, 0x11, 0x33, 0x43 };
    static const uint8_t self_test_cal[] = { 0x04, 0x07, 0xC4, 0x40 }; /* reference library literal */
    static const uint8_t self_test_crc[] = { 0x04, 0x07, 0x40, 0xC2 }; /* computed checksum */
    static const uint8_t idle_bus[] = { 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t stuck_low[] = { 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t one_bit[] = { 0x04, 0x11, 0x33, 0x42 };

    CHECK(atecc608_check_wake(good) == ATECC608_OK);
    CHECK(atecc608_check_wake(self_test_cal) == ATECC608_ERR_SELF_TEST);
    CHECK(atecc608_check_wake(self_test_crc) == ATECC608_ERR_SELF_TEST);
    CHECK(atecc608_check_wake(idle_bus) == ATECC608_ERR_BAD_WAKE);
    CHECK(atecc608_check_wake(stuck_low) == ATECC608_ERR_BAD_WAKE);
    CHECK(atecc608_check_wake(one_bit) == ATECC608_ERR_BAD_WAKE);
}

static void test_parse(void)
{
    const uint8_t *data = NULL;

    /* Info on a 608B, read with exactly the right length. */
    static const uint8_t info_b[] = { 0x07, 0x00, 0x00, 0x60, 0x03, 0x83, 0xBB };
    static const uint8_t rev_b[] = { 0x00, 0x00, 0x60, 0x03 };

    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, info_b, 7, &data) == ATECC608_OK);
    CHECK(data == &info_b[1]);
    check_bytes("info payload", data, rev_b, 4);
    CHECK(strcmp(atecc608_part_name(data), "ATECC608B") == 0);

    static const uint8_t info_a[] = { 0x07, 0x00, 0x00, 0x60, 0x02, 0x80, 0x38 };

    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, info_a, 7, &data) == ATECC608_OK);
    CHECK(strcmp(atecc608_part_name(data), "ATECC608A") == 0);

    static const uint8_t rev_other[] = { 0x00, 0x00, 0x50, 0x00 };
    static const uint8_t rev_newer[] = { 0x00, 0x00, 0x60, 0x04 };

    CHECK(strcmp(atecc608_part_name(rev_other), "unknown") == 0);
    CHECK(strcmp(atecc608_part_name(rev_newer), "unknown") == 0);

    /* One flipped bit anywhere must be caught by the checksum. */
    for (size_t i = 1; i < 7; i++) {
        uint8_t bad[7];

        memcpy(bad, info_b, 7);
        bad[i] ^= 0x10;
        CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, bad, 7, &data) ==
              ATECC608_ERR_CRC);
        CHECK(data == NULL);
    }
    /* A response of the wrong size for the command asked. */
    CHECK(atecc608_parse_response(ATECC608_CMD_READ_CONFIG_BLOCK, info_b, 7, &data) ==
          ATECC608_ERR_LENGTH);
    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, info_b, 6, &data) ==
          ATECC608_ERR_LENGTH);
    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, info_b, 3, &data) ==
          ATECC608_ERR_LENGTH);
    CHECK(atecc608_parse_response(ATECC608_CMD_COUNT, info_b, 7, &data) == ATECC608_ERR_ARG);

    /* Nothing driving the bus reads as all ones. */
    uint8_t ones[ATECC608_RSP_MAX_LEN];

    memset(ones, 0xFF, sizeof(ones));
    CHECK(atecc608_parse_response(ATECC608_CMD_RANDOM, ones, sizeof(ones), &data) ==
          ATECC608_ERR_LENGTH);

    /* Status groups, read as the transport reads them: the full expected
     * length, with the part returning 0xFF past the end of its four bytes. */
    static const struct { uint8_t status; enum atecc608_err err; } statuses[] = {
        { 0x00, ATECC608_ERR_STATUS },   { 0x01, ATECC608_ERR_MISCOMPARE },
        { 0x03, ATECC608_ERR_PARSE },    { 0x05, ATECC608_ERR_ECC_FAULT },
        { 0x07, ATECC608_ERR_SELF_TEST }, { 0x08, ATECC608_ERR_HEALTH_TEST },
        { 0x0F, ATECC608_ERR_EXECUTION }, { 0x11, ATECC608_ERR_WOKEN },
        { 0xEE, ATECC608_ERR_WATCHDOG }, { 0xFF, ATECC608_ERR_COMMS },
        { 0x5A, ATECC608_ERR_STATUS },
    };
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        uint8_t group[ATECC608_RSP_MAX_LEN];

        memset(group, 0xFF, sizeof(group));
        group[0] = 0x04;
        group[1] = statuses[i].status;
        seal(group, 4);
        CHECK(atecc608_parse_response(ATECC608_CMD_READ_CONFIG_BLOCK, group, sizeof(group),
                                      &data) == statuses[i].err);
        CHECK(data == NULL);
        group[3] ^= 0x01;
        CHECK(atecc608_parse_response(ATECC608_CMD_READ_CONFIG_BLOCK, group, sizeof(group),
                                      &data) == ATECC608_ERR_CRC);
    }
    /* Spot-check two status checksums against the independent values. */
    static const uint8_t parse_err[] = { 0x04, 0x03, 0x83, 0x42 };
    static const uint8_t exec_err[] = { 0x04, 0x0F, 0x23, 0x42 };

    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, parse_err, 4, &data) ==
          ATECC608_ERR_PARSE);
    CHECK(atecc608_parse_response(ATECC608_CMD_INFO_REVISION, exec_err, 4, &data) ==
          ATECC608_ERR_EXECUTION);

    /* Random on an unlocked part: the fixed pattern, with the independent
     * checksum 41 1A. */
    uint8_t rnd[ATECC608_RSP_MAX_LEN] = { 0x23 };

    for (size_t i = 0; i < 32; i++) { rnd[1 + i] = (i & 2) ? 0x00 : 0xFF; }
    rnd[33] = 0x41;
    rnd[34] = 0x1A;
    CHECK(atecc608_parse_response(ATECC608_CMD_RANDOM, rnd, sizeof(rnd), &data) == ATECC608_OK);
    CHECK(data != NULL && atecc608_is_test_pattern(data));

    uint8_t varied[32];

    for (size_t i = 0; i < 32; i++) { varied[i] = (uint8_t)(i * 37 + 11); }
    CHECK(!atecc608_is_test_pattern(varied));
    memset(varied, 0xFF, 32);
    CHECK(!atecc608_is_test_pattern(varied));
    memset(varied, 0x00, 32);
    CHECK(!atecc608_is_test_pattern(varied));
    for (size_t i = 0; i < 32; i++) { varied[i] = (i & 2) ? 0x00 : 0xFF; }
    varied[31] = 0x01; /* the pattern, but for the last byte */
    CHECK(!atecc608_is_test_pattern(varied));

    /* Nonce answers with a bare success status, read as exactly 4 bytes. */
    static const uint8_t success[] = { 0x04, 0x00, 0x03, 0x40 };
    uint8_t status = 0xAA;

    CHECK(atecc608_parse_response(ATECC608_CMD_NONCE_DIGEST, success, 4, &data) == ATECC608_OK);
    CHECK(data == &success[1]);
    CHECK(atecc608_response_status(success, 4, &status) && status == 0x00);
    CHECK(atecc608_parse_response(ATECC608_CMD_NONCE_DIGEST, parse_err, 4, &data) ==
          ATECC608_ERR_PARSE);
    CHECK(data == NULL);
    CHECK(atecc608_response_status(parse_err, 4, &status) && status == 0x03);
    CHECK(atecc608_response_status(exec_err, 4, &status) && status == 0x0F);
    CHECK(atecc608_parse_response(ATECC608_CMD_NONCE_DIGEST, success, 3, &data) ==
          ATECC608_ERR_LENGTH);
    /* A data group where only a status can come is not accepted. */
    CHECK(atecc608_parse_response(ATECC608_CMD_NONCE_DIGEST, info_b, 7, &data) ==
          ATECC608_ERR_LENGTH);
    {
        uint8_t bad[4] = { 0x04, 0x00, 0x03, 0x41 };

        CHECK(atecc608_parse_response(ATECC608_CMD_NONCE_DIGEST, bad, 4, &data) ==
              ATECC608_ERR_CRC);
        CHECK(!atecc608_response_status(bad, 4, &status));
    }
    CHECK(!atecc608_response_status(info_b, 7, &status));
    CHECK(!atecc608_response_status(success, 3, &status));
    CHECK(!atecc608_response_status(NULL, 4, &status));

    /* Sign and GenKey answer with 64 bytes: count 0x43. A bare success, a
     * refusal and a short read are all errors, with the status kept. */
    for (int which = 0; which < 2; which++) {
        enum atecc608_cmd cmd = which ? ATECC608_CMD_GENKEY_PUBLIC : ATECC608_CMD_SIGN_DIGEST;
        uint8_t big[ATECC608_RSP_MAX_LEN];

        big[0] = 0x43;
        for (size_t i = 0; i < 64; i++) { big[1 + i] = (uint8_t)(0xC0 + i); }
        seal(big, 67);
        CHECK(atecc608_parse_response(cmd, big, 67, &data) == ATECC608_OK);
        CHECK(data == &big[1] && data[0] == 0xC0 && data[63] == 0xFF);
        CHECK(atecc608_parse_response(cmd, big, 66, &data) == ATECC608_ERR_LENGTH);
        big[40] ^= 0x01;
        CHECK(atecc608_parse_response(cmd, big, 67, &data) == ATECC608_ERR_CRC);

        uint8_t group[ATECC608_RSP_MAX_LEN];

        memset(group, 0xFF, sizeof(group));
        memcpy(group, success, 4);
        CHECK(atecc608_parse_response(cmd, group, sizeof(group), &data) == ATECC608_ERR_STATUS);
        memcpy(group, exec_err, 4);
        CHECK(atecc608_parse_response(cmd, group, sizeof(group), &data) ==
              ATECC608_ERR_EXECUTION);
        group[1] = 0x05;
        seal(group, 4);
        CHECK(atecc608_parse_response(cmd, group, sizeof(group), &data) ==
              ATECC608_ERR_ECC_FAULT);
        CHECK(atecc608_response_status(group, sizeof(group), &status) && status == 0x05);
        /* A 32-byte answer is not a signature. */
        CHECK(atecc608_parse_response(cmd, rnd, 35, &data) == ATECC608_ERR_LENGTH);
    }
    CHECK(atecc608_parse_group(success, 4, 65, &data) == ATECC608_ERR_ARG);

    CHECK(atecc608_err_is_transient(ATECC608_ERR_NO_ACK));
    CHECK(!atecc608_err_is_transient(ATECC608_ERR_ECC_FAULT));
    CHECK(atecc608_err_is_transient(ATECC608_ERR_CRC));
    CHECK(atecc608_err_is_transient(ATECC608_ERR_WATCHDOG));
    CHECK(atecc608_err_is_transient(ATECC608_ERR_COMMS));
    CHECK(!atecc608_err_is_transient(ATECC608_ERR_PARSE));
    CHECK(!atecc608_err_is_transient(ATECC608_ERR_EXECUTION));
    CHECK(!atecc608_err_is_transient(ATECC608_ERR_SELF_TEST));
    CHECK(!atecc608_err_is_transient(ATECC608_OK));
}

/* SYNTHETIC blank 608B configuration zone: only the bytes this driver
 * decodes are meaningful (serial with the family's fixed 01 23 .. EE, I2C
 * enabled, address C0, both lock bytes 55, no slot locked). The rest is zero.
 * It is not a capture and must not be read as the factory default. */
static void blank_zone(uint8_t zone[ATECC608_CONFIG_LEN])
{
    memset(zone, 0, ATECC608_CONFIG_LEN);
    zone[0] = 0x01; zone[1] = 0x23; zone[2] = 0xA1; zone[3] = 0xB2;
    zone[4] = 0x00; zone[5] = 0x00; zone[6] = 0x60; zone[7] = 0x03;
    zone[8] = 0xC3; zone[9] = 0xD4; zone[10] = 0xE5; zone[11] = 0xF6; zone[12] = 0xEE;
    zone[14] = 0x01;
    zone[16] = 0xC0;
    zone[86] = 0x55;
    zone[87] = 0x55;
    zone[88] = 0xFF;
    zone[89] = 0xFF;
}

static void test_config(void)
{
    uint8_t zone[ATECC608_CONFIG_LEN];
    struct atecc608_config cfg;

    /* Every byte holds its own offset, so a wrong offset shows as a wrong
     * value. */
    for (size_t i = 0; i < ATECC608_CONFIG_LEN; i++) { zone[i] = (uint8_t)i; }
    atecc608_decode_config(zone, &cfg);

    static const uint8_t serial[] = { 0, 1, 2, 3, 8, 9, 10, 11, 12 };
    static const uint8_t rev_num[] = { 4, 5, 6, 7 };

    check_bytes("serial offsets", cfg.serial, serial, 9);
    check_bytes("revnum offsets", cfg.rev_num, rev_num, 4);
    CHECK(cfg.i2c_addr == 16);
    CHECK(cfg.lock_value == 86);
    CHECK(cfg.lock_config == 87);
    CHECK(cfg.slot_locked == (uint16_t)(88 | (89 << 8)));
    CHECK(cfg.data_locked);   /* 86 is not 0x55 */
    CHECK(cfg.config_locked); /* 87 is not 0x55 */
    for (unsigned int slot = 0; slot < 16; slot++) {
        CHECK(cfg.slot_config[slot] == (uint16_t)((20 + 2 * slot) | ((21 + 2 * slot) << 8)));
        CHECK(cfg.key_config[slot] == (uint16_t)((96 + 2 * slot) | ((97 + 2 * slot) << 8)));
    }

    blank_zone(zone);
    atecc608_decode_config(zone, &cfg);

    static const uint8_t blank_serial[] = { 0x01, 0x23, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0xEE };

    check_bytes("blank serial", cfg.serial, blank_serial, 9);
    CHECK(cfg.i2c_addr == 0xC0);
    CHECK(!cfg.data_locked && !cfg.config_locked);
    CHECK(cfg.slot_locked == 0xFFFF);

    zone[87] = 0x00; /* configuration locked, data still open */
    atecc608_decode_config(zone, &cfg);
    CHECK(cfg.config_locked && !cfg.data_locked);

    zone[86] = 0x00;
    atecc608_decode_config(zone, &cfg);
    CHECK(cfg.config_locked && cfg.data_locked);

    /* A lock byte that is neither documented value counts as locked. */
    zone[86] = 0xAA;
    zone[87] = 0x54;
    atecc608_decode_config(zone, &cfg);
    CHECK(cfg.config_locked && cfg.data_locked);
}

/*
 * Which slot the normal firmware may sign with. The configuration must be
 * locked (byte 87 exactly 00) and slot 0 must carry exactly the reviewed
 * SlotConfig 81 20 and KeyConfig 33 00. Every single-bit change to those
 * four bytes, and every other lock byte, must give "none".
 */
static void test_reviewed_sign_slot(void)
{
    uint8_t zone[ATECC608_CONFIG_LEN];
    struct atecc608_config cfg;

    blank_zone(zone);
    zone[20] = 0x81; zone[21] = 0x20;
    zone[96] = 0x33; zone[97] = 0x00;

    /* Right rules, but not locked: they could still be rewritten. */
    atecc608_decode_config(zone, &cfg);
    CHECK(cfg.slot_config[0] == 0x2081 && cfg.key_config[0] == 0x0033);
    CHECK(atecc608_reviewed_sign_slot(&cfg) == ATECC608_SLOT_NONE);

    zone[87] = 0x00;
    atecc608_decode_config(zone, &cfg);
    CHECK(atecc608_reviewed_sign_slot(&cfg) == 0);
    zone[86] = 0x00; /* data zone locked as well: still slot 0 */
    atecc608_decode_config(zone, &cfg);
    CHECK(atecc608_reviewed_sign_slot(&cfg) == 0);
    zone[86] = 0x55;

    for (unsigned int lock = 0; lock < 256; lock++) {
        zone[87] = (uint8_t)lock;
        atecc608_decode_config(zone, &cfg);
        CHECK((atecc608_reviewed_sign_slot(&cfg) == 0) == (lock == 0x00));
    }
    zone[87] = 0x00;

    static const size_t rule_bytes[] = { 20, 21, 96, 97 };

    for (size_t i = 0; i < 4; i++) {
        for (unsigned int bit = 0; bit < 8; bit++) {
            zone[rule_bytes[i]] ^= (uint8_t)(1u << bit);
            atecc608_decode_config(zone, &cfg);
            CHECK(atecc608_reviewed_sign_slot(&cfg) == ATECC608_SLOT_NONE);
            zone[rule_bytes[i]] ^= (uint8_t)(1u << bit);
        }
    }
    /* The factory default for slot 0 (83 20: internal signatures also
     * allowed) is not the reviewed rule. */
    zone[20] = 0x83;
    atecc608_decode_config(zone, &cfg);
    CHECK(atecc608_reviewed_sign_slot(&cfg) == ATECC608_SLOT_NONE);
    zone[20] = 0x81;

    /* Another slot's rules do not matter. */
    zone[22] ^= 0xFF;
    zone[98] ^= 0xFF;
    atecc608_decode_config(zone, &cfg);
    CHECK(atecc608_reviewed_sign_slot(&cfg) == 0);
    CHECK(atecc608_reviewed_sign_slot(NULL) == ATECC608_SLOT_NONE);
}

/* Prints every frame the builder can make for a fixed digest, one per line,
 * for tests/atecc608/frames_check.py to compare with its own computation. */
static void dump_frames(void)
{
    static const struct { const char *name; enum atecc608_cmd cmd; uint8_t arg; bool data; }
    rows[] = {
        { "info", ATECC608_CMD_INFO_REVISION, 0, false },
        { "read0", ATECC608_CMD_READ_CONFIG_BLOCK, 0, false },
        { "read1", ATECC608_CMD_READ_CONFIG_BLOCK, 1, false },
        { "read2", ATECC608_CMD_READ_CONFIG_BLOCK, 2, false },
        { "read3", ATECC608_CMD_READ_CONFIG_BLOCK, 3, false },
        { "random", ATECC608_CMD_RANDOM, 0, false },
        { "nonce", ATECC608_CMD_NONCE_DIGEST, 0, true },
        { "sign", ATECC608_CMD_SIGN_DIGEST, 0, false },
        { "genkey_public", ATECC608_CMD_GENKEY_PUBLIC, 0, false },
    };

    for (size_t r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
        uint8_t frame[ATECC608_CMD_FRAME_MAX];
        size_t n = atecc608_build_command(rows[r].cmd, rows[r].arg,
                                          rows[r].data ? digest_vector : NULL,
                                          rows[r].data ? 32 : 0, frame, sizeof(frame));

        printf("%s", rows[r].name);
        for (size_t i = 0; i < n; i++) { printf(" %02X", frame[i]); }
        printf("\n");
    }
}

static struct atecc608_report blank_report(void)
{
    struct atecc608_report r;
    uint8_t zone[ATECC608_CONFIG_LEN];

    memset(&r, 0, sizeof(r));
    blank_zone(zone);
    r.present = true;
    r.error = ATECC608_OK;
    r.have_revision = true;
    r.revision[2] = 0x60;
    r.revision[3] = 0x03;
    r.have_config = true;
    atecc608_decode_config(zone, &r.config);
    for (size_t i = 0; i < 32; i++) { r.config_sha256[i] = (uint8_t)(0xA0 + i); }
    r.random = ATECC608_RANDOM_TEST_PATTERN;
    return r;
}

static void test_expected_blank(void)
{
    const char *reason = "unset";
    struct atecc608_report r = blank_report();

    CHECK(atecc608_expected_blank(&r, &reason));
    CHECK(reason == NULL);
    CHECK(atecc608_expected_blank(&r, NULL));

    r = blank_report();
    r.revision[3] = 0x02; /* a 608A */
    CHECK(!atecc608_expected_blank(&r, &reason));
    CHECK(strcmp(reason, "revision is not 608B") == 0);

    r = blank_report();
    r.config.config_locked = true;
    CHECK(!atecc608_expected_blank(&r, &reason));
    CHECK(strcmp(reason, "configuration zone is locked") == 0);

    r = blank_report();
    r.config.data_locked = true;
    CHECK(!atecc608_expected_blank(&r, &reason));
    CHECK(strcmp(reason, "data zone is locked") == 0);

    r = blank_report();
    r.config.i2c_addr = 0xC2;
    CHECK(!atecc608_expected_blank(&r, &reason));
    CHECK(strcmp(reason, "address byte is not c0") == 0);

    static const enum atecc608_random not_pattern[] = {
        ATECC608_RANDOM_VARIED, ATECC608_RANDOM_ERROR, ATECC608_RANDOM_NOT_RUN,
    };
    for (size_t i = 0; i < 3; i++) {
        r = blank_report();
        r.random = not_pattern[i];
        CHECK(!atecc608_expected_blank(&r, &reason));
        CHECK(strcmp(reason, "random is not the unlocked test pattern") == 0);
    }

    r = blank_report();
    r.have_config = false;
    CHECK(!atecc608_expected_blank(&r, &reason));
    r = blank_report();
    r.present = false;
    CHECK(!atecc608_expected_blank(&r, &reason));
}

static void test_format(void)
{
    char line[512];
    struct atecc608_report r = blank_report();

    static const char blank_line[] =
        "\"present\":true,\"revision\":\"00006003\",\"part\":\"ATECC608B\","
        "\"serial\":\"0123a1b2c3d4e5f6ee\",\"i2c_addr\":\"c0\","
        "\"config_locked\":false,\"data_locked\":false,"
        "\"lock_config\":\"55\",\"lock_value\":\"55\",\"slot_locked\":\"ffff\","
        "\"config_revnum\":\"00006003\","
        "\"config_sha256\":\"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\","
        "\"random\":\"test_pattern\",\"sign_slot\":\"none\",\"expected_blank\":true";

    int n = atecc608_format_report(&r, line, sizeof(line));

    CHECK(n == (int)strlen(blank_line));
    CHECK(strcmp(line, blank_line) == 0);

    /* A locked part: longest line, because the reason is appended. It has to
     * fit the console's transmit buffer with the event wrapper around it. */
    r.config.config_locked = true;
    r.config.data_locked = true;
    r.config.lock_config = 0x00;
    r.config.lock_value = 0x00;
    r.random = ATECC608_RANDOM_VARIED;
    n = atecc608_format_report(&r, line, sizeof(line));
    CHECK(n > 0 && n < 440);
    CHECK(strstr(line, "\"config_locked\":true,\"data_locked\":true") != NULL);
    CHECK(strstr(line, "\"random\":\"not_test_pattern\"") != NULL);
    CHECK(strstr(line, "\"expected_blank\":false,"
                       "\"expected_blank_reason\":\"configuration zone is locked\"") != NULL);
    /* Locked, but slot 0 does not carry the reviewed rules: no signing slot. */
    CHECK(strstr(line, "\"sign_slot\":\"none\"") != NULL);
    r.config.slot_config[0] = 0x2081;
    r.config.key_config[0] = 0x0033;
    n = atecc608_format_report(&r, line, sizeof(line));
    CHECK(n > 0 && n < 440);
    CHECK(strstr(line, "\"sign_slot\":\"0\"") != NULL);

    /* Nothing on the bus. */
    memset(&r, 0, sizeof(r));
    r.error = ATECC608_ERR_NO_WAKE;
    r.stage = "wake";
    n = atecc608_format_report(&r, line, sizeof(line));
    CHECK(n > 0 && strcmp(line, "\"present\":false,\"error\":\"no wake response\"") == 0);

    /* Something answered with the wrong bytes: show them. */
    memset(&r, 0, sizeof(r));
    r.error = ATECC608_ERR_BAD_WAKE;
    r.stage = "wake";
    memset(r.wake_rsp, 0xFF, sizeof(r.wake_rsp));
    n = atecc608_format_report(&r, line, sizeof(line));
    CHECK(n > 0 && strcmp(line, "\"present\":false,\"wake\":\"ffffffff\","
                                "\"error\":\"unexpected wake response\"") == 0);

    /* Woke, then failed part-way: say where, keep what was learned. */
    r = blank_report();
    r.have_config = false;
    r.error = ATECC608_ERR_CRC;
    r.stage = "read config";
    n = atecc608_format_report(&r, line, sizeof(line));
    CHECK(n > 0 && strcmp(line, "\"present\":true,\"revision\":\"00006003\","
                                "\"error\":\"read config: bad response crc\"") == 0);

    /* Too small a buffer is an error, never a truncated line. */
    r = blank_report();
    CHECK(atecc608_format_report(&r, line, 64) == -1);
    CHECK(atecc608_format_report(&r, line, 0) == -1);
    CHECK(atecc608_format_report(NULL, line, sizeof(line)) == -1);

    /* No error text may break the JSON string it is placed in. */
    for (int e = 0; e < 64; e++) {
        const char *s = atecc608_err_str((enum atecc608_err)e);

        CHECK(s != NULL && strchr(s, '"') == NULL && strchr(s, '\\') == NULL);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--dump") == 0) {
        dump_frames();
        return EXIT_SUCCESS;
    }
    test_crc();
    test_frames();
    test_opcode_allow_list();
    test_wake();
    test_parse();
    test_config();
    test_reviewed_sign_slot();
    test_expected_blank();
    test_format();
    if (failures != 0) {
        printf("atecc608 protocol test: %d of %d checks FAILED\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("atecc608 protocol test: %d checks passed\n", checks);
    printf("commands the normal driver can emit: 30 00 (Info), 02 80 (Read, configuration "
           "zone), 1B 00 (Random),\n  16 43 +32 bytes (Nonce to the Message Digest Buffer), "
           "41 A0 slot 0 (Sign), 40 00 slot 0 (GenKey, public key)\n");
    return EXIT_SUCCESS;
}
