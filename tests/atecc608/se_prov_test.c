/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Host test for the stage A provisioning logic (src/se_provision_proto.c).
 * Built and run by scripts/check_atecc.sh with the system compiler.
 *
 * Usage: se-prov-test <filled image hex>
 *        se-prov-test --dump     prints the fifteen frames, for frames_check.py
 *        se-prov-test --replies <hex file>   prints every reply line produced
 *
 * The chip is the invented example of docs/secure-element/chip.example.txt
 * (serial 01 23 A1 B2 C3 D4 E5 F6 EE): scripts/check_atecc.sh generates the
 * image header and the filled hex file for it from the reviewed template.
 * Board 01's own serial is not published, so the values below that depend on
 * the serial (the image's CRC and SHA-256, the Lock frame, the factory zone's
 * CRC and SHA-256) are the example chip's. They were computed outside the
 * firmware (Python's hashlib and the CRC of tests/atecc608/frames_check.py)
 * and typed here. With board 01's bytes the same computation gives the values
 * the review printed.
 *
 * What it proves, and from where the expected bytes come:
 * - The compiled-in image is byte for byte the filled hex file, and its CRC
 *   and SHA-256 are the example chip's values.
 * - The thirteen write frames and the GenKey frame are the ones printed in
 *   docs/reviews/dev-config-01-review-2026-11-30.md ("Conservative
 *   variant"), typed here from the document (write 4 with byte 30 = 9F,
 *   write 5 in its corrected form). The writes never carry bytes 0-15, so
 *   they are the same for every chip. The Lock frame is the example chip's.
 * - The builder can produce those fifteen frames and no others (sweep).
 * - Every command refuses when its preconditions do not hold, and a refusal
 *   sends nothing. The element is SIMULATED: a small model that executes
 *   frames by decoding their bytes, written from the ATECC608A datasheet
 *   (Write 11.23, Lock 11.10, GenKey 11.7). It is not evidence about the
 *   real chip; it is evidence about what this tool sends and when.
 * - The factory zone used as a fixture is the one printed in
 *   docs/secure-element/DEV-CONFIG-01.md ("The chip as it is today") with
 *   the example chip's serial in place of board 01's; the test checks that it
 *   hashes to the value in the chip file.
 */
#include "se_provision_proto.h"

#include "ref_sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;
static bool print_replies;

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

static size_t unhex(const char *text, uint8_t *out, size_t cap)
{
    size_t n = 0;

    while (*text != '\0') {
        unsigned int byte;

        if (*text == ' ') { text++; continue; }
        if (n >= cap || sscanf(text, "%2x", &byte) != 1) { return 0; }
        out[n++] = (uint8_t)byte;
        text += 2;
    }
    return n;
}

/* ---- fixtures ---------------------------------------------------------- */

/* DEV-CONFIG-01.md, "The chip as it is today", with the example chip's
 * serial in bytes 0-3 and 8-12. */
static const uint8_t FACTORY[128] = {
    0x01, 0x23, 0xA1, 0xB2, 0x00, 0x00, 0x60, 0x03, 0xC3, 0xD4, 0xE5, 0xF6, 0xEE, 0x61, 0x55, 0x00,
    0xC0, 0x00, 0x00, 0x00, 0x83, 0x20, 0x87, 0x20, 0x8F, 0x20, 0xC4, 0x8F, 0x8F, 0x8F, 0x8F, 0x8F,
    0x9F, 0x8F, 0xAF, 0x8F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xAF, 0x8F, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x55, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0x00, 0x33, 0x00, 0x33, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00,
    0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x1C, 0x00,
};

/* The review, sections F and "Conservative variant": the thirteen writes. */
static const char *const REVIEW_WRITES[SE_PROV_WRITE_COUNT] = {
    "03 0B 12 00 04 00 C0 00 91 00 8F C5",
    "03 0B 12 00 05 00 81 20 82 20 7C DD",
    "03 0B 12 00 06 00 84 20 A5 20 8C 05",
    "03 0B 12 00 07 00 BF 44 9F 8F E3 FD",
    "03 27 12 80 08 00 8F 0F 8F 0F 0F 0F 0F 4A 8F 8F 8F 0F 0F 0F 0F 0F 85 20 0F 8F FF FF FF FF "
    "00 00 00 00 FF FF FF FF F8 2B",
    "03 0B 12 00 10 00 00 00 00 00 AE 8F",
    "03 0B 12 00 11 00 00 86 00 00 B2 88",
    "03 0B 12 00 12 00 00 69 76 00 D7 60",
    "03 0B 12 00 13 00 00 00 00 00 62 8F",
    "03 0B 12 00 14 00 00 00 00 00 8F 0F",
    "03 0B 12 00 16 00 FF FF 0E 65 3E AC",
    "03 0B 12 00 17 00 00 00 00 00 43 0F",
    "03 27 12 80 18 00 33 00 73 00 73 00 F3 04 5C 00 9C 04 7C 00 3C 00 1C 00 1C 00 5C 00 1A 00 "
    "30 00 3E 00 73 10 1C 00 80 96",
};
/* The example chip's Lock frame: CRC 0x5257, on the wire 57 52. */
static const char REVIEW_LOCK[] = "03 07 17 00 57 52 9D F0";
static const char REVIEW_GENKEY[] = "03 07 40 04 00 00 83 87";
/* SHA-256 of the example chip's image. */
static const char REVIEW_SHA256[] =
    "7586f1ac23f96cc878770fda657f8eb841ac1b2911a5d63a01427523f693c3c6";

#define LINE_LOCK \
    "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\"," \
    "\"confirm\":\"LOCK CONFIG 0123A1B2C3D4E5F6EE FOREVER\",\"dry_run\":false}"
#define LINE_LOCK_DRY \
    "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\"," \
    "\"confirm\":\"LOCK CONFIG 0123A1B2C3D4E5F6EE FOREVER\"}"
#define LINE_WRITE "{\"cmd\":\"se_prov_write\",\"dry_run\":false}"
#define LINE_WRITE_DRY "{\"cmd\":\"se_prov_write\"}"
#define LINE_STATUS "{\"cmd\":\"se_prov_status\"}"
#define LINE_GENKEY "{\"cmd\":\"se_prov_genkey\",\"slot\":0,\"confirm\":\"NEW KEY SLOT 0\"}"
#define LINE_PUBKEY "{\"cmd\":\"se_prov_pubkey\",\"slot\":0}"
#define LINE_SIGN \
    "{\"cmd\":\"se_prov_sign_test\",\"digest\":" \
    "\"97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9\"}"

/* ---- the simulated element --------------------------------------------- */

#define SIM_LOG_MAX 64

struct sim {
    uint8_t zone[128];
    uint8_t revision[4];
    bool key_present;
    unsigned int reads;
    unsigned int sends;
    unsigned int sent_kind[SE_PROV_FRAME_COUNT];
    unsigned int pubkeys;
    unsigned int signs;
    uint8_t log[SIM_LOG_MAX][SE_PROV_FRAME_MAX];
    size_t log_len[SIM_LOG_MAX];
    /* Fault injection. */
    bool fail_read;
    int refuse_send_at;     /* this send (0-based, counted over all sends) answers 0x0F */
    int lose_answer_at;     /* this send executes, but its answer never arrives */
    int not_acked_at;       /* this send is never acknowledged: nothing executes */
    bool violation;         /* a frame outside the permitted set reached the element */
};

static void sim_init(struct sim *sim, const uint8_t zone[128])
{
    memset(sim, 0, sizeof(*sim));
    memcpy(sim->zone, zone, 128);
    sim->revision[2] = 0x60;
    sim->revision[3] = 0x03;
    sim->refuse_send_at = -1;
    sim->lose_answer_at = -1;
    sim->not_acked_at = -1;
}

/* Executes one frame the way the datasheet describes, from its bytes alone.
 * Returns the status byte, or 0x100 for "64 bytes of public key follow". */
static unsigned int sim_execute(struct sim *sim, const uint8_t *frame, size_t len)
{
    uint8_t p1 = frame[3];
    unsigned int p2 = (unsigned int)(frame[4] | (frame[5] << 8));
    bool config_locked = sim->zone[87] != 0x55;

    if (len < 8 || frame[0] != 0x03 || frame[1] != len - 1 ||
        atecc608_crc16(&frame[1], len - 3) != (uint16_t)(frame[len - 2] | (frame[len - 1] << 8))) {
        return 0xFF;
    }
    switch (frame[2]) {
    case 0x12: {
        size_t n = (p1 & 0x80) ? 32 : 4;
        size_t offset = (size_t)(p2 >> 3) * 32 + (size_t)(p2 & 7) * 4;

        if ((p1 & 0x7F) != 0x00) {
            sim->violation = true; /* not the configuration zone, or encrypted */
            return 0x03;
        }
        if (len != 8 + n || config_locked || offset + n > 128) {
            return 0x0F;
        }
        /* A write that touches a byte Write may not change fails whole. */
        for (size_t i = offset; i < offset + n; i++) {
            if (i < 16 || (i >= 84 && i <= 87)) {
                sim->violation = true;
                return 0x0F;
            }
        }
        memcpy(&sim->zone[offset], &frame[6], n);
        return 0x00;
    }
    case 0x17:
        if (p1 != 0x00) {
            sim->violation = true; /* data zone, a slot, or the CRC check off */
            return 0x0F;
        }
        if (config_locked || p2 != atecc608_crc16(sim->zone, 128)) {
            return 0x0F;
        }
        sim->zone[87] = 0x00;
        return 0x00;
    case 0x40:
        if (p1 != 0x04 || p2 != 0x0000) {
            sim->violation = true;
            return 0x0F;
        }
        if (!config_locked) {
            return 0x0F; /* "prior to the Configuration zone being locked, always an error" */
        }
        sim->key_present = true;
        return 0x100;
    default:
        sim->violation = true;
        return 0x03;
    }
}

static enum atecc608_err status_err(unsigned int status)
{
    switch (status) {
    case 0x00: return ATECC608_OK;
    case 0x03: return ATECC608_ERR_PARSE;
    case 0x0F: return ATECC608_ERR_EXECUTION;
    default: return ATECC608_ERR_STATUS;
    }
}

static enum atecc608_err sim_read(void *ctx, uint8_t revision[4], uint8_t zone[128])
{
    struct sim *sim = ctx;

    sim->reads++;
    if (sim->fail_read) {
        return ATECC608_ERR_NO_WAKE;
    }
    memcpy(revision, sim->revision, 4);
    memcpy(zone, sim->zone, 128);
    return ATECC608_OK;
}

/* Mirrors the firmware transport: build from (kind, index), check, send
 * once, parse. */
static enum atecc608_err sim_send(void *ctx, enum se_prov_frame kind, unsigned int index,
                                  uint8_t pubkey[64], struct atecc608_detail *detail)
{
    struct sim *sim = ctx;
    uint8_t frame[SE_PROV_FRAME_MAX];
    size_t n = se_prov_build_frame(kind, index, frame, sizeof(frame));
    int this_send = (int)sim->sends;

    memset(detail, 0, sizeof(*detail));
    detail->attempts = 1;
    if (n == 0 || !se_prov_frame_permitted(frame, n)) {
        detail->stage = "frame check";
        return ATECC608_ERR_ARG;
    }
    sim->sends++;
    detail->stage = "command";
    if (this_send == sim->not_acked_at) {
        return ATECC608_ERR_NO_ACK;
    }
    detail->sent = true;
    if ((unsigned int)kind < SE_PROV_FRAME_COUNT) {
        sim->sent_kind[kind]++;
    }
    if (this_send < SIM_LOG_MAX) {
        memcpy(sim->log[this_send], frame, n);
        sim->log_len[this_send] = n;
    }
    if (this_send == sim->refuse_send_at) {
        detail->have_status = true;
        detail->status = 0x0F;
        return ATECC608_ERR_EXECUTION;
    }

    unsigned int status = sim_execute(sim, frame, n);

    if (this_send == sim->lose_answer_at) {
        return ATECC608_ERR_NO_RESPONSE;
    }
    if (status == 0x100) {
        for (size_t i = 0; i < 64; i++) { pubkey[i] = (uint8_t)(0x40 + i); }
        detail->stage = NULL;
        return ATECC608_OK;
    }
    detail->have_status = true;
    detail->status = (uint8_t)status;
    if (status == 0x00) {
        detail->stage = NULL;
    }
    return status_err(status);
}

static enum atecc608_err sim_pubkey(void *ctx, uint8_t pubkey[64], struct atecc608_detail *detail)
{
    struct sim *sim = ctx;

    memset(detail, 0, sizeof(*detail));
    detail->attempts = 1;
    detail->sent = true;
    sim->pubkeys++;
    if (sim->zone[87] == 0x55 || !sim->key_present) {
        detail->stage = "genkey";
        detail->have_status = true;
        detail->status = 0x0F;
        return ATECC608_ERR_EXECUTION;
    }
    for (size_t i = 0; i < 64; i++) { pubkey[i] = (uint8_t)(0x40 + i); }
    return ATECC608_OK;
}

static enum atecc608_err sim_sign(void *ctx, const uint8_t digest[32], uint8_t signature[64],
                                  struct atecc608_detail *detail)
{
    struct sim *sim = ctx;

    memset(detail, 0, sizeof(*detail));
    detail->attempts = 1;
    detail->sent = true;
    sim->signs++;
    if (sim->zone[87] == 0x55 || !sim->key_present) {
        detail->stage = "sign";
        detail->have_status = true;
        detail->status = 0x0F;
        return ATECC608_ERR_EXECUTION;
    }
    for (size_t i = 0; i < 64; i++) { signature[i] = (uint8_t)(digest[i % 32] ^ 0xFF); }
    return ATECC608_OK;
}

static struct se_prov_ops sim_ops(struct sim *sim)
{
    struct se_prov_ops ops = {
        .ctx = sim,
        .read = sim_read,
        .send = sim_send,
        .pubkey = sim_pubkey,
        .sign = sim_sign,
        .sha256 = ref_sha256,
    };

    return ops;
}

static char reply[SE_PROV_LINE_MAX];

/* Runs one line and checks the shape every reply must have. */
static const char *run(struct sim *sim, const char *line)
{
    struct se_prov_ops ops = sim_ops(sim);
    size_t n = se_prov_run(&ops, line, reply, sizeof(reply));

    CHECK(n > 3 && n < SE_PROV_LINE_MAX && n == strlen(reply));
    CHECK(strncmp(reply, "{\"event\":\"se_prov", 17) == 0);
    CHECK(n >= 3 && strcmp(&reply[n - 3], "}\r\n") == 0);
    CHECK(strchr(reply, '\n') == &reply[n - 1]);
    CHECK(!sim->violation);
    if (print_replies) {
        printf("%s", reply);
    }
    return reply;
}

static bool has(const char *text)
{
    return strstr(reply, text) != NULL;
}

/* ---- tests ------------------------------------------------------------- */

static void test_image(const char *hex_path)
{
    uint8_t file[160];
    uint8_t digest[32];
    uint8_t want[32];
    size_t n = 0;
    char line[256];
    FILE *f = fopen(hex_path, "r");

    CHECK(f != NULL);
    if (f == NULL) {
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        if (line[0] == '#' || line[0] == '\n') { continue; }
        for (char *tok = strtok(line, " \r\n"); tok != NULL; tok = strtok(NULL, " \r\n")) {
            unsigned int byte;

            CHECK(strlen(tok) == 2 && sscanf(tok, "%2x", &byte) == 1);
            if (n < sizeof(file)) { file[n] = (uint8_t)byte; }
            n++;
        }
    }
    fclose(f);
    CHECK(n == 128);
    check_bytes("compiled-in image equals the filled hex file", se_prov_target, file, 128);

    /* The example chip's values for this image. */
    CHECK(se_prov_target[30] == 0x9F);
    CHECK(atecc608_crc16(se_prov_target, 128) == 0x5257);
    CHECK(SE_PROV_LOCK_CRC == 0x5257);
    CHECK(unhex(REVIEW_SHA256, want, 32) == 32);
    CHECK(ref_sha256(se_prov_target, 128, digest));
    check_bytes("image sha256", digest, want, 32);

    /* The image is for the chip this tool is bound to, still unlocked, with
     * no slot locked and both counters at the factory encoding of zero. */
    check_bytes("image serial low", &se_prov_target[0], &se_prov_serial[0], 4);
    check_bytes("image serial high", &se_prov_target[8], &se_prov_serial[4], 5);
    check_bytes("image revnum", &se_prov_target[4], se_prov_revision, 4);
    CHECK(se_prov_target[86] == 0x55 && se_prov_target[87] == 0x55);
    CHECK(se_prov_target[88] == 0xFF && se_prov_target[89] == 0xFF);
    static const uint8_t counter_zero[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00 };
    check_bytes("counter 0", &se_prov_target[52], counter_zero, 8);
    check_bytes("counter 1", &se_prov_target[60], counter_zero, 8);
    CHECK(se_prov_target[16] == 0xC0 && se_prov_target[19] == 0x00); /* address, ChipMode */
    /* Slot 0 carries the rules the normal firmware insists on. */
    CHECK((se_prov_target[20] | (se_prov_target[21] << 8)) == ATECC608_SIGN_SLOT_CONFIG);
    CHECK((se_prov_target[96] | (se_prov_target[97] << 8)) == ATECC608_SIGN_KEY_CONFIG);

    /* The factory fixture is the chip as read on 2026-11-30 (with the
     * example's serial), and the image
     * leaves alone every byte that Write cannot change. */
    CHECK(ref_sha256(FACTORY, 128, digest));
    check_bytes("factory sha256", digest, se_prov_factory_sha256, 32);
    check_bytes("bytes 0-15 untouched", se_prov_target, FACTORY, 16);
    check_bytes("bytes 84-89 untouched", &se_prov_target[84], &FACTORY[84], 6);

    unsigned int diffs = 0;

    for (size_t i = 0; i < 128; i++) { diffs += se_prov_target[i] != FACTORY[i]; }
    CHECK(diffs == 50); /* the review's count */

    /* The confirmation text names the chip. */
    char want_confirm[64];

    snprintf(want_confirm, sizeof(want_confirm),
             "LOCK CONFIG %02X%02X%02X%02X%02X%02X%02X%02X%02X FOREVER", se_prov_serial[0],
             se_prov_serial[1], se_prov_serial[2], se_prov_serial[3], se_prov_serial[4],
             se_prov_serial[5], se_prov_serial[6], se_prov_serial[7], se_prov_serial[8]);
    CHECK(strcmp(want_confirm, SE_PROV_CONFIRM_LOCK) == 0);
}

static void test_review_frames(void)
{
    uint8_t frame[SE_PROV_FRAME_MAX];
    uint8_t want[SE_PROV_FRAME_MAX];
    bool covered[128] = { false };

    for (unsigned int i = 0; i < SE_PROV_WRITE_COUNT; i++) {
        size_t want_len = unhex(REVIEW_WRITES[i], want, sizeof(want));
        size_t n = se_prov_build_frame(SE_PROV_FRAME_WRITE, i, frame, sizeof(frame));
        uint8_t offset = 0;
        uint8_t length = 0;

        CHECK(want_len == 12 || want_len == 40);
        CHECK(n == want_len);
        check_bytes("write frame equals the review's", frame, want, want_len);
        CHECK(se_prov_frame_permitted(frame, n));
        CHECK(se_prov_write_span(i, &offset, &length));
        CHECK(length == n - 8);
        for (unsigned int b = offset; b < (unsigned int)offset + length; b++) {
            CHECK(!covered[b]); /* no byte written twice */
            covered[b] = true;
        }
        /* A buffer one byte short is refused, not overrun. */
        CHECK(se_prov_build_frame(SE_PROV_FRAME_WRITE, i, frame, n - 1) == 0);
    }
    /* Exactly the writable bytes: 16-83 and 88-127. Never 0-15 or 84-87. */
    for (unsigned int b = 0; b < 128; b++) {
        CHECK(covered[b] == ((b >= 16 && b <= 83) || b >= 88));
    }

    CHECK(unhex(REVIEW_LOCK, want, sizeof(want)) == 8);
    CHECK(se_prov_build_frame(SE_PROV_FRAME_LOCK_CONFIG, 0, frame, sizeof(frame)) == 8);
    check_bytes("lock frame equals the example chip's", frame, want, 8);
    CHECK(se_prov_frame_permitted(frame, 8));
    CHECK((frame[3] & 0x80) == 0); /* the CRC check is on */
    CHECK(frame[4] == 0x57 && frame[5] == 0x52);

    CHECK(unhex(REVIEW_GENKEY, want, sizeof(want)) == 8);
    CHECK(se_prov_build_frame(SE_PROV_FRAME_GENKEY_SLOT0, 0, frame, sizeof(frame)) == 8);
    check_bytes("genkey frame equals the design's", frame, want, 8);
    CHECK(se_prov_frame_permitted(frame, 8));

    CHECK(se_prov_build_frame(SE_PROV_FRAME_LOCK_CONFIG, 0, NULL, 8) == 0);
    CHECK(se_prov_build_frame(SE_PROV_FRAME_LOCK_CONFIG, 0, frame, 7) == 0);
    CHECK(!se_prov_write_span(SE_PROV_WRITE_COUNT, want, want));

    /* CryptoAuthLib device_execution_time_608_m0 and calib_command.h. */
    CHECK(se_prov_exec_ms(SE_PROV_FRAME_WRITE) == 45);
    CHECK(se_prov_exec_ms(SE_PROV_FRAME_LOCK_CONFIG) == 35);
    CHECK(se_prov_exec_ms(SE_PROV_FRAME_GENKEY_SLOT0) == 115);
    CHECK(se_prov_response_len(SE_PROV_FRAME_WRITE) == 4);
    CHECK(se_prov_response_len(SE_PROV_FRAME_LOCK_CONFIG) == 4);
    CHECK(se_prov_response_len(SE_PROV_FRAME_GENKEY_SLOT0) == 67);
    CHECK(se_prov_response_data_len(SE_PROV_FRAME_GENKEY_SLOT0) == 64);
    CHECK(se_prov_response_data_len(SE_PROV_FRAME_LOCK_CONFIG) == 0);
    CHECK(se_prov_exec_ms(SE_PROV_FRAME_COUNT) == 0 && se_prov_poll_ms(SE_PROV_FRAME_COUNT) == 0);
    CHECK(se_prov_response_len(SE_PROV_FRAME_COUNT) == 0);
    for (int k = 0; k < SE_PROV_FRAME_COUNT; k++) {
        /* One command per wake period, well inside the 0.7 s watchdog. */
        CHECK(se_prov_exec_ms((enum se_prov_frame)k) + se_prov_poll_ms((enum se_prov_frame)k) <
              500);
    }
}

/*
 * The closed set. Every kind from well below zero to well past the enum and
 * every index over a wide range: the frames that come out must be exactly
 * the fifteen of the review, each from exactly one (kind, index).
 */
static void test_frame_sweep(void)
{
    static uint8_t expected[15][SE_PROV_FRAME_MAX];
    static size_t expected_len[15];
    unsigned int hits[15] = { 0 };
    unsigned int built = 0;
    static const unsigned int extra[] = { 65535u, 65536u, 0x10000u + 3, 0x7FFFFFFFu, 0x80000000u,
                                          0xFFFFFFF3u, 0xFFFFFFFFu };

    for (unsigned int i = 0; i < 13; i++) {
        expected_len[i] = unhex(REVIEW_WRITES[i], expected[i], SE_PROV_FRAME_MAX);
    }
    expected_len[13] = unhex(REVIEW_LOCK, expected[13], SE_PROV_FRAME_MAX);
    expected_len[14] = unhex(REVIEW_GENKEY, expected[14], SE_PROV_FRAME_MAX);

    for (int kind = -8; kind < 600; kind++) {
        for (unsigned int step = 0; step < 4096 + sizeof(extra) / sizeof(extra[0]); step++) {
            unsigned int index = step < 4096 ? step : extra[step - 4096];
            uint8_t frame[SE_PROV_FRAME_MAX + 8];

            memset(frame, 0xA5, sizeof(frame));

            size_t n = se_prov_build_frame((enum se_prov_frame)kind, index, frame,
                                           SE_PROV_FRAME_MAX);

            if (n == 0) {
                continue;
            }
            built++;
            CHECK(frame[n] == 0xA5);
            CHECK(se_prov_frame_permitted(frame, n));

            bool known = false;

            for (unsigned int e = 0; e < 15; e++) {
                if (n == expected_len[e] && memcmp(frame, expected[e], n) == 0) {
                    hits[e]++;
                    known = true;
                }
            }
            if (!known) {
                failures++;
                printf("FAIL sweep: kind %d index %u built an unexpected frame\n", kind, index);
            }
            checks++;
        }
    }
    CHECK(built == 15);
    for (unsigned int e = 0; e < 15; e++) {
        CHECK(hits[e] == 1);
    }
}

static void seal(uint8_t *frame, size_t len)
{
    uint16_t crc = atecc608_crc16(&frame[1], len - 3);

    frame[len - 2] = (uint8_t)(crc & 0xFF);
    frame[len - 1] = (uint8_t)(crc >> 8);
}

static bool permitted_cmd(uint8_t op, uint8_t p1, uint8_t p2_lo, uint8_t p2_hi,
                          const uint8_t *data, size_t data_len)
{
    uint8_t frame[SE_PROV_FRAME_MAX + 40];
    size_t len = 8 + data_len;

    frame[0] = 0x03;
    frame[1] = (uint8_t)(len - 1);
    frame[2] = op;
    frame[3] = p1;
    frame[4] = p2_lo;
    frame[5] = p2_hi;
    if (data_len != 0) { memcpy(&frame[6], data, data_len); }
    seal(frame, len);
    return se_prov_frame_permitted(frame, len);
}

/*
 * The independent check, tried against everything near the permitted set.
 * Enumerates every Write header with the image's own bytes as data, every
 * Lock and every GenKey header, and requires the verdict to follow the rule
 * stated in numbers here.
 */
static void test_frame_permitted(void)
{
    unsigned int writes_ok = 0;

    for (unsigned int p1 = 0; p1 < 256; p1++) {
        for (unsigned int addr = 0; addr < 0x300; addr++) {
            for (int big = 0; big < 2; big++) {
                size_t n = big ? 32 : 4;
                size_t offset = ((addr & 0xFF) >> 3) * 32 + (addr & 7) * 4;
                const uint8_t *data = offset + n <= 128 ? &se_prov_target[offset] : se_prov_target;
                bool ok = permitted_cmd(0x12, (uint8_t)p1, (uint8_t)addr, (uint8_t)(addr >> 8),
                                        data, n);
                bool want = (addr >> 8) == 0 && (addr & 0xE0) == 0 &&
                            ((p1 == 0x00 && !big && (addr & 0x08) == 0) ||
                             (p1 == 0x80 && big && (addr & 7) == 0)) &&
                            offset >= 16 && offset + n <= 128 &&
                            (offset + n <= 84 || offset >= 88);

                CHECK(ok == want);
                writes_ok += ok;
                if (ok) {
                    /* The same header with one data bit wrong is refused: a
                     * permitted write can only carry the image. */
                    uint8_t bad[32];

                    memcpy(bad, data, n);
                    bad[n - 1] ^= 0x01;
                    CHECK(!permitted_cmd(0x12, (uint8_t)p1, (uint8_t)addr, 0, bad, n));
                }
            }
        }
    }
    /* Exactly the thirteen of the plan: 4 + 5 + 2 words in blocks 0 and 2,
     * and blocks 1 and 3 whole. */
    CHECK(writes_ok == 13);

    for (unsigned int p1 = 0; p1 < 256; p1++) {
        for (unsigned int p2 = 0; p2 < 0x10000; p2++) {
            bool lock_ok = permitted_cmd(0x17, (uint8_t)p1, (uint8_t)p2, (uint8_t)(p2 >> 8),
                                         NULL, 0);
            bool genkey_ok = permitted_cmd(0x40, (uint8_t)p1, (uint8_t)p2, (uint8_t)(p2 >> 8),
                                           NULL, 0);

            /* p2 as a number is 0x5257: low byte 57 first on the wire. */
            if (lock_ok != (p1 == 0x00 && p2 == 0x5257) ||
                genkey_ok != (p1 == 0x04 && p2 == 0x0000)) {
                failures++;
                printf("FAIL permitted: p1 %02X p2 %04X lock %d genkey %d\n", p1, p2, lock_ok,
                       genkey_ok);
            }
            checks++;
        }
    }
    /* Named, so the intent is on the page. */
    CHECK(!permitted_cmd(0x17, 0x80, 0x00, 0x00, NULL, 0)); /* lock config, no CRC check */
    CHECK(!permitted_cmd(0x17, 0x80, 0x57, 0x52, NULL, 0));
    CHECK(!permitted_cmd(0x17, 0x01, 0x57, 0x52, NULL, 0)); /* data zone */
    CHECK(!permitted_cmd(0x17, 0x81, 0x00, 0x00, NULL, 0)); /* data zone, no CRC */
    CHECK(!permitted_cmd(0x17, 0x02, 0x00, 0x00, NULL, 0)); /* slot 0 lock */
    CHECK(!permitted_cmd(0x17, 0x00, 0x52, 0x57, NULL, 0)); /* CRC bytes swapped */
    /* The example chip with DEV-CONFIG-01's unrevised byte 30 (90, not 9F): the
     * CRC an earlier review would have carried. */
    CHECK(!permitted_cmd(0x17, 0x00, 0x81, 0x84, NULL, 0));
    CHECK(!permitted_cmd(0x40, 0x04, 0x01, 0x00, NULL, 0)); /* create in slot 1 */
    CHECK(!permitted_cmd(0x40, 0x04, 0xFF, 0xFF, NULL, 0)); /* create into TempKey */
    CHECK(!permitted_cmd(0x40, 0x0C, 0x00, 0x00, NULL, 0)); /* create with digest */
    CHECK(!permitted_cmd(0x40, 0x00, 0x00, 0x00, NULL, 0)); /* the normal driver's, not ours */
    CHECK(!permitted_cmd(0x12, 0x00, 0x15, 0x00, &se_prov_target[84], 4));  /* bytes 84-87 */
    CHECK(!permitted_cmd(0x12, 0x80, 0x00, 0x00, &se_prov_target[0], 32));  /* block 0 */
    CHECK(!permitted_cmd(0x12, 0x80, 0x10, 0x00, &se_prov_target[64], 32)); /* block 2 */
    CHECK(!permitted_cmd(0x12, 0x00, 0x03, 0x00, &se_prov_target[12], 4));  /* bytes 12-15 */
    CHECK(!permitted_cmd(0x12, 0x82, 0x08, 0x00, &se_prov_target[32], 32)); /* data zone */
    CHECK(!permitted_cmd(0x12, 0x81, 0x00, 0x00, &se_prov_target[32], 32)); /* OTP zone */
    CHECK(!permitted_cmd(0x12, 0xC2, 0x08, 0x00, &se_prov_target[32], 32)); /* encrypted */

    /* No other opcode, whatever its parameters. */
    for (unsigned int op = 0; op < 256; op++) {
        if (op == 0x12 || op == 0x17 || op == 0x40) { continue; }
        CHECK(!permitted_cmd((uint8_t)op, 0x00, 0x00, 0x00, NULL, 0));
        CHECK(!permitted_cmd((uint8_t)op, 0x04, 0x00, 0x00, NULL, 0));
        CHECK(!permitted_cmd((uint8_t)op, 0x00, 0x57, 0x52, NULL, 0));
        CHECK(!permitted_cmd((uint8_t)op, 0x00, 0x04, 0x00, &se_prov_target[16], 4));
        CHECK(!permitted_cmd((uint8_t)op, 0x80, 0x08, 0x00, &se_prov_target[32], 32));
    }

    /* Framing: a wrong checksum, count or word address is refused. */
    uint8_t frame[SE_PROV_FRAME_MAX];
    size_t n = se_prov_build_frame(SE_PROV_FRAME_LOCK_CONFIG, 0, frame, sizeof(frame));

    for (size_t i = 0; i < n; i++) {
        for (unsigned int bit = 0; bit < 8; bit++) {
            frame[i] ^= (uint8_t)(1u << bit);
            CHECK(!se_prov_frame_permitted(frame, n));
            frame[i] ^= (uint8_t)(1u << bit);
        }
    }
    CHECK(se_prov_frame_permitted(frame, n));
    CHECK(!se_prov_frame_permitted(frame, n - 1));
    CHECK(!se_prov_frame_permitted(frame, 7));
    CHECK(!se_prov_frame_permitted(NULL, 8));
}

static void classify(const uint8_t zone[128], struct se_prov_view *view)
{
    uint8_t digest[32];

    ref_sha256(zone, 128, digest);
    se_prov_classify(zone, digest, view);
}

static void test_classifier(void)
{
    struct se_prov_view v;
    uint8_t zone[128];

    classify(FACTORY, &v);
    CHECK(v.state == SE_PROV_STATE_BLANK && v.serial_ok && !v.target_match);
    CHECK(v.diff_count == 50 && v.crc == 0x71BA); /* the example's factory CRC */

    classify(se_prov_target, &v);
    CHECK(v.state == SE_PROV_STATE_WRITTEN && v.serial_ok && v.target_match);
    CHECK(v.diff_count == 0 && v.crc == 0x5257);

    /* Every single-byte departure of a writable byte from the image is
     * "partial"; of an unwritable byte, "unknown". Never "written". */
    for (size_t i = 0; i < 128; i++) {
        memcpy(zone, se_prov_target, 128);
        zone[i] ^= 0x04;
        classify(zone, &v);
        CHECK(!v.target_match && v.diff_count == 1 && v.crc != 0x5257);
        if (i == 86 || i == 87) {
            CHECK(v.state == SE_PROV_STATE_UNKNOWN); /* a lock byte that is neither value */
        } else if (i < 16 || i == 84 || i == 85) {
            CHECK(v.state == SE_PROV_STATE_UNKNOWN);
        } else {
            CHECK(v.state == SE_PROV_STATE_PARTIAL);
        }
        CHECK(v.serial_ok == !(i < 4 || (i >= 8 && i <= 12)));
    }

    /* Half written: the first four writes applied to a blank chip. */
    memcpy(zone, FACTORY, 128);
    memcpy(&zone[16], &se_prov_target[16], 16);
    classify(zone, &v);
    CHECK(v.state == SE_PROV_STATE_PARTIAL && v.diff_count > 0 && v.diff_count < 50);

    /* Locked, and the image. */
    memcpy(zone, se_prov_target, 128);
    zone[87] = 0x00;
    classify(zone, &v);
    CHECK(v.state == SE_PROV_STATE_CONFIG_LOCKED && v.target_match && v.diff_count == 1);

    /* Locked, but not the image: any other byte off, including the data
     * lock and a slot lock bit. */
    for (size_t i = 0; i < 128; i++) {
        if (i == 87) { continue; }
        memcpy(zone, se_prov_target, 128);
        zone[87] = 0x00;
        zone[i] ^= 0x01;
        classify(zone, &v);
        CHECK(v.state == SE_PROV_STATE_CONFIG_LOCKED && !v.target_match);
    }
    memcpy(zone, se_prov_target, 128);
    zone[87] = 0x00;
    zone[86] = 0x00; /* both zones locked: beyond stage A */
    classify(zone, &v);
    CHECK(v.state == SE_PROV_STATE_CONFIG_LOCKED && !v.target_match);

    /* A blank chip that was locked without being written. */
    memcpy(zone, FACTORY, 128);
    zone[87] = 0x00;
    classify(zone, &v);
    CHECK(v.state == SE_PROV_STATE_CONFIG_LOCKED && !v.target_match);

    /* Lock bytes that are neither documented value, and a data zone locked
     * under an open configuration. */
    for (unsigned int lock = 1; lock < 256; lock++) {
        if (lock == 0x55) { continue; }
        memcpy(zone, se_prov_target, 128);
        zone[87] = (uint8_t)lock;
        classify(zone, &v);
        CHECK(v.state == SE_PROV_STATE_UNKNOWN && !v.target_match);
    }
    memcpy(zone, se_prov_target, 128);
    zone[86] = 0x00;
    classify(zone, &v);
    CHECK(v.state == SE_PROV_STATE_UNKNOWN);

    CHECK(strcmp(se_prov_state_str(SE_PROV_STATE_BLANK), "blank") == 0);
    CHECK(strcmp(se_prov_state_str(SE_PROV_STATE_PARTIAL), "partial") == 0);
    CHECK(strcmp(se_prov_state_str(SE_PROV_STATE_WRITTEN), "written") == 0);
    CHECK(strcmp(se_prov_state_str(SE_PROV_STATE_CONFIG_LOCKED), "config_locked") == 0);
    CHECK(strcmp(se_prov_state_str(SE_PROV_STATE_UNKNOWN), "unknown") == 0);
    CHECK(strcmp(se_prov_state_str((enum se_prov_state)99), "unknown") == 0);
}

/* The whole of stage A against the simulated chip, in order. */
static void test_happy_path(void)
{
    struct sim sim;
    uint8_t want[SE_PROV_FRAME_MAX];

    sim_init(&sim, FACTORY);

    run(&sim, LINE_STATUS);
    CHECK(has("\"ok\":true") && has("\"state\":\"blank\"") && has("\"serial_ok\":true"));
    CHECK(has("\"serial\":\"0123a1b2c3d4e5f6ee\"") && has("\"revision\":\"00006003\""));
    CHECK(has("\"lock_config\":\"55\"") && has("\"lock_value\":\"55\""));
    CHECK(has("\"slot_locked\":\"ffff\"") && has("\"crc\":\"ba71\""));
    CHECK(has("\"config_sha256\":"
              "\"9ce6d4bcc1e645f4d3ad1951e5f4f6dd4160265a82310f64793e46ae5955f8e3\""));
    CHECK(has("\"diff_count\":50") && has("\"diff_shown\":50"));
    CHECK(has("\"diff\":\"18:00>91,20:83>81,") && has(",30:8f>9f,") && has(",125:00>10\""));
    CHECK(sim.sends == 0);

    /* Dry run by default: all thirteen frames shown, none sent. */
    run(&sim, LINE_WRITE_DRY);
    CHECK(has("\"ok\":true") && has("\"dry_run\":true") && has("\"sent\":0"));
    CHECK(has("\"frames\":[\"030b12000400c00091008fc5\",\"030b1200050081208220"));
    CHECK(has("\"030b12000700bf449f8fe3fd\""));
    CHECK(sim.sends == 0 && memcmp(sim.zone, FACTORY, 128) == 0);
    run(&sim, "{\"cmd\":\"se_prov_write\",\"dry_run\":true}");
    CHECK(has("\"dry_run\":true") && sim.sends == 0);

    /* Lock is refused on a blank chip, dry or not. */
    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":false") && has("\"refused\":\"zone does not equal the image"));
    run(&sim, LINE_LOCK_DRY);
    CHECK(has("\"ok\":false") && has("\"refused\""));
    run(&sim, LINE_GENKEY);
    CHECK(has("\"refused\":\"configuration zone is not locked\""));
    run(&sim, LINE_PUBKEY);
    CHECK(has("\"refused\":\"configuration zone is not locked\""));
    run(&sim, LINE_SIGN);
    CHECK(has("\"refused\":\"configuration zone is not locked\""));
    CHECK(sim.sends == 0 && sim.pubkeys == 0 && sim.signs == 0);

    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":true") && has("\"dry_run\":false") && has("\"sent\":13"));
    CHECK(has("\"writes\":\"00,00,00,00,00,00,00,00,00,00,00,00,00\""));
    CHECK(has("\"state\":\"written\"") && has("\"diff_count\":0") && has("\"crc\":\"5752\""));
    CHECK(sim.sends == 13 && sim.sent_kind[SE_PROV_FRAME_WRITE] == 13);
    CHECK(memcmp(sim.zone, se_prov_target, 128) == 0);
    for (unsigned int i = 0; i < 13; i++) {
        size_t n = unhex(REVIEW_WRITES[i], want, sizeof(want));

        CHECK(sim.log_len[i] == n);
        check_bytes("write on the bus, in order", sim.log[i], want, n);
    }

    run(&sim, LINE_STATUS);
    CHECK(has("\"state\":\"written\"") && has("\"target_match\":true"));
    CHECK(has("\"diff_count\":0") && has("\"diff\":\"\"") && has("\"crc\":\"5752\""));
    CHECK(has("\"config_sha256\":"
              "\"7586f1ac23f96cc878770fda657f8eb841ac1b2911a5d63a01427523f693c3c6\""));

    /* Written is a state in which nothing more is written. */
    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":false") && has("\"refused\":\"already written"));
    CHECK(sim.sends == 13);

    /* The lock: a dry run first, by default. */
    run(&sim, LINE_LOCK_DRY);
    CHECK(has("\"ok\":true") && has("\"dry_run\":true") && has("\"sent\":false"));
    CHECK(has("\"frame\":\"0307170057529df0\"") && has("\"lock_config\":\"55\""));
    CHECK(sim.sends == 13 && sim.zone[87] == 0x55);

    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":true") && has("\"dry_run\":false") && has("\"sent\":true"));
    CHECK(has("\"status\":\"00\"") && has("\"lock_config\":\"00\""));
    CHECK(has("\"lock_value\":\"55\"") && has("\"state\":\"config_locked\""));
    CHECK(has("\"target_match\":true"));
    CHECK(sim.sends == 14 && sim.sent_kind[SE_PROV_FRAME_LOCK_CONFIG] == 1);
    CHECK(unhex(REVIEW_LOCK, want, sizeof(want)) == 8 && sim.log_len[13] == 8);
    check_bytes("lock on the bus", sim.log[13], want, 8);
    CHECK(sim.zone[87] == 0x00 && sim.zone[86] == 0x55);

    /* Locked: no second lock, no write. */
    run(&sim, LINE_LOCK);
    CHECK(has("\"refused\":\"configuration zone is already locked\""));
    run(&sim, LINE_WRITE);
    CHECK(has("\"refused\":\"configuration zone is locked\""));
    CHECK(sim.sends == 14);

    run(&sim, LINE_STATUS);
    CHECK(has("\"state\":\"config_locked\"") && has("\"target_match\":true"));
    CHECK(has("\"diff\":\"87:00>55\"") && has("\"diff_count\":1"));

    /* No key yet: the element's refusal is shown as it came. */
    run(&sim, LINE_PUBKEY);
    CHECK(has("\"ok\":false") && has("\"status\":\"0f\"") && has("\"stage\":\"genkey\""));
    run(&sim, LINE_SIGN);
    CHECK(has("\"ok\":false") && has("\"status\":\"0f\"") && has("\"stage\":\"sign\""));
    CHECK(has("\"data_locked\":false"));

    run(&sim, LINE_GENKEY);
    CHECK(has("\"ok\":true") && has("\"slot\":0"));
    CHECK(has("\"pubkey\":\"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
              "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\""));
    CHECK(sim.sends == 15 && sim.sent_kind[SE_PROV_FRAME_GENKEY_SLOT0] == 1);
    CHECK(unhex(REVIEW_GENKEY, want, sizeof(want)) == 8 && sim.log_len[14] == 8);
    check_bytes("genkey on the bus", sim.log[14], want, 8);

    run(&sim, LINE_PUBKEY);
    CHECK(has("\"ok\":true") && has("\"pubkey\":\"4041"));
    run(&sim, LINE_SIGN);
    CHECK(has("\"ok\":true") && has("\"r\":\"6816dcb682ab0554") && has("\"s\":\"6816dcb6"));
    /* Reading the key and signing sent no provisioning frame. */
    CHECK(sim.sends == 15 && sim.pubkeys == 2 && sim.signs == 2);
    CHECK(sim.sent_kind[SE_PROV_FRAME_WRITE] == 13 &&
          sim.sent_kind[SE_PROV_FRAME_LOCK_CONFIG] == 1 &&
          sim.sent_kind[SE_PROV_FRAME_GENKEY_SLOT0] == 1);
}

/* A line that must be refused without a single frame being sent. `state`
 * is the zone the chip starts in. */
static void refused(const uint8_t zone[128], const char *line, const char *why)
{
    struct sim sim;

    sim_init(&sim, zone);
    run(&sim, line);
    if (!(has("\"ok\":false") && has("\"refused\":\"") && (why == NULL || has(why)))) {
        failures++;
        printf("FAIL not refused as expected (%s): %s -> %s", why ? why : "any", line, reply);
    }
    checks++;
    CHECK(sim.sends == 0 && sim.pubkeys == 0 && sim.signs == 0);
    CHECK(memcmp(sim.zone, zone, 128) == 0);
}

static void test_refusals(void)
{
    uint8_t written[128];
    uint8_t locked[128];
    uint8_t zone[128];

    memcpy(written, se_prov_target, 128);
    memcpy(locked, se_prov_target, 128);
    locked[87] = 0x00;

    /* ---- the request itself ---- */
    refused(written, "", "bad request");
    refused(written, "se_prov_status", "bad request");
    refused(written, "{}", "bad request: no cmd");
    refused(written, "{\"cmd\":\"se_prov_format\"}", "unknown command");
    refused(written, "{\"cmd\":\"se_prov_lock\"}", "unknown command");
    refused(written, "{\"cmd\":\"se_prov_lock_data\"}", "unknown command");
    refused(written, "{\"cmd\":\"se_prov_lock_config_now\"}", "unknown command");
    refused(written, "{\"cmd\":\"SE_PROV_STATUS\"}", "unknown command");
    refused(written, "{\"cmd\":se_prov_status}", "bad request");
    refused(written, "{\"cmd\":\"se_prov_status\"", "bad request");
    refused(written, "{\"cmd\":\"se_prov_status\"} x", "text after the object");
    refused(written, "{\"cmd\":\"se_prov_status\",}", "trailing comma");
    refused(written, "{\"cmd\":\"se_prov_status\",\"cmd\":\"se_prov_write\"}", "given twice");
    refused(written, "{\"cmd\":\"se_prov_status\",\"mode\":128}", "unknown field");
    refused(written, "{\"cmd\":\"se_prov_status\",\"dry_run\":false}", "does not take");
    refused(written, "{\"cmd\":\"se_prov_write\",\"slot\":0}", "does not take");
    refused(written, "{\"cmd\":\"se_prov_write\",\"crc\":\"5752\"}", "does not take");
    refused(written, "{\"cmd\":\"se_prov_status\",\"confirm\":\"a\\\"b\"}", "bad request");

    /* ---- dry_run: only the bare word false makes anything happen ---- */
    static const char *const not_false[] = {
        "\"false\"", "0", "False", "FALSE", "no", "null", "f", "falsee", "-1",
    };
    for (size_t i = 0; i < sizeof(not_false) / sizeof(not_false[0]); i++) {
        char line[SE_PROV_REQUEST_MAX];

        snprintf(line, sizeof(line), "{\"cmd\":\"se_prov_write\",\"dry_run\":%s}", not_false[i]);
        refused(FACTORY, line, "bad request");
        snprintf(line, sizeof(line),
                 "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\","
                 "\"confirm\":\"" SE_PROV_CONFIRM_LOCK "\",\"dry_run\":%s}", not_false[i]);
        refused(written, line, "bad request");
    }
    refused(written,
            "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\",\"confirm\":\""
            SE_PROV_CONFIRM_LOCK "\",\"dry_run\":true,\"dry_run\":false}", "given twice");

    /* ---- se_prov_write ---- */
    refused(written, LINE_WRITE, "already written");
    refused(locked, LINE_WRITE, "configuration zone is locked");
    refused(locked, LINE_WRITE_DRY, "configuration zone is locked");
    memcpy(zone, FACTORY, 128);
    zone[13] ^= 0x01; /* an unwritable byte differs: not the chip the image is for */
    refused(zone, LINE_WRITE, "state is unknown");
    memcpy(zone, se_prov_target, 128);
    zone[87] = 0xAA;
    refused(zone, LINE_WRITE, "state is unknown");
    memcpy(zone, se_prov_target, 128);
    zone[86] = 0x00;
    refused(zone, LINE_WRITE, "state is unknown");

    /* ---- se_prov_lock_config ---- */
    refused(FACTORY, LINE_LOCK, "zone does not equal the image");
    refused(locked, LINE_LOCK, "already locked");
    /* One writable byte off the image: never locked, whatever is typed. */
    for (size_t i = 16; i < 128; i++) {
        if (i >= 84 && i <= 87) { continue; }
        memcpy(zone, se_prov_target, 128);
        zone[i] ^= 0x80;
        refused(zone, LINE_LOCK, "zone does not equal the image");
    }
    /* A SlotLocked bit cleared would freeze a slot for ever at the lock. */
    memcpy(zone, se_prov_target, 128);
    zone[88] = 0xFE;
    refused(zone, LINE_LOCK, "zone does not equal the image");
    /* The crc argument. */
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"confirm\":\"" SE_PROV_CONFIRM_LOCK
                     "\",\"dry_run\":false}", "required field is missing");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5257\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "crc argument does not match");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"1234\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "crc argument does not match");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"476\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "four hex digits");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"575200\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "four hex digits");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":476,\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "four hex digits");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"0x6e\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\",\"dry_run\":false}", "four hex digits");
    /* The confirmation. */
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\",\"dry_run\":false}",
            "required field is missing");
    static const char *const bad_confirm[] = {
        "", "LOCK CONFIG", "lock config 0123a1b2c3d4e5f6ee forever",
        "LOCK CONFIG 0123A1B2C3D4E5F6EE FOREVER ", " LOCK CONFIG 0123A1B2C3D4E5F6EE FOREVER",
        "LOCK CONFIG 0123A1B2C3D4E5F6EF FOREVER", "LOCK CONFIG 0123a1b2c3d4e5f6ee FOREVER",
        "LOCK  CONFIG 0123A1B2C3D4E5F6EE FOREVER", "NEW KEY SLOT 0", "yes",
    };
    for (size_t i = 0; i < sizeof(bad_confirm) / sizeof(bad_confirm[0]); i++) {
        char line[SE_PROV_REQUEST_MAX];

        snprintf(line, sizeof(line),
                 "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\",\"confirm\":\"%s\","
                 "\"dry_run\":false}", bad_confirm[i]);
        refused(written, line, "confirm string does not match");
    }
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\",\"confirm\":0,"
                     "\"dry_run\":false}", "confirm string does not match");
    /* A dry run is held to the same checks. */
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5257\",\"confirm\":\""
                     SE_PROV_CONFIRM_LOCK "\"}", "crc argument does not match");
    refused(written, "{\"cmd\":\"se_prov_lock_config\",\"crc\":\"5752\",\"confirm\":\"x\"}",
            "confirm string does not match");

    /* ---- the key commands ---- */
    refused(written, LINE_GENKEY, "configuration zone is not locked");
    refused(FACTORY, LINE_GENKEY, "configuration zone is not locked");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":1,\"confirm\":\"NEW KEY SLOT 0\"}",
            "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":\"0\",\"confirm\":\"NEW KEY SLOT 0\"}",
            "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":00,\"confirm\":\"NEW KEY SLOT 0\"}",
            "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":-0,\"confirm\":\"NEW KEY SLOT 0\"}",
            "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"confirm\":\"NEW KEY SLOT 0\"}",
            "required field is missing");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":0}", "required field is missing");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":0,\"confirm\":\"NEW KEY SLOT 1\"}",
            "confirm string does not match");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":0,\"confirm\":\"new key slot 0\"}",
            "confirm string does not match");
    refused(locked, "{\"cmd\":\"se_prov_genkey\",\"slot\":0,\"confirm\":\"NEW KEY SLOT 0\","
                    "\"dry_run\":false}", "does not take");
    refused(locked, "{\"cmd\":\"se_prov_pubkey\"}", "required field is missing");
    refused(locked, "{\"cmd\":\"se_prov_pubkey\",\"slot\":3}", "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_pubkey\",\"slot\":14}", "only slot 0");
    refused(locked, "{\"cmd\":\"se_prov_sign_test\"}", "required field is missing");
    refused(locked, "{\"cmd\":\"se_prov_sign_test\",\"digest\":\"00\"}", "64 hex digits");
    refused(locked, "{\"cmd\":\"se_prov_sign_test\",\"digest\":\"zz"
                    "e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9\"}",
            "64 hex digits");
    refused(locked, "{\"cmd\":\"se_prov_sign_test\",\"slot\":1,\"digest\":\"97"
                    "e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9\"}",
            "does not take");
    /* Locked, but not the reviewed image: the key is not created or used.
     * This includes a chip whose data zone is already locked (past stage A)
     * and a chip that was locked blank. */
    for (size_t i = 0; i < 128; i++) {
        if (i == 87 || i < 4 || (i >= 8 && i <= 12)) { continue; }
        memcpy(zone, locked, 128);
        zone[i] ^= 0x02;
        refused(zone, LINE_GENKEY, "locked configuration is not the reviewed image");
        refused(zone, LINE_PUBKEY, "locked configuration is not the reviewed image");
        refused(zone, LINE_SIGN, "locked configuration is not the reviewed image");
    }
    memcpy(zone, FACTORY, 128);
    zone[87] = 0x00;
    refused(zone, LINE_GENKEY, "locked configuration is not the reviewed image");

    /* ---- another chip: everything is refused, in every state ---- */
    static const char *const all_lines[] = { LINE_WRITE, LINE_WRITE_DRY, LINE_LOCK, LINE_LOCK_DRY,
                                             LINE_GENKEY, LINE_PUBKEY, LINE_SIGN };
    static const size_t serial_bytes[] = { 0, 1, 2, 3, 8, 9, 10, 11, 12 };
    const uint8_t *const states[] = { FACTORY, written, locked };

    for (size_t st = 0; st < 3; st++) {
        for (size_t b = 0; b < 9; b++) {
            memcpy(zone, states[st], 128);
            zone[serial_bytes[b]] ^= 0x10;
            for (size_t l = 0; l < sizeof(all_lines) / sizeof(all_lines[0]); l++) {
                refused(zone, all_lines[l], "bound to serial 0123a1b2c3d4e5f6ee");
            }
            refused(zone, LINE_STATUS, "bound to serial 0123a1b2c3d4e5f6ee");
            CHECK(has("\"serial_ok\":false") && has("\"state\":\"unknown\"") && !has("\"diff\""));
        }
    }

    /* ---- another revision of the part ---- */
    for (size_t st = 0; st < 3; st++) {
        for (size_t l = 0; l < sizeof(all_lines) / sizeof(all_lines[0]); l++) {
            struct sim sim;

            sim_init(&sim, states[st]);
            sim.revision[3] = 0x02;
            run(&sim, all_lines[l]);
            CHECK(has("\"ok\":false") && has("\"refused\":\"revision is not 00006003\""));
            CHECK(sim.sends == 0 && sim.pubkeys == 0 && sim.signs == 0);
        }
    }

    /* ---- the element cannot be read ---- */
    for (size_t l = 0; l < sizeof(all_lines) / sizeof(all_lines[0]); l++) {
        struct sim sim;

        sim_init(&sim, written);
        sim.fail_read = true;
        run(&sim, all_lines[l]);
        CHECK(has("\"ok\":false") && has("\"refused\":\"cannot read the element\""));
        CHECK(has("\"error\":\"no wake response\""));
        CHECK(sim.sends == 0 && sim.pubkeys == 0 && sim.signs == 0);
    }

    /* ---- no element access at all ---- */
    struct se_prov_ops none;

    memset(&none, 0, sizeof(none));
    CHECK(se_prov_run(&none, LINE_STATUS, reply, sizeof(reply)) > 0);
    CHECK(has("\"refused\":\"internal: no element access\""));
    CHECK(se_prov_run(NULL, LINE_STATUS, reply, sizeof(reply)) > 0);
    CHECK(has("\"ok\":false"));
    CHECK(se_prov_run(NULL, LINE_STATUS, NULL, 0) == 0);
}

/* What happens when the element itself says no, or says nothing. */
static void test_element_faults(void)
{
    struct sim sim;
    unsigned int reads;

    /* The lock is refused by the element: reported verbatim, and nothing
     * else happens. Not one more frame, not even a read. */
    sim_init(&sim, se_prov_target);
    sim.refuse_send_at = 0;
    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":false") && has("\"sent\":true") && has("\"status\":\"0f\""));
    CHECK(has("\"error\":\"element cannot execute command\"") && has("\"stage\":\"command\""));
    CHECK(!has("\"lock_config\"") && !has("refused"));
    CHECK(sim.sends == 1 && sim.sent_kind[SE_PROV_FRAME_LOCK_CONFIG] == 1);
    CHECK(sim.reads == 1); /* the read before the lock; none after */
    CHECK(sim.zone[87] == 0x55);

    /* A real mismatch inside the element (its contents changed after our
     * read is impossible here, so the model is told to refuse): same. Then
     * the operator may ask again; that is a new command, with a new read. */
    reads = sim.reads;
    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":true") && sim.sends == 2 && sim.reads == reads + 2);
    CHECK(sim.zone[87] == 0x00);

    /* The bus reports that the Lock frame was not acknowledged. That is not
     * proof the element never took it, so the Lock is not sent again and the
     * chip is read: the reply carries the lock byte as it now is. */
    sim_init(&sim, se_prov_target);
    sim.not_acked_at = 0;
    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":false") && has("\"sent\":false"));
    CHECK(has("\"error\":\"command not acknowledged\"") && !has("\"status\""));
    CHECK(has("\"lock_config\":\"55\"") && has("\"state\":\"written\""));
    CHECK(sim.sends == 1 && sim.reads == 2 && sim.zone[87] == 0x55);

    /* The Lock frame goes out and the answer is lost. The lock is NOT sent
     * again; the chip is read, and the reply says what it found. */
    sim_init(&sim, se_prov_target);
    sim.lose_answer_at = 0;
    run(&sim, LINE_LOCK);
    CHECK(has("\"ok\":false") && has("\"sent\":true") && !has("\"status\""));
    CHECK(has("\"error\":\"no response to command\""));
    CHECK(has("\"lock_config\":\"00\"") && has("\"state\":\"config_locked\""));
    CHECK(has("\"target_match\":true"));
    CHECK(sim.sends == 1 && sim.reads == 2);

    /* A write fails half way: the run stops there, the reply says where,
     * nothing is locked, and the command can simply be given again. */
    sim_init(&sim, FACTORY);
    sim.refuse_send_at = 6;
    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":false") && has("\"sent\":7"));
    CHECK(has("\"writes\":\"00,00,00,00,00,00,0f\"") && has("\"status\":\"0f\""));
    CHECK(has("\"state\":\"partial\""));
    CHECK(sim.sends == 7 && sim.zone[87] == 0x55);
    run(&sim, LINE_LOCK);
    CHECK(has("\"refused\":\"zone does not equal the image"));
    CHECK(sim.sends == 7);
    run(&sim, LINE_STATUS);
    CHECK(has("\"state\":\"partial\""));
    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":true") && has("\"sent\":13") && has("\"state\":\"written\""));
    CHECK(sim.sends == 20 && memcmp(sim.zone, se_prov_target, 128) == 0);

    /* A write whose answer is lost: no status to show, the run stops, and
     * the read-back decides. */
    sim_init(&sim, FACTORY);
    sim.lose_answer_at = 12;
    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":false") && has("\"sent\":13") && has(",00,xx\""));
    CHECK(has("\"state\":\"written\""));

    /* A write that is never acknowledged. */
    sim_init(&sim, FACTORY);
    sim.not_acked_at = 0;
    run(&sim, LINE_WRITE);
    CHECK(has("\"ok\":false") && has("\"sent\":0") && has("\"writes\":\"xx\""));
    CHECK(has("\"state\":\"blank\""));

    /* GenKey refused, or its answer lost: reported, never sent twice. */
    uint8_t locked[128];

    memcpy(locked, se_prov_target, 128);
    locked[87] = 0x00;
    sim_init(&sim, locked);
    sim.refuse_send_at = 0;
    run(&sim, LINE_GENKEY);
    CHECK(has("\"ok\":false") && has("\"status\":\"0f\"") && !has("\"pubkey\""));
    CHECK(sim.sends == 1 && !sim.key_present);
    sim_init(&sim, locked);
    sim.lose_answer_at = 0;
    run(&sim, LINE_GENKEY);
    CHECK(has("\"ok\":false") && has("\"error\":\"no response to command\""));
    CHECK(!has("\"pubkey\"") && sim.sends == 1 && sim.key_present);
}

/* Every reply must fit the console's line, whole. */
static void test_reply_sizes(void)
{
    struct sim sim;
    uint8_t zone[128];
    size_t longest = 0;

    /* The most differences a chip with the right serial can show. */
    for (size_t i = 0; i < 128; i++) { zone[i] = (uint8_t)~se_prov_target[i]; }
    memcpy(&zone[0], &se_prov_target[0], 4);
    memcpy(&zone[8], &se_prov_target[8], 5);
    zone[86] = 0x55;
    zone[87] = 0x55;
    sim_init(&sim, zone);
    run(&sim, LINE_STATUS);
    CHECK(has("\"ok\":true") && has("\"diff_count\":117") && has("\"diff_shown\":50"));
    longest = strlen(reply);

    sim_init(&sim, FACTORY);
    run(&sim, LINE_WRITE_DRY);
    CHECK(has("\"ok\":true") && has("1c008096\"]"));
    if (strlen(reply) > longest) { longest = strlen(reply); }
    run(&sim, LINE_STATUS);
    if (strlen(reply) > longest) { longest = strlen(reply); }
    CHECK(longest + 1 < SE_PROV_LINE_MAX);

    /* A reply that does not fit is replaced by a refusal, never cut. */
    struct se_prov_ops ops = sim_ops(&sim);
    size_t n = se_prov_run(&ops, LINE_STATUS, reply, 200);

    CHECK(n > 0 && n < 200 && has("\"ok\":false") && has("reply too long"));
    CHECK(strcmp(&reply[n - 3], "}\r\n") == 0);
    CHECK(se_prov_run(&ops, LINE_STATUS, reply, 8) == 0);
}

static void dump_frames(void)
{
    static const char *const names[] = { "write", "lock_config", "genkey_create" };

    for (int kind = 0; kind < SE_PROV_FRAME_COUNT; kind++) {
        for (unsigned int index = 0; index < SE_PROV_WRITE_COUNT; index++) {
            uint8_t frame[SE_PROV_FRAME_MAX];
            size_t n = se_prov_build_frame((enum se_prov_frame)kind, index, frame, sizeof(frame));

            if (n == 0) { continue; }
            if (kind == SE_PROV_FRAME_WRITE) {
                printf("write%u", index + 1);
            } else {
                printf("%s", names[kind]);
            }
            for (size_t i = 0; i < n; i++) { printf(" %02X", frame[i]); }
            printf("\n");
        }
    }
}

int main(int argc, char **argv)
{
    static const uint8_t abc_digest[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    };
    uint8_t digest[32];
    const char *hex_path = NULL;

    if (argc > 1 && strcmp(argv[1], "--dump") == 0) {
        dump_frames();
        return EXIT_SUCCESS;
    }
    if (argc > 2 && strcmp(argv[1], "--replies") == 0) {
        print_replies = true;
        hex_path = argv[2];
    } else if (argc > 1) {
        hex_path = argv[1];
    }
    if (hex_path == NULL) {
        printf("usage: %s [--replies] <dev-config-01.bin.hex> | --dump\n", argv[0]);
        return EXIT_FAILURE;
    }

    ref_sha256((const uint8_t *)"abc", 3, digest);
    check_bytes("reference sha256", digest, abc_digest, 32);

    test_image(hex_path);
    test_review_frames();
    test_frame_sweep();
    test_frame_permitted();
    test_classifier();
    test_happy_path();
    test_refusals();
    test_element_faults();
    test_reply_sizes();
    if (print_replies) {
        return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (failures != 0) {
        printf("secure element provisioning test: %d of %d checks FAILED\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("secure element provisioning test: %d checks passed\n", checks);
    printf("frames the provisioning module can build: 13 Write (configuration zone, the "
           "reviewed image),\n  1 Lock (17 00 + the image CRC: configuration zone, CRC checked), "
           "1 GenKey (40 04 0000: create, slot 0)\n");
    return EXIT_SUCCESS;
}
