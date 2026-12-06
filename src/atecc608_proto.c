/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ATECC608 secure element: protocol logic (see inc/atecc608_proto.h).
 *
 * No Zephyr headers: this file is also built by the host test.
 *
 * Sources for the numbers below: the ATECC608A datasheet (I/O groups 10.1,
 * status codes 10.3, address encoding 10.5, GenKey 11.7, Info 11.8, Nonce
 * 11.12, Random 11.14, Read 11.15, Sign 11.20, configuration zone table
 * 2-4), Microchip AN2237 for the two revision values, and Microchip's
 * CryptoAuthLib (commit d0b9a77) for the waits and response sizes:
 * lib/calib/calib_execution.c (device_execution_time_608_m0, the table for
 * the clock divider this configuration keeps), calib_command.h, calib_sign.c,
 * calib_genkey.c, calib_nonce.c. docs/SECURE-ELEMENT-STATUS.md lists them
 * with links.
 */
#include "atecc608_proto.h"

#include <string.h>

/* Read is pinned to the configuration zone with the 32-byte flag: zone bits
 * 0-1 are zero, so neither the data zone nor the OTP zone can be addressed,
 * and no four-byte variant exists. */
#define READ_ZONE_CONFIG_32 0x80
/* Nonce: bits 0-1 = 3 pass-through (the input is stored unchanged), bit 5 = 0
 * a 32-byte input, bits 6-7 = 01 the Message Digest Buffer as target. TempKey
 * is deliberately not the target: it carries the state of the authorization
 * and attestation flows, and a value chosen outside must not land in it. */
#define NONCE_MODE_DIGEST_TO_MSGDIGBUF 0x43
/* Sign: bit 7 = 1 the message comes from outside, bit 5 = 1 it is in the
 * Message Digest Buffer. Bit 6 (include the serial number) belongs to
 * internally generated messages and stays clear; bits 0-4 must be zero. */
#define SIGN_MODE_EXTERNAL_MSGDIGBUF 0xA0
/* GenKey: mode 0x00 computes the public key of the private key already in
 * the slot. Bit 2 would generate a new private key over it, and bits 3 and 4
 * write a digest to TempKey; none of them can be expressed here. */
#define GENKEY_MODE_PUBLIC 0x00

/* What the builder's `arg` means for a command. */
enum arg_kind {
    ARG_NONE = 0,   /* must be zero */
    ARG_BLOCK,      /* configuration block 0..3 */
    ARG_KEY_SLOT,   /* a slot on the allow-list */
};

struct cmd_desc {
    uint8_t opcode;
    uint8_t param1;
    uint8_t arg;      /* enum arg_kind */
    uint8_t in_len;   /* data bytes the command carries */
    uint8_t out_len;  /* payload bytes of a successful response; 0 = status only */
    uint8_t exec_ms;  /* wait before the first read attempt */
    uint8_t poll_ms;  /* how long past exec_ms to keep asking */
};

/* The whole command set. Waits are the reference library's figures for the
 * 608 at its fastest clock (Info 5, Read 5, Random 23, Nonce 20, Sign 115,
 * GenKey 115 ms), which already exceed the datasheet's typical times (0.5,
 * 0.8 to 1.2, 15, 11 to 17, 60 to 75 and 59 to 90 ms). The transport keeps
 * polling for poll_ms beyond them, so a slow part is waited for rather than
 * misread. The sums stay well inside the element's 0.7 s watchdog: the
 * signing sequence (Random, Nonce, Sign) is at most 158 ms of waits and
 * 260 ms of polling. */
static const struct cmd_desc commands[ATECC608_CMD_COUNT] = {
    [ATECC608_CMD_INFO_REVISION] = { ATECC608_OP_INFO, 0x00, ARG_NONE, 0,
                                     ATECC608_REVISION_LEN, 5, 20 },
    [ATECC608_CMD_READ_CONFIG_BLOCK] = { ATECC608_OP_READ, READ_ZONE_CONFIG_32, ARG_BLOCK, 0,
                                         ATECC608_BLOCK_LEN, 5, 20 },
    [ATECC608_CMD_RANDOM] = { ATECC608_OP_RANDOM, 0x00, ARG_NONE, 0,
                              ATECC608_RANDOM_LEN, 23, 20 },
    [ATECC608_CMD_NONCE_DIGEST] = { ATECC608_OP_NONCE, NONCE_MODE_DIGEST_TO_MSGDIGBUF, ARG_NONE,
                                    ATECC608_DIGEST_LEN, 0, 20, 40 },
    [ATECC608_CMD_SIGN_DIGEST] = { ATECC608_OP_SIGN, SIGN_MODE_EXTERNAL_MSGDIGBUF, ARG_KEY_SLOT,
                                   0, ATECC608_SIGNATURE_LEN, 115, 200 },
    [ATECC608_CMD_GENKEY_PUBLIC] = { ATECC608_OP_GENKEY, GENKEY_MODE_PUBLIC, ARG_KEY_SLOT, 0,
                                     ATECC608_PUBKEY_LEN, 115, 200 },
};

/* The slots Sign and GenKey may name. One entry, on purpose. */
static const uint8_t key_slots[] = { ATECC608_SIGN_SLOT };

/* Compile-time half of the allow-list (the host test is the other half): the
 * table has exactly six rows, the opcode constants are the reviewed ones and
 * the three key-using commands have exactly the reviewed modes. Changing any
 * of these without changing these lines does not build. */
_Static_assert(ATECC608_CMD_COUNT == 6,
               "the command set is Info, Read, Random, Nonce, Sign, GenKey");
_Static_assert(sizeof(commands) / sizeof(commands[0]) == 6, "one row per command");
_Static_assert(ATECC608_OP_INFO == 0x30 && ATECC608_OP_READ == 0x02 &&
               ATECC608_OP_RANDOM == 0x1B, "the reading opcodes");
_Static_assert(ATECC608_OP_NONCE == 0x16 && ATECC608_OP_SIGN == 0x41 &&
               ATECC608_OP_GENKEY == 0x40, "the key-using opcodes");
_Static_assert(NONCE_MODE_DIGEST_TO_MSGDIGBUF == 0x43 && SIGN_MODE_EXTERNAL_MSGDIGBUF == 0xA0,
               "Nonce and Sign have one mode each");
_Static_assert((GENKEY_MODE_PUBLIC & 0x04) == 0 && GENKEY_MODE_PUBLIC == 0x00,
               "GenKey computes a public key and never creates a private key");
_Static_assert(sizeof(key_slots) == 1 && ATECC608_SIGN_SLOT == 0,
               "the key slot allow-list holds slot 0 only");
_Static_assert(ATECC608_CONFIG_BLOCKS * ATECC608_BLOCK_LEN == ATECC608_CONFIG_LEN,
               "the configuration zone is four 32-byte blocks");
_Static_assert(ATECC608_RSP_MAX_LEN == ATECC608_SIGNATURE_LEN + 3,
               "the response buffer holds the longest answer");

bool atecc608_key_slot_allowed(uint8_t slot)
{
    for (size_t i = 0; i < sizeof(key_slots); i++) {
        if (key_slots[i] == slot) {
            return true;
        }
    }
    return false;
}

uint16_t atecc608_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0;

    for (size_t i = 0; i < len; i++) {
        for (unsigned int mask = 1; mask < 0x100; mask <<= 1) {
            unsigned int data_bit = (data[i] & mask) ? 1u : 0u;
            unsigned int crc_bit = crc >> 15;

            crc = (uint16_t)(crc << 1);
            if (data_bit != crc_bit) {
                crc ^= 0x8005;
            }
        }
    }
    return crc;
}

static bool crc_matches(const uint8_t *group, size_t count)
{
    uint16_t crc = atecc608_crc16(group, count - 2);

    return group[count - 2] == (uint8_t)(crc & 0xFF) && group[count - 1] == (uint8_t)(crc >> 8);
}

size_t atecc608_build_command(enum atecc608_cmd cmd, uint8_t arg, const uint8_t *data,
                              size_t data_len, uint8_t *frame, size_t cap)
{
    if ((unsigned int)cmd >= ATECC608_CMD_COUNT || frame == NULL) {
        return 0;
    }

    const struct cmd_desc *desc = &commands[cmd];
    size_t frame_len = (size_t)ATECC608_CMD_FRAME_LEN + desc->in_len;
    uint16_t param2 = 0;

    switch (desc->arg) {
    case ARG_BLOCK:
        if (arg >= ATECC608_CONFIG_BLOCKS) {
            return 0;
        }
        /* A word address: block number in bits 3 and up, word offset (always
         * zero for a 32-byte read) in bits 0-2. */
        param2 = (uint16_t)(arg << 3);
        break;
    case ARG_KEY_SLOT:
        if (!atecc608_key_slot_allowed(arg)) {
            return 0;
        }
        param2 = arg;
        break;
    default:
        if (arg != 0) {
            return 0;
        }
        break;
    }
    /* Data is accepted only by the command that carries it, and only in its
     * one length; a command without data refuses a stray buffer. */
    if (desc->in_len == 0 ? (data != NULL || data_len != 0)
                          : (data == NULL || data_len != desc->in_len)) {
        return 0;
    }
    if (cap < frame_len) {
        return 0;
    }

    frame[0] = ATECC608_WORD_COMMAND;
    frame[1] = (uint8_t)(frame_len - 1); /* count: itself through the CRC */
    frame[2] = desc->opcode;
    frame[3] = desc->param1;
    frame[4] = (uint8_t)(param2 & 0xFF); /* low byte first */
    frame[5] = (uint8_t)(param2 >> 8);
    if (desc->in_len != 0) {
        memcpy(&frame[6], data, desc->in_len);
    }

    /* The word address is not covered. */
    uint16_t crc = atecc608_crc16(&frame[1], frame_len - 3);

    frame[frame_len - 2] = (uint8_t)(crc & 0xFF);
    frame[frame_len - 1] = (uint8_t)(crc >> 8);
    return frame_len;
}

size_t atecc608_build_control(enum atecc608_ctl ctl, uint8_t frame[1])
{
    if (frame == NULL) {
        return 0;
    }
    switch (ctl) {
    case ATECC608_CTL_SLEEP:
        frame[0] = ATECC608_WORD_SLEEP;
        return 1;
    case ATECC608_CTL_IDLE:
        frame[0] = ATECC608_WORD_IDLE;
        return 1;
    default:
        return 0;
    }
}

uint32_t atecc608_exec_ms(enum atecc608_cmd cmd)
{
    return (unsigned int)cmd < ATECC608_CMD_COUNT ? commands[cmd].exec_ms : 0;
}

uint32_t atecc608_poll_ms(enum atecc608_cmd cmd)
{
    return (unsigned int)cmd < ATECC608_CMD_COUNT ? commands[cmd].poll_ms : 0;
}

size_t atecc608_response_len(enum atecc608_cmd cmd)
{
    if ((unsigned int)cmd >= ATECC608_CMD_COUNT) {
        return 0;
    }
    /* count + payload + crc[2]; a command without a payload answers with a
     * status group. */
    return commands[cmd].out_len == 0 ? ATECC608_STATUS_RSP_LEN
                                      : (size_t)commands[cmd].out_len + 3;
}

static enum atecc608_err status_to_err(uint8_t status)
{
    switch (status) {
    case 0x01: return ATECC608_ERR_MISCOMPARE;
    case 0x03: return ATECC608_ERR_PARSE;
    case 0x05: return ATECC608_ERR_ECC_FAULT;
    case 0x07: return ATECC608_ERR_SELF_TEST;
    case 0x08: return ATECC608_ERR_HEALTH_TEST;
    case 0x0F: return ATECC608_ERR_EXECUTION;
    case 0x11: return ATECC608_ERR_WOKEN;
    case 0xEE: return ATECC608_ERR_WATCHDOG;
    case 0xFF: return ATECC608_ERR_COMMS;
    /* 0x00 is "success with no data". Where data was due it is as wrong as
     * an unknown code; the caller handles the commands that return none. */
    default: return ATECC608_ERR_STATUS;
    }
}

enum atecc608_err atecc608_check_wake(const uint8_t rsp[ATECC608_WAKE_RSP_LEN])
{
    static const uint8_t expected[ATECC608_WAKE_RSP_LEN] = { 0x04, 0x11, 0x33, 0x43 };

    if (rsp == NULL) {
        return ATECC608_ERR_ARG;
    }
    if (memcmp(rsp, expected, sizeof(expected)) == 0) {
        return ATECC608_OK;
    }
    /* A part that failed its power-on self test answers with status 0x07 in
     * place of 0x11. The checksum is deliberately not required here: the
     * reference library matches a literal for this case whose last two bytes
     * differ from the checksum computed the documented way, and reporting a
     * self-test failure as "garbage" would hide the more useful fact. */
    if (rsp[0] == ATECC608_WAKE_RSP_LEN && rsp[1] == 0x07) {
        return ATECC608_ERR_SELF_TEST;
    }
    return ATECC608_ERR_BAD_WAKE;
}

enum atecc608_err atecc608_parse_group(const uint8_t *rsp, size_t len, size_t data_len,
                                       const uint8_t **data)
{
    if (rsp == NULL || data == NULL || data_len > ATECC608_RSP_MAX_LEN - 3) {
        return ATECC608_ERR_ARG;
    }
    *data = NULL;
    if (len < ATECC608_STATUS_RSP_LEN) {
        return ATECC608_ERR_LENGTH;
    }

    size_t count = rsp[0];

    /* A four-byte group is always a status. */
    if (count == ATECC608_STATUS_RSP_LEN) {
        if (!crc_matches(rsp, ATECC608_STATUS_RSP_LEN)) {
            return ATECC608_ERR_CRC;
        }
        if (data_len == 0 && rsp[1] == 0x00) {
            *data = &rsp[1];
            return ATECC608_OK;
        }
        return status_to_err(rsp[1]);
    }
    /* Anything else must be exactly the result this command produces. A
     * count of 0xFF (an idle bus reads as all ones) lands here too. */
    size_t full = data_len + 3;

    if (data_len == 0 || count != full || len < full) {
        return ATECC608_ERR_LENGTH;
    }
    if (!crc_matches(rsp, full)) {
        return ATECC608_ERR_CRC;
    }
    *data = &rsp[1];
    return ATECC608_OK;
}

enum atecc608_err atecc608_parse_response(enum atecc608_cmd cmd, const uint8_t *rsp,
                                          size_t len, const uint8_t **data)
{
    if ((unsigned int)cmd >= ATECC608_CMD_COUNT) {
        return ATECC608_ERR_ARG;
    }
    return atecc608_parse_group(rsp, len, commands[cmd].out_len, data);
}

bool atecc608_response_status(const uint8_t *rsp, size_t len, uint8_t *status)
{
    if (rsp == NULL || status == NULL || len < ATECC608_STATUS_RSP_LEN ||
        rsp[0] != ATECC608_STATUS_RSP_LEN || !crc_matches(rsp, ATECC608_STATUS_RSP_LEN)) {
        return false;
    }
    *status = rsp[1];
    return true;
}

bool atecc608_err_is_transient(enum atecc608_err err)
{
    switch (err) {
    case ATECC608_ERR_NO_RESPONSE:
    case ATECC608_ERR_NO_ACK:
    case ATECC608_ERR_LENGTH:
    case ATECC608_ERR_CRC:
    case ATECC608_ERR_WOKEN:
    case ATECC608_ERR_WATCHDOG:
    case ATECC608_ERR_COMMS:
        return true;
    default:
        return false;
    }
}

const char *atecc608_err_str(enum atecc608_err err)
{
    switch (err) {
    case ATECC608_OK: return "ok";
    case ATECC608_ERR_ARG: return "internal: bad request";
    case ATECC608_ERR_BUS_NOT_READY: return "i2c bus not ready";
    case ATECC608_ERR_BUS_TIMEOUT: return "i2c transfer timed out";
    case ATECC608_ERR_NO_WAKE: return "no wake response";
    case ATECC608_ERR_BAD_WAKE: return "unexpected wake response";
    case ATECC608_ERR_SELF_TEST: return "element reports self-test failure";
    case ATECC608_ERR_NO_RESPONSE: return "no response to command";
    case ATECC608_ERR_LENGTH: return "bad response length";
    case ATECC608_ERR_CRC: return "bad response crc";
    case ATECC608_ERR_MISCOMPARE: return "element status 01";
    case ATECC608_ERR_PARSE: return "element rejected command (parse error)";
    case ATECC608_ERR_ECC_FAULT: return "element status 05";
    case ATECC608_ERR_HEALTH_TEST: return "element reports rng health-test failure";
    case ATECC608_ERR_EXECUTION: return "element cannot execute command";
    case ATECC608_ERR_WOKEN: return "element restarted mid-exchange";
    case ATECC608_ERR_WATCHDOG: return "element watchdog about to expire";
    case ATECC608_ERR_COMMS: return "element saw a corrupt command";
    case ATECC608_ERR_STATUS: return "unexpected element status";
    case ATECC608_ERR_NO_ACK: return "command not acknowledged";
    }
    return "unknown error";
}

void atecc608_decode_config(const uint8_t zone[ATECC608_CONFIG_LEN],
                            struct atecc608_config *out)
{
    memcpy(&out->serial[0], &zone[0], 4);
    memcpy(&out->serial[4], &zone[8], 5);
    memcpy(out->rev_num, &zone[4], 4);
    out->i2c_addr = zone[16];
    out->lock_value = zone[86];
    out->lock_config = zone[87];
    out->slot_locked = (uint16_t)(zone[88] | (zone[89] << 8));
    /* The datasheet defines "unlocked" as exactly 0x55 and everything else as
     * locked, so an unexpected byte is reported as locked, never as open. */
    out->data_locked = zone[86] != ATECC608_UNLOCKED;
    out->config_locked = zone[87] != ATECC608_UNLOCKED;
    for (size_t slot = 0; slot < ATECC608_SLOT_COUNT; slot++) {
        out->slot_config[slot] = (uint16_t)(zone[20 + 2 * slot] | (zone[21 + 2 * slot] << 8));
        out->key_config[slot] = (uint16_t)(zone[96 + 2 * slot] | (zone[97 + 2 * slot] << 8));
    }
}

uint8_t atecc608_reviewed_sign_slot(const struct atecc608_config *config)
{
    if (config == NULL || config->lock_config != ATECC608_LOCKED) {
        return ATECC608_SLOT_NONE;
    }
    if (config->slot_config[ATECC608_SIGN_SLOT] != ATECC608_SIGN_SLOT_CONFIG ||
        config->key_config[ATECC608_SIGN_SLOT] != ATECC608_SIGN_KEY_CONFIG) {
        return ATECC608_SLOT_NONE;
    }
    return ATECC608_SIGN_SLOT;
}

static bool revision_is(const uint8_t revision[ATECC608_REVISION_LEN], uint8_t last)
{
    return revision[0] == 0x00 && revision[1] == 0x00 && revision[2] == 0x60 &&
           revision[3] == last;
}

const char *atecc608_part_name(const uint8_t revision[ATECC608_REVISION_LEN])
{
    if (revision_is(revision, 0x03)) {
        return "ATECC608B";
    }
    if (revision_is(revision, 0x02)) {
        return "ATECC608A";
    }
    return "unknown";
}

bool atecc608_is_test_pattern(const uint8_t random[ATECC608_RANDOM_LEN])
{
    for (size_t i = 0; i < ATECC608_RANDOM_LEN; i++) {
        if (random[i] != ((i & 2) ? 0x00 : 0xFF)) {
            return false;
        }
    }
    return true;
}

bool atecc608_expected_blank(const struct atecc608_report *report, const char **reason)
{
    const char *why = NULL;

    if (!report->present || !report->have_revision || !report->have_config) {
        why = "identification incomplete";
    } else if (!revision_is(report->revision, 0x03)) {
        why = "revision is not 608B";
    } else if (report->config.config_locked) {
        why = "configuration zone is locked";
    } else if (report->config.data_locked) {
        why = "data zone is locked";
    } else if (report->config.i2c_addr != ATECC608_DEFAULT_ADDR_BYTE) {
        why = "address byte is not c0";
    } else if (report->random != ATECC608_RANDOM_TEST_PATTERN) {
        /* An unlocked part's generator must be in its fixed test mode. */
        why = "random is not the unlocked test pattern";
    }
    if (reason != NULL) {
        *reason = why;
    }
    return why == NULL;
}

static const char *random_str(enum atecc608_random random)
{
    switch (random) {
    case ATECC608_RANDOM_TEST_PATTERN: return "test_pattern";
    case ATECC608_RANDOM_VARIED: return "not_test_pattern";
    case ATECC608_RANDOM_ERROR: return "error";
    default: return "not_run";
    }
}

struct out {
    char *buf;
    size_t cap;
    size_t len;
    bool overflow;
};

static void put(struct out *o, const char *s)
{
    size_t n = strlen(s);

    if (o->overflow || o->len + n >= o->cap) {
        o->overflow = true;
        return;
    }
    memcpy(o->buf + o->len, s, n + 1);
    o->len += n;
}

static void put_hex(struct out *o, const uint8_t *bytes, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    char pair[3] = { 0 };

    for (size_t i = 0; i < n; i++) {
        pair[0] = digits[bytes[i] >> 4];
        pair[1] = digits[bytes[i] & 0x0F];
        put(o, pair);
    }
}

static void put_hex_field(struct out *o, const char *name, const uint8_t *bytes, size_t n)
{
    put(o, ",\"");
    put(o, name);
    put(o, "\":\"");
    put_hex(o, bytes, n);
    put(o, "\"");
}

int atecc608_format_report(const struct atecc608_report *report, char *out, size_t cap)
{
    struct out o = { .buf = out, .cap = cap };

    if (report == NULL || out == NULL || cap == 0) {
        return -1;
    }
    out[0] = '\0';
    put(&o, report->present ? "\"present\":true" : "\"present\":false");

    if (report->error != ATECC608_OK) {
        /* Whatever was learned before the failure is still worth showing
         * during bring-up; a complete line is only claimed without an error. */
        if (report->have_revision) {
            put_hex_field(&o, "revision", report->revision, ATECC608_REVISION_LEN);
        }
        if (report->error == ATECC608_ERR_BAD_WAKE) {
            put_hex_field(&o, "wake", report->wake_rsp, ATECC608_WAKE_RSP_LEN);
        }
        put(&o, ",\"error\":\"");
        if (report->present && report->stage != NULL) {
            put(&o, report->stage);
            put(&o, ": ");
        }
        put(&o, atecc608_err_str(report->error));
        put(&o, "\"");
        return o.overflow ? -1 : (int)o.len;
    }

    const struct atecc608_config *cfg = &report->config;
    uint8_t slot_locked[2] = { (uint8_t)(cfg->slot_locked >> 8), (uint8_t)cfg->slot_locked };
    const char *reason = NULL;
    bool blank = atecc608_expected_blank(report, &reason);

    put_hex_field(&o, "revision", report->revision, ATECC608_REVISION_LEN);
    put(&o, ",\"part\":\"");
    put(&o, atecc608_part_name(report->revision));
    put(&o, "\"");
    put_hex_field(&o, "serial", cfg->serial, ATECC608_SERIAL_LEN);
    put_hex_field(&o, "i2c_addr", &cfg->i2c_addr, 1);
    put(&o, cfg->config_locked ? ",\"config_locked\":true" : ",\"config_locked\":false");
    put(&o, cfg->data_locked ? ",\"data_locked\":true" : ",\"data_locked\":false");
    put_hex_field(&o, "lock_config", &cfg->lock_config, 1);
    put_hex_field(&o, "lock_value", &cfg->lock_value, 1);
    put_hex_field(&o, "slot_locked", slot_locked, 2);
    put_hex_field(&o, "config_revnum", cfg->rev_num, 4);
    put_hex_field(&o, "config_sha256", report->config_sha256, 32);
    put(&o, ",\"random\":\"");
    put(&o, random_str(report->random));
    put(&o, "\"");
    /* Which slot the firmware would sign with, from the configuration alone:
     * locked, and slot 0 under the reviewed rules. Not a statement that a
     * key has been generated there. */
    put(&o, atecc608_reviewed_sign_slot(cfg) == ATECC608_SLOT_NONE ? ",\"sign_slot\":\"none\""
                                                                   : ",\"sign_slot\":\"0\"");
    put(&o, blank ? ",\"expected_blank\":true" : ",\"expected_blank\":false");
    if (!blank) {
        put(&o, ",\"expected_blank_reason\":\"");
        put(&o, reason);
        put(&o, "\"");
    }
    return o.overflow ? -1 : (int)o.len;
}
