/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element provisioning, stage A: logic (see inc/se_provision_proto.h).
 *
 * PROVISIONING BUILD ONLY. No Zephyr headers: this file is also built by the
 * host test, which drives it against a simulated element.
 *
 * Sources: docs/secure-element/DEV-CONFIG-01.md (procedure, section D) as
 * corrected by docs/reviews/dev-config-01-review-2026-11-30.md (the image
 * with byte 30 = 9F, the thirteen write frames with write 5 corrected, the
 * Lock frame). The chip's own bytes 0-15, and so the Lock CRC, come from the
 * generated se_provision_image.h. Command encodings: ATECC608A datasheet 10.5
 * (zone and address encoding), 11.7 (GenKey), 11.10 (Lock), 11.23 (Write).
 * Waits: CryptoAuthLib lib/calib/calib_execution.c at commit d0b9a77,
 * device_execution_time_608_m0 (Write 45, Lock 35, GenKey 115 ms).
 */
#include "se_provision_proto.h"

#include <string.h>

/* The opcodes and modes that change the element. They exist in this file
 * only; the normal driver (src/atecc608_proto.c) has none of them. */
#define OP_WRITE 0x12
#define OP_LOCK 0x17
#define OP_GENKEY 0x40
/* Write, Param1: bits 0-1 = 00 the configuration zone; bit 6 = 0 not
 * encrypted; bit 7 selects a 32-byte block (1) or a 4-byte word (0). */
#define WRITE_ZONE_CONFIG_4 0x00
#define WRITE_ZONE_CONFIG_32 0x80
/* Lock, Param1: bits 0-1 = 00 the configuration zone; bits 2-5 (a slot
 * number) zero; bit 7 = 0, so the element compares the CRC in Param2 with
 * its own contents and locks only if they agree. The form with bit 7 set
 * locks whatever is there and is not available here. */
#define LOCK_MODE_CONFIG_CRC_CHECKED 0x00
/* GenKey, Param1: bit 2 = create a new random private key in the slot. */
#define GENKEY_MODE_CREATE 0x04
#define GENKEY_SLOT 0x0000

const uint8_t se_prov_target[ATECC608_CONFIG_LEN] = { SE_PROV_IMAGE_BYTES };

const uint8_t se_prov_serial[ATECC608_SERIAL_LEN] = { SE_PROV_SERIAL_BYTES };

const uint8_t se_prov_revision[ATECC608_REVISION_LEN] = { 0x00, 0x00, 0x60, 0x03 };

const uint8_t se_prov_factory_sha256[32] = { SE_PROV_FACTORY_SHA256_BYTES };

_Static_assert(sizeof(se_prov_target) == ATECC608_CONFIG_LEN, "the image is the whole zone");

/*
 * The thirteen writes, in the order the reference library uses. Bytes 0-15
 * can never be written and bytes 84-87 cannot be written with Write; a Write
 * that touches any of them fails as a whole. So block 0 (bytes 0-31) and
 * block 2 (bytes 64-95) go as four-byte words that step around them, and
 * blocks 1 and 3 go whole. Word 21 (bytes 84-87: UserExtra, UserExtraAdd and
 * the two lock bytes) is absent on purpose.
 */
#define WRITE_PLAN(X) \
    X(16, 4) X(20, 4) X(24, 4) X(28, 4) \
    X(32, 32) \
    X(64, 4) X(68, 4) X(72, 4) X(76, 4) X(80, 4) \
    X(88, 4) X(92, 4) \
    X(96, 32)

struct write_span {
    uint8_t offset;
    uint8_t length;
};

#define SPAN_ROW(o, l) { (o), (l) },
static const struct write_span write_plan[] = { WRITE_PLAN(SPAN_ROW) };

/* Each row, checked by the compiler: a word or a block, aligned to its own
 * size, inside the zone, and wholly outside the bytes Write must not touch. */
#define SPAN_CHECK(o, l) \
    _Static_assert(((l) == 4 || (l) == 32) && (o) % (l) == 0 && (o) >= 16 && \
                   (o) + (l) <= ATECC608_CONFIG_LEN && ((o) + (l) <= 84 || (o) >= 88), \
                   "a write may cover only bytes 16-83 and 88-127");
WRITE_PLAN(SPAN_CHECK)
_Static_assert(sizeof(write_plan) / sizeof(write_plan[0]) == SE_PROV_WRITE_COUNT,
               "thirteen writes");
_Static_assert(SE_PROV_FRAME_COUNT == 3, "Write, Lock(configuration), GenKey create");
_Static_assert((LOCK_MODE_CONFIG_CRC_CHECKED & 0x80) == 0 &&
               (LOCK_MODE_CONFIG_CRC_CHECKED & 0x03) == 0,
               "the lock is the configuration zone's, with the CRC check on");
_Static_assert(SE_PROV_FRAME_MAX == ATECC608_CMD_FRAME_LEN + ATECC608_BLOCK_LEN,
               "the longest frame is a 32-byte write");
_Static_assert(SE_PROV_LOCK_CRC == (SE_PROV_LOCK_CRC_WIRE_0 | (SE_PROV_LOCK_CRC_WIRE_1 << 8)),
               "the generated header's two forms of the Lock CRC agree");

bool se_prov_write_span(unsigned int index, uint8_t *offset, uint8_t *length)
{
    if (index >= SE_PROV_WRITE_COUNT || offset == NULL || length == NULL) {
        return false;
    }
    *offset = write_plan[index].offset;
    *length = write_plan[index].length;
    return true;
}

size_t se_prov_build_frame(enum se_prov_frame kind, unsigned int index, uint8_t *frame,
                           size_t cap)
{
    uint8_t opcode;
    uint8_t param1;
    uint16_t param2;
    const uint8_t *data = NULL;
    size_t data_len = 0;

    if (frame == NULL) {
        return 0;
    }
    switch (kind) {
    case SE_PROV_FRAME_WRITE: {
        if (index >= SE_PROV_WRITE_COUNT) {
            return 0;
        }
        const struct write_span *span = &write_plan[index];

        opcode = OP_WRITE;
        param1 = span->length == ATECC608_BLOCK_LEN ? WRITE_ZONE_CONFIG_32 : WRITE_ZONE_CONFIG_4;
        /* Word address: block number in bits 3 and up, word within the block
         * in bits 0-2. */
        param2 = (uint16_t)(((span->offset / ATECC608_BLOCK_LEN) << 3) |
                            ((span->offset % ATECC608_BLOCK_LEN) / 4));
        data = &se_prov_target[span->offset];
        data_len = span->length;
        break;
    }
    case SE_PROV_FRAME_LOCK_CONFIG:
        if (index != 0) {
            return 0;
        }
        opcode = OP_LOCK;
        param1 = LOCK_MODE_CONFIG_CRC_CHECKED;
        param2 = SE_PROV_LOCK_CRC;
        break;
    case SE_PROV_FRAME_GENKEY_SLOT0:
        if (index != 0) {
            return 0;
        }
        opcode = OP_GENKEY;
        param1 = GENKEY_MODE_CREATE;
        param2 = GENKEY_SLOT;
        break;
    default:
        return 0;
    }

    size_t frame_len = (size_t)ATECC608_CMD_FRAME_LEN + data_len;

    if (cap < frame_len) {
        return 0;
    }
    frame[0] = ATECC608_WORD_COMMAND;
    frame[1] = (uint8_t)(frame_len - 1);
    frame[2] = opcode;
    frame[3] = param1;
    frame[4] = (uint8_t)(param2 & 0xFF); /* low byte first */
    frame[5] = (uint8_t)(param2 >> 8);
    if (data_len != 0) {
        memcpy(&frame[6], data, data_len);
    }

    uint16_t crc = atecc608_crc16(&frame[1], frame_len - 3);

    frame[frame_len - 2] = (uint8_t)(crc & 0xFF);
    frame[frame_len - 1] = (uint8_t)(crc >> 8);
    return frame_len;
}

/*
 * The second opinion. It shares no table with the builder: it reads the
 * frame as the element would and states the rule in numbers. The transport
 * calls it on the bytes it is about to put on the bus, so a fault in the
 * builder (or a corrupted frame) is refused here.
 */
bool se_prov_frame_permitted(const uint8_t *frame, size_t len)
{
    if (frame == NULL || len < 8 || len > 40 || frame[0] != 0x03 || frame[1] != len - 1) {
        return false;
    }

    uint16_t crc = atecc608_crc16(&frame[1], len - 3);

    if (frame[len - 2] != (uint8_t)(crc & 0xFF) || frame[len - 1] != (uint8_t)(crc >> 8)) {
        return false;
    }

    uint8_t param1 = frame[3];
    uint8_t param2_lo = frame[4];
    uint8_t param2_hi = frame[5];
    size_t data_len = len - 8;

    switch (frame[2]) {
    case 0x12: { /* Write */
        size_t offset;

        if (param2_hi != 0x00 || (param2_lo & 0xE0) != 0) {
            return false; /* past block 3 */
        }
        if (param1 == 0x00) {
            /* Words are used only in blocks 0 and 2, the two blocks that
             * hold bytes Write may not touch; blocks 1 and 3 go whole. */
            if (data_len != 4 || (param2_lo & 0x08) != 0) {
                return false;
            }
        } else if (param1 == 0x80) {
            if (data_len != 32 || (param2_lo & 0x07) != 0) {
                return false;
            }
        } else {
            return false; /* another zone, or bit 6 set */
        }
        offset = (size_t)(param2_lo >> 3) * 32 + (size_t)(param2_lo & 0x07) * 4;
        if (offset < 16 || offset + data_len > 128) {
            return false; /* the factory bytes, or outside the zone */
        }
        if (!(offset + data_len <= 84 || offset >= 88)) {
            return false; /* UserExtra, UserExtraAdd, LockValue, LockConfig */
        }
        return memcmp(&frame[6], &se_prov_target[offset], data_len) == 0;
    }
    case 0x17: /* Lock: configuration zone, CRC checked, the reviewed CRC */
        return data_len == 0 && param1 == 0x00 && param2_lo == SE_PROV_LOCK_CRC_WIRE_0 &&
               param2_hi == SE_PROV_LOCK_CRC_WIRE_1;
    case 0x40: /* GenKey: create, slot 0 */
        return data_len == 0 && param1 == 0x04 && param2_lo == 0x00 && param2_hi == 0x00;
    default:
        return false;
    }
}

uint32_t se_prov_exec_ms(enum se_prov_frame kind)
{
    switch (kind) {
    case SE_PROV_FRAME_WRITE: return 45;
    case SE_PROV_FRAME_LOCK_CONFIG: return 35;
    case SE_PROV_FRAME_GENKEY_SLOT0: return 115;
    default: return 0;
    }
}

/* Generous on purpose: these commands are sent once and never repeated
 * automatically, so the answer is waited for well past the library's figure
 * (a Lock takes about 30% longer on the 608B than on the 608A, AN2237). The
 * totals stay far inside the element's 0.7 s watchdog. */
uint32_t se_prov_poll_ms(enum se_prov_frame kind)
{
    switch (kind) {
    case SE_PROV_FRAME_WRITE: return 100;
    case SE_PROV_FRAME_LOCK_CONFIG: return 150;
    case SE_PROV_FRAME_GENKEY_SLOT0: return 200;
    default: return 0;
    }
}

size_t se_prov_response_data_len(enum se_prov_frame kind)
{
    return kind == SE_PROV_FRAME_GENKEY_SLOT0 ? ATECC608_PUBKEY_LEN : 0;
}

size_t se_prov_response_len(enum se_prov_frame kind)
{
    switch (kind) {
    case SE_PROV_FRAME_WRITE:
    case SE_PROV_FRAME_LOCK_CONFIG:
        return ATECC608_STATUS_RSP_LEN;
    case SE_PROV_FRAME_GENKEY_SLOT0:
        return ATECC608_PUBKEY_LEN + 3;
    default:
        return 0;
    }
}

/* ---- What state the chip is in ---------------------------------------- */

static bool zone_serial_ok(const uint8_t zone[ATECC608_CONFIG_LEN])
{
    return memcmp(&zone[0], &se_prov_serial[0], 4) == 0 &&
           memcmp(&zone[8], &se_prov_serial[4], 5) == 0;
}

void se_prov_classify(const uint8_t zone[ATECC608_CONFIG_LEN], const uint8_t sha256[32],
                      struct se_prov_view *view)
{
    unsigned int diffs = 0;
    bool fixed_ok = true;   /* the bytes no Write can change read as the image says */
    bool rest_ok = true;    /* every byte but LockConfig equals the image */

    memset(view, 0, sizeof(*view));
    for (size_t i = 0; i < ATECC608_CONFIG_LEN; i++) {
        if (zone[i] == se_prov_target[i]) {
            continue;
        }
        diffs++;
        if (i < 16 || i == 84 || i == 85) {
            fixed_ok = false;
        }
        if (i != 87) {
            rest_ok = false;
        }
    }
    view->diff_count = (uint8_t)diffs;
    view->crc = atecc608_crc16(zone, ATECC608_CONFIG_LEN);
    view->serial_ok = zone_serial_ok(zone);
    view->state = SE_PROV_STATE_UNKNOWN;

    if (zone[87] == ATECC608_UNLOCKED && zone[86] == ATECC608_UNLOCKED) {
        if (memcmp(sha256, se_prov_factory_sha256, 32) == 0) {
            view->state = SE_PROV_STATE_BLANK;
        } else if (diffs == 0) {
            view->state = SE_PROV_STATE_WRITTEN;
            view->target_match = true;
        } else if (fixed_ok) {
            view->state = SE_PROV_STATE_PARTIAL;
        }
        /* Unlocked, but a byte that cannot be written differs from the
         * image: not the chip the image was made for. Unknown. */
    } else if (zone[87] == ATECC608_LOCKED) {
        view->state = SE_PROV_STATE_CONFIG_LOCKED;
        view->target_match = rest_ok;
    }
    /* Any other lock byte, or a data zone locked under an unlocked
     * configuration, is not a state this procedure passes through. */
}

const char *se_prov_state_str(enum se_prov_state state)
{
    switch (state) {
    case SE_PROV_STATE_BLANK: return "blank";
    case SE_PROV_STATE_PARTIAL: return "partial";
    case SE_PROV_STATE_WRITTEN: return "written";
    case SE_PROV_STATE_CONFIG_LOCKED: return "config_locked";
    default: return "unknown";
    }
}

/* ---- The command line -------------------------------------------------- */

/*
 * A command is one flat JSON object. It is parsed strictly, not searched:
 * an operator's typing mistake in a command that locks a chip for ever must
 * be a refusal, never a guess. So: only string, number and true/false
 * values; no escapes; no nesting; no field twice; no field the command does
 * not take.
 */
enum field_id {
    FIELD_CMD = 0,
    FIELD_TO,
    FIELD_DRY_RUN,
    FIELD_CRC,
    FIELD_CONFIRM,
    FIELD_SLOT,
    FIELD_DIGEST,
    FIELD_COUNT
};

static const char *const field_names[FIELD_COUNT] = {
    [FIELD_CMD] = "cmd",       [FIELD_TO] = "to",     [FIELD_DRY_RUN] = "dry_run",
    [FIELD_CRC] = "crc",       [FIELD_CONFIRM] = "confirm", [FIELD_SLOT] = "slot",
    [FIELD_DIGEST] = "digest",
};

struct field {
    bool present;
    bool is_string;
    const char *text; /* not terminated */
    size_t len;
};

static bool is_space(char c)
{
    return c == ' ' || c == '\t';
}

static bool is_bare(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-';
}

static const char *skip_space(const char *p)
{
    while (is_space(*p)) {
        p++;
    }
    return p;
}

/* Reads a quoted string with no escapes. Returns the position after the
 * closing quote, or NULL. */
static const char *read_string(const char *p, const char **text, size_t *len)
{
    if (*p != '"') {
        return NULL;
    }
    p++;
    *text = p;
    while (*p != '"') {
        if (*p == '\0' || *p == '\\' || (unsigned char)*p < 0x20) {
            return NULL;
        }
        p++;
    }
    *len = (size_t)(p - *text);
    return p + 1;
}

static bool text_is(const char *text, size_t len, const char *want)
{
    return strlen(want) == len && memcmp(text, want, len) == 0;
}

/* Fills `fields`. Returns NULL on success, else why the line was refused. */
static const char *parse_line(const char *line, struct field fields[FIELD_COUNT])
{
    const char *p;

    memset(fields, 0, sizeof(struct field) * FIELD_COUNT);
    if (line == NULL || strlen(line) >= SE_PROV_REQUEST_MAX) {
        return "bad request: line too long";
    }
    p = skip_space(line);
    if (*p != '{') {
        return "bad request: not a JSON object";
    }
    p = skip_space(p + 1);
    while (*p != '}') {
        const char *key;
        size_t key_len;
        int id = -1;

        p = read_string(p, &key, &key_len);
        if (p == NULL) {
            return "bad request: malformed field name";
        }
        for (int i = 0; i < FIELD_COUNT; i++) {
            if (text_is(key, key_len, field_names[i])) {
                id = i;
            }
        }
        if (id < 0) {
            return "bad request: unknown field";
        }
        if (fields[id].present) {
            return "bad request: field given twice";
        }
        p = skip_space(p);
        if (*p != ':') {
            return "bad request: malformed field";
        }
        p = skip_space(p + 1);
        fields[id].present = true;
        if (*p == '"') {
            fields[id].is_string = true;
            p = read_string(p, &fields[id].text, &fields[id].len);
            if (p == NULL) {
                return "bad request: malformed string";
            }
        } else {
            fields[id].text = p;
            while (is_bare(*p)) {
                p++;
            }
            fields[id].len = (size_t)(p - fields[id].text);
            if (fields[id].len == 0) {
                return "bad request: malformed value";
            }
        }
        p = skip_space(p);
        if (*p == ',') {
            p = skip_space(p + 1);
            if (*p == '}') {
                return "bad request: trailing comma";
            }
        } else if (*p != '}') {
            return "bad request: malformed object";
        }
    }
    p = skip_space(p + 1);
    if (*p != '\0') {
        return "bad request: text after the object";
    }
    return NULL;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static bool field_hex(const struct field *f, uint8_t *out, size_t n)
{
    if (!f->present || !f->is_string || f->len != 2 * n) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hex_digit(f->text[2 * i]);
        int lo = hex_digit(f->text[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

enum prov_cmd {
    PROV_CMD_STATUS = 0,
    PROV_CMD_WRITE,
    PROV_CMD_LOCK_CONFIG,
    PROV_CMD_GENKEY,
    PROV_CMD_PUBKEY,
    PROV_CMD_SIGN_TEST,
    PROV_CMD_COUNT
};

#define FIELD_BIT(id) (1u << (id))

static const struct {
    const char *name;
    unsigned int allowed;  /* fields the command may carry, besides cmd and to */
    unsigned int required;
} cmd_table[PROV_CMD_COUNT] = {
    [PROV_CMD_STATUS] = { "se_prov_status", 0, 0 },
    [PROV_CMD_WRITE] = { "se_prov_write", FIELD_BIT(FIELD_DRY_RUN), 0 },
    [PROV_CMD_LOCK_CONFIG] = { "se_prov_lock_config",
                          FIELD_BIT(FIELD_DRY_RUN) | FIELD_BIT(FIELD_CRC) | FIELD_BIT(FIELD_CONFIRM),
                          FIELD_BIT(FIELD_CRC) | FIELD_BIT(FIELD_CONFIRM) },
    [PROV_CMD_GENKEY] = { "se_prov_genkey", FIELD_BIT(FIELD_SLOT) | FIELD_BIT(FIELD_CONFIRM),
                     FIELD_BIT(FIELD_SLOT) | FIELD_BIT(FIELD_CONFIRM) },
    [PROV_CMD_PUBKEY] = { "se_prov_pubkey", FIELD_BIT(FIELD_SLOT), FIELD_BIT(FIELD_SLOT) },
    [PROV_CMD_SIGN_TEST] = { "se_prov_sign_test", FIELD_BIT(FIELD_DIGEST), FIELD_BIT(FIELD_DIGEST) },
};

/* ---- The reply line ---------------------------------------------------- */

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

static void put_uint(struct out *o, unsigned int value)
{
    char text[12];
    size_t i = sizeof(text) - 1;

    text[i] = '\0';
    do {
        text[--i] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0);
    put(o, &text[i]);
}

static void put_str_field(struct out *o, const char *name, const char *value)
{
    put(o, ",\"");
    put(o, name);
    put(o, "\":\"");
    put(o, value);
    put(o, "\"");
}

static void put_hex_field(struct out *o, const char *name, const uint8_t *bytes, size_t n)
{
    put(o, ",\"");
    put(o, name);
    put(o, "\":\"");
    put_hex(o, bytes, n);
    put(o, "\"");
}

static void put_bool_field(struct out *o, const char *name, bool value)
{
    put(o, ",\"");
    put(o, name);
    put(o, value ? "\":true" : "\":false");
}

static void put_uint_field(struct out *o, const char *name, unsigned int value)
{
    put(o, ",\"");
    put(o, name);
    put(o, "\":");
    put_uint(o, value);
}

/* The CRC in the order the Lock command carries it: low byte first. The
 * operator's "crc" argument uses the same order. */
static void put_crc_field(struct out *o, const char *name, uint16_t crc)
{
    uint8_t wire[2] = { (uint8_t)(crc & 0xFF), (uint8_t)(crc >> 8) };

    put_hex_field(o, name, wire, 2);
}

static void begin(struct out *o, const char *event, bool ok)
{
    o->len = 0;
    o->overflow = false;
    o->buf[0] = '\0';
    put(o, "{\"event\":\"");
    put(o, event);
    put(o, ok ? "\",\"ok\":true" : "\",\"ok\":false");
}

static size_t finish(struct out *o, const char *event)
{
    put(o, "}\r\n");
    if (o->overflow) {
        /* Never a truncated line: a cut-off reply could hide a failure. */
        begin(o, event, false);
        put(o, ",\"refused\":\"internal: reply too long\"}\r\n");
        if (o->overflow) {
            o->buf[0] = '\0';
            return 0;
        }
    }
    return o->len;
}

static size_t refuse(struct out *o, const char *event, const char *reason)
{
    begin(o, event, false);
    put_str_field(o, "refused", reason);
    return finish(o, event);
}

/* What the chip looks like right now. */
struct snapshot {
    uint8_t revision[ATECC608_REVISION_LEN];
    uint8_t zone[ATECC608_CONFIG_LEN];
    uint8_t sha256[32];
    struct se_prov_view view;
    bool revision_ok;
};

/* Reads and classifies. Returns NULL, or why the chip could not be read. */
static const char *take_snapshot(const struct se_prov_ops *ops, struct snapshot *snap)
{
    memset(snap, 0, sizeof(*snap));

    enum atecc608_err err = ops->read(ops->ctx, snap->revision, snap->zone);

    if (err != ATECC608_OK) {
        return atecc608_err_str(err);
    }
    if (!ops->sha256(snap->zone, ATECC608_CONFIG_LEN, snap->sha256)) {
        return "internal: hash failed";
    }
    se_prov_classify(snap->zone, snap->sha256, &snap->view);
    snap->revision_ok = memcmp(snap->revision, se_prov_revision, ATECC608_REVISION_LEN) == 0;
    return NULL;
}

static void put_lock_fields(struct out *o, const struct snapshot *snap)
{
    put_hex_field(o, "lock_config", &snap->zone[87], 1);
    put_hex_field(o, "lock_value", &snap->zone[86], 1);
}

static void put_state_fields(struct out *o, const struct snapshot *snap)
{
    put_str_field(o, "state", se_prov_state_str(snap->view.state));
    put_bool_field(o, "target_match", snap->view.target_match);
    put_uint_field(o, "diff_count", snap->view.diff_count);
}

/* How an operation on the element ended, for a reply. The status byte is the
 * element's own, unchanged. */
static void put_detail(struct out *o, enum atecc608_err err, const struct atecc608_detail *d)
{
    if (d->stage != NULL) {
        put_str_field(o, "stage", d->stage);
    }
    put_bool_field(o, "sent", d->sent);
    if (d->have_status) {
        put_hex_field(o, "status", &d->status, 1);
    }
    if (err != ATECC608_OK) {
        put_str_field(o, "error", atecc608_err_str(err));
    }
}

static void put_frame(struct out *o, const uint8_t *frame, size_t len)
{
    put(o, "\"");
    put_hex(o, frame, len);
    put(o, "\"");
}

/* The checks every command shares once the chip has been read. */
static const char *common_refusal(const struct snapshot *snap)
{
    if (!snap->view.serial_ok) {
        return "this tool is bound to serial " SE_PROV_SERIAL_TEXT " and this is another chip";
    }
    if (!snap->revision_ok) {
        return "revision is not 00006003";
    }
    return NULL;
}

/* For the commands that use the key: the rules of slot 0 must be locked in
 * and must be the reviewed ones. */
static const char *key_refusal(const struct snapshot *snap)
{
    if (snap->view.state != SE_PROV_STATE_CONFIG_LOCKED) {
        return "configuration zone is not locked";
    }
    if (!snap->view.target_match) {
        return "locked configuration is not the reviewed image";
    }
    return NULL;
}

static bool slot_is_zero(const struct field *f)
{
    return f->present && !f->is_string && text_is(f->text, f->len, "0");
}

/* ---- se_prov_status ---------------------------------------------------- */

/* Up to this many differing bytes are listed, as offset:have>want with the
 * offset in decimal, as the design documents count. A blank chip differs
 * from the image in 50 bytes, all of which fit. */
#define DIFF_LIST_MAX 50

static size_t run_status(struct out *o, const char *event, const struct snapshot *snap)
{
    uint8_t serial[ATECC608_SERIAL_LEN];
    uint8_t slot_locked[2] = { snap->zone[89], snap->zone[88] };
    unsigned int shown = 0;

    memcpy(&serial[0], &snap->zone[0], 4);
    memcpy(&serial[4], &snap->zone[8], 5);

    begin(o, event, snap->view.serial_ok);
    put_hex_field(o, "serial", serial, sizeof(serial));
    put_bool_field(o, "serial_ok", snap->view.serial_ok);
    put_hex_field(o, "revision", snap->revision, ATECC608_REVISION_LEN);
    put_bool_field(o, "revision_ok", snap->revision_ok);
    put_lock_fields(o, snap);
    put_hex_field(o, "slot_locked", slot_locked, 2);
    put_hex_field(o, "config_sha256", snap->sha256, 32);
    put_crc_field(o, "crc", snap->view.crc);
    if (!snap->view.serial_ok) {
        /* Another chip: nothing about the image is said of it. */
        put_str_field(o, "state", "unknown");
        put_str_field(o, "refused", common_refusal(snap));
        return finish(o, event);
    }
    put_state_fields(o, snap);
    put(o, ",\"diff\":\"");
    for (size_t i = 0; i < ATECC608_CONFIG_LEN && shown < DIFF_LIST_MAX; i++) {
        if (snap->zone[i] == se_prov_target[i]) {
            continue;
        }
        if (shown != 0) {
            put(o, ",");
        }
        put_uint(o, (unsigned int)i);
        put(o, ":");
        put_hex(o, &snap->zone[i], 1);
        put(o, ">");
        put_hex(o, &se_prov_target[i], 1);
        shown++;
    }
    put(o, "\"");
    put_uint_field(o, "diff_shown", shown);
    return finish(o, event);
}

/* ---- se_prov_write ----------------------------------------------------- */

static size_t run_write(const struct se_prov_ops *ops, struct out *o, const char *event,
                        struct snapshot *snap, bool dry_run)
{
    uint8_t frame[SE_PROV_FRAME_MAX];
    const char *why = common_refusal(snap);

    if (why == NULL) {
        switch (snap->view.state) {
        case SE_PROV_STATE_BLANK:
        case SE_PROV_STATE_PARTIAL:
            break;
        case SE_PROV_STATE_WRITTEN:
            why = "already written: the zone equals the image";
            break;
        case SE_PROV_STATE_CONFIG_LOCKED:
            why = "configuration zone is locked";
            break;
        default:
            why = "state is unknown";
            break;
        }
    }
    /* Before anything is sent, all thirteen frames are built and each is
     * passed through the independent check. */
    for (unsigned int i = 0; why == NULL && i < SE_PROV_WRITE_COUNT; i++) {
        size_t n = se_prov_build_frame(SE_PROV_FRAME_WRITE, i, frame, sizeof(frame));

        if (n == 0 || !se_prov_frame_permitted(frame, n)) {
            why = "internal: a write frame failed its check";
        }
    }
    if (why != NULL) {
        begin(o, event, false);
        put_str_field(o, "refused", why);
        put_state_fields(o, snap);
        return finish(o, event);
    }

    if (dry_run) {
        begin(o, event, true);
        put_bool_field(o, "dry_run", true);
        put_state_fields(o, snap);
        put_uint_field(o, "sent", 0);
        put(o, ",\"frames\":[");
        for (unsigned int i = 0; i < SE_PROV_WRITE_COUNT; i++) {
            size_t n = se_prov_build_frame(SE_PROV_FRAME_WRITE, i, frame, sizeof(frame));

            if (i != 0) {
                put(o, ",");
            }
            put_frame(o, frame, n);
        }
        put(o, "]");
        return finish(o, event);
    }

    /* One token per write: the element's status byte (00 is success), or
     * "xx" where it gave none. The first failure stops the run: the zone is
     * then a mixture, nothing is locked, and the command can be repeated. */
    char tokens[SE_PROV_WRITE_COUNT * 3 + 1];
    size_t tokens_len = 0;
    unsigned int sent = 0;
    enum atecc608_err err = ATECC608_OK;
    struct atecc608_detail detail;

    memset(&detail, 0, sizeof(detail));
    for (unsigned int i = 0; i < SE_PROV_WRITE_COUNT; i++) {
        static const char digits[] = "0123456789abcdef";

        memset(&detail, 0, sizeof(detail));
        err = ops->send(ops->ctx, SE_PROV_FRAME_WRITE, i, NULL, &detail);
        if (detail.sent) {
            sent++;
        }
        if (i != 0) {
            tokens[tokens_len++] = ',';
        }
        if (err == ATECC608_OK) {
            tokens[tokens_len++] = '0';
            tokens[tokens_len++] = '0';
        } else if (detail.have_status) {
            tokens[tokens_len++] = digits[detail.status >> 4];
            tokens[tokens_len++] = digits[detail.status & 0x0F];
        } else {
            tokens[tokens_len++] = 'x';
            tokens[tokens_len++] = 'x';
        }
        if (err != ATECC608_OK) {
            break;
        }
    }
    tokens[tokens_len] = '\0';

    /* The result is what the chip now holds, not what was sent. */
    struct snapshot *after = snap;
    const char *reread = take_snapshot(ops, after);
    bool ok = err == ATECC608_OK && reread == NULL &&
              after->view.state == SE_PROV_STATE_WRITTEN;

    begin(o, event, ok);
    put_bool_field(o, "dry_run", false);
    put_uint_field(o, "sent", sent);
    put_str_field(o, "writes", tokens);
    if (err != ATECC608_OK) {
        put_detail(o, err, &detail);
    }
    if (reread != NULL) {
        put_str_field(o, "reread_error", reread);
    } else {
        put_state_fields(o, after);
        put_crc_field(o, "crc", after->view.crc);
    }
    return finish(o, event);
}

/* ---- se_prov_lock_config ----------------------------------------------- */

static size_t run_lock(const struct se_prov_ops *ops, struct out *o, const char *event,
                       struct snapshot *snap, const struct field fields[FIELD_COUNT],
                       bool dry_run)
{
    uint8_t frame[ATECC608_CMD_FRAME_LEN];
    uint8_t crc_arg[2];
    size_t frame_len = 0;
    const char *why = common_refusal(snap);

    /* The snapshot was taken at the start of this call, so it is the read
     * "immediately before": nothing else can reach the element in between. */
    if (why == NULL && snap->view.state != SE_PROV_STATE_WRITTEN) {
        why = snap->view.state == SE_PROV_STATE_CONFIG_LOCKED
                  ? "configuration zone is already locked"
                  : "zone does not equal the image: run se_prov_write first";
    }
    if (why == NULL && snap->view.crc != SE_PROV_LOCK_CRC) {
        why = "crc of the zone as read is not the reviewed " SE_PROV_LOCK_CRC_TEXT;
    }
    if (why == NULL && !field_hex(&fields[FIELD_CRC], crc_arg, 2)) {
        why = "crc must be four hex digits";
    }
    if (why == NULL && (uint16_t)(crc_arg[0] | (crc_arg[1] << 8)) != snap->view.crc) {
        why = "crc argument does not match the zone as read";
    }
    if (why == NULL &&
        !(fields[FIELD_CONFIRM].is_string &&
          text_is(fields[FIELD_CONFIRM].text, fields[FIELD_CONFIRM].len,
                  SE_PROV_CONFIRM_LOCK))) {
        why = "confirm string does not match";
    }
    if (why == NULL) {
        frame_len = se_prov_build_frame(SE_PROV_FRAME_LOCK_CONFIG, 0, frame, sizeof(frame));
        if (frame_len == 0 || !se_prov_frame_permitted(frame, frame_len)) {
            why = "internal: the lock frame failed its check";
        }
    }
    if (why != NULL) {
        begin(o, event, false);
        put_str_field(o, "refused", why);
        put_state_fields(o, snap);
        put_crc_field(o, "crc", snap->view.crc);
        put_lock_fields(o, snap);
        return finish(o, event);
    }

    if (dry_run) {
        begin(o, event, true);
        put_bool_field(o, "dry_run", true);
        put_state_fields(o, snap);
        put_crc_field(o, "crc", snap->view.crc);
        put_bool_field(o, "sent", false);
        put(o, ",\"frame\":");
        put_frame(o, frame, frame_len);
        put_lock_fields(o, snap);
        return finish(o, event);
    }

    /* The one Lock frame, once. */
    struct atecc608_detail detail;

    memset(&detail, 0, sizeof(detail));

    enum atecc608_err err = ops->send(ops->ctx, SE_PROV_FRAME_LOCK_CONFIG, 0, NULL, &detail);

    if (err != ATECC608_OK && detail.have_status) {
        /* The element answered with a refusal. It is reported as it came and
         * nothing else is done: no second attempt, no other form of the
         * command, no other CRC order. */
        begin(o, event, false);
        put_bool_field(o, "dry_run", false);
        put_detail(o, err, &detail);
        return finish(o, event);
    }

    /* Success, or no answer from the element at all: the frame went out and
     * the answer was lost, or the bus reported a failure while sending it,
     * which does not prove the element never took the frame. The Lock is not
     * sent again; only the chip can say what state it is in now, so it is
     * read (a read changes nothing). */
    const char *reread = take_snapshot(ops, snap);
    bool ok = err == ATECC608_OK && reread == NULL &&
              snap->view.state == SE_PROV_STATE_CONFIG_LOCKED && snap->view.target_match;

    begin(o, event, ok);
    put_bool_field(o, "dry_run", false);
    put_detail(o, err, &detail);
    if (reread != NULL) {
        put_str_field(o, "reread_error", reread);
    } else {
        put_lock_fields(o, snap);
        put_state_fields(o, snap);
        put_hex_field(o, "config_sha256", snap->sha256, 32);
    }
    return finish(o, event);
}

/* ---- se_prov_genkey, se_prov_pubkey, se_prov_sign_test ------------------ */

static size_t run_key(const struct se_prov_ops *ops, struct out *o, const char *event,
                      const struct snapshot *snap, enum prov_cmd cmd,
                      const struct field fields[FIELD_COUNT])
{
    uint8_t digest[ATECC608_DIGEST_LEN];
    uint8_t result[ATECC608_SIGNATURE_LEN];
    uint8_t frame[ATECC608_CMD_FRAME_LEN];
    struct atecc608_detail detail;
    enum atecc608_err err;
    const char *why = NULL;

    _Static_assert(ATECC608_SIGNATURE_LEN == ATECC608_PUBKEY_LEN, "one result buffer");

    if (cmd != PROV_CMD_SIGN_TEST && !slot_is_zero(&fields[FIELD_SLOT])) {
        why = "only slot 0";
    }
    if (why == NULL && cmd == PROV_CMD_GENKEY &&
        !(fields[FIELD_CONFIRM].is_string &&
          text_is(fields[FIELD_CONFIRM].text, fields[FIELD_CONFIRM].len,
                  SE_PROV_CONFIRM_GENKEY))) {
        why = "confirm string does not match";
    }
    if (why == NULL && cmd == PROV_CMD_SIGN_TEST &&
        !field_hex(&fields[FIELD_DIGEST], digest, sizeof(digest))) {
        why = "digest must be 64 hex digits";
    }
    if (why == NULL) {
        why = common_refusal(snap);
    }
    if (why == NULL) {
        why = key_refusal(snap);
    }
    if (why == NULL && cmd == PROV_CMD_GENKEY) {
        size_t n = se_prov_build_frame(SE_PROV_FRAME_GENKEY_SLOT0, 0, frame, sizeof(frame));

        if (n == 0 || !se_prov_frame_permitted(frame, n)) {
            why = "internal: the genkey frame failed its check";
        }
    }
    if (why != NULL) {
        begin(o, event, false);
        put_str_field(o, "refused", why);
        put_state_fields(o, snap);
        return finish(o, event);
    }

    memset(&detail, 0, sizeof(detail));
    memset(result, 0, sizeof(result));
    switch (cmd) {
    case PROV_CMD_GENKEY:
        /* Once. A new key replaces the old one, so an unclear outcome is
         * resolved by the operator with se_prov_pubkey, not by sending again. */
        err = ops->send(ops->ctx, SE_PROV_FRAME_GENKEY_SLOT0, 0, result, &detail);
        break;
    case PROV_CMD_PUBKEY:
        err = ops->pubkey(ops->ctx, result, &detail);
        break;
    default:
        err = ops->sign(ops->ctx, digest, result, &detail);
        break;
    }

    begin(o, event, err == ATECC608_OK);
    put_uint_field(o, "slot", 0);
    /* Whether the data zone was open matters to the reader of a sign test:
     * the documents do not say if Sign works before the data lock. */
    put_bool_field(o, "data_locked", snap->zone[86] != ATECC608_UNLOCKED);
    if (err != ATECC608_OK) {
        put_detail(o, err, &detail);
    } else if (cmd == PROV_CMD_SIGN_TEST) {
        put_hex_field(o, "r", &result[0], 32);
        put_hex_field(o, "s", &result[32], 32);
    } else {
        put_hex_field(o, "pubkey", result, ATECC608_PUBKEY_LEN);
    }
    if (detail.attempts > 1) {
        put_uint_field(o, "attempts", detail.attempts);
    }
    memset(result, 0, sizeof(result));
    return finish(o, event);
}

/* ---- Entry point ------------------------------------------------------- */

size_t se_prov_run(const struct se_prov_ops *ops, const char *line, char *out, size_t cap)
{
    /* Static: 300 bytes that need not sit on a small worker stack. The
     * caller runs one command at a time (see the header). */
    static struct snapshot snap;
    struct field fields[FIELD_COUNT];
    struct out o = { .buf = out, .cap = cap };
    const char *event = "se_prov";
    int cmd = -1;
    bool dry_run = true;

    if (out == NULL || cap == 0) {
        return 0;
    }
    if (ops == NULL || ops->read == NULL || ops->send == NULL || ops->pubkey == NULL ||
        ops->sign == NULL || ops->sha256 == NULL) {
        return refuse(&o, event, "internal: no element access");
    }

    const char *why = parse_line(line, fields);

    if (why != NULL) {
        return refuse(&o, event, why);
    }
    if (!fields[FIELD_CMD].present || !fields[FIELD_CMD].is_string) {
        return refuse(&o, event, "bad request: no cmd");
    }
    for (int i = 0; i < PROV_CMD_COUNT; i++) {
        if (text_is(fields[FIELD_CMD].text, fields[FIELD_CMD].len, cmd_table[i].name)) {
            cmd = i;
        }
    }
    if (cmd < 0) {
        return refuse(&o, event, "bad request: unknown command");
    }
    event = cmd_table[cmd].name;
    for (int id = 0; id < FIELD_COUNT; id++) {
        if (id == FIELD_CMD || id == FIELD_TO) {
            continue;
        }
        if (fields[id].present && (cmd_table[cmd].allowed & FIELD_BIT(id)) == 0) {
            return refuse(&o, event, "bad request: a field this command does not take");
        }
        if (!fields[id].present && (cmd_table[cmd].required & FIELD_BIT(id)) != 0) {
            return refuse(&o, event, "bad request: a required field is missing");
        }
    }
    /* A dry run unless the line says, in exactly these words, that it is
     * not. Anything else in the field is a refusal, not a default. */
    if (fields[FIELD_DRY_RUN].present) {
        const struct field *f = &fields[FIELD_DRY_RUN];

        if (!f->is_string && text_is(f->text, f->len, "false")) {
            dry_run = false;
        } else if (!(!f->is_string && text_is(f->text, f->len, "true"))) {
            return refuse(&o, event, "bad request: dry_run must be true or false");
        }
    }

    /* The compiled-in image must be the reviewed one before it is compared
     * with anything. A build whose image and CRC disagree does nothing. */
    if (atecc608_crc16(se_prov_target, ATECC608_CONFIG_LEN) != SE_PROV_LOCK_CRC ||
        !zone_serial_ok(se_prov_target)) {
        return refuse(&o, event, "internal: image self-check failed");
    }

    why = take_snapshot(ops, &snap);
    if (why != NULL) {
        begin(&o, event, false);
        put_str_field(&o, "refused", "cannot read the element");
        put_str_field(&o, "error", why);
        return finish(&o, event);
    }

    switch ((enum prov_cmd)cmd) {
    case PROV_CMD_STATUS:
        return run_status(&o, event, &snap);
    case PROV_CMD_WRITE:
        return run_write(ops, &o, event, &snap, dry_run);
    case PROV_CMD_LOCK_CONFIG:
        return run_lock(ops, &o, event, &snap, fields, dry_run);
    case PROV_CMD_GENKEY:
    case PROV_CMD_PUBKEY:
    case PROV_CMD_SIGN_TEST:
        return run_key(ops, &o, event, &snap, (enum prov_cmd)cmd, fields);
    default:
        return refuse(&o, event, "bad request: unknown command");
    }
}
