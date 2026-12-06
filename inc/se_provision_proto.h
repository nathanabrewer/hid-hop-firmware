/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element provisioning, stage A: logic with no hardware dependency.
 *
 * PROVISIONING BUILD ONLY (CONFIG_HIDHOP_SE_PROVISION). The normal firmware
 * does not compile this file. It is also compiled by the host test
 * (scripts/check_atecc.sh), which is where its guarantees are proven.
 *
 * What stage A is: write the reviewed configuration image to ONE chip,
 * verify it, lock the configuration zone, create the key in slot 0, read its
 * public key and try a signature. The design is
 * docs/secure-element/DEV-CONFIG-01.md with the corrections of
 * docs/reviews/dev-config-01-review-2026-11-30.md. Stage B (secrets, the
 * data-zone lock, slot locks) is not here in any form.
 *
 * WHY THE SHAPE. The configuration lock is permanent, and a wrong byte
 * locked in cannot be repaired. So this module is built to refuse:
 *
 *   - The commands that change the element are a closed set of fifteen
 *     frames: the 13 configuration writes of the reviewed image, the one
 *     Lock(configuration) frame carrying the reviewed CRC, and GenKey in
 *     create mode for slot 0. se_prov_build_frame() takes an enum and an
 *     index and can produce nothing else; there is no parameter through
 *     which an opcode, a zone, a slot, an address, a CRC or data can arrive.
 *     se_prov_frame_permitted() checks the same set a second way, by decoding
 *     a finished frame, and the transport asks it before every send.
 *   - Every command re-reads the chip and decides from what it read, never
 *     from what an earlier command saw.
 *   - Every step that changes the element is a separate command with its own
 *     preconditions, and the two that matter most default to a dry run.
 *   - A refusal by the element is reported as it came and nothing further is
 *     tried: no retry, no other form of the command.
 */
#ifndef SE_PROVISION_PROTO_H
#define SE_PROVISION_PROTO_H

#include "atecc608_proto.h"
/* Generated per chip at build time (scripts/gen_se_prov_image.py): the image,
 * the chip's serial number, its factory digest, the Lock CRC and the
 * confirmation text. Not in the repository. */
#include "se_provision_image.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The image is written as 13 Write commands (review, section F): blocks 0
 * and 2 as four-byte words because they contain bytes that Write may not
 * touch, blocks 1 and 3 whole. */
#define SE_PROV_WRITE_COUNT 13
/* Longest frame: a 32-byte Write. */
#define SE_PROV_FRAME_MAX 40
/* Longest reply line, terminator included. The console's transmit buffer is
 * sized for it in the provisioning build (src/jsonl_serial.c). */
#define SE_PROV_LINE_MAX 960
/* Longest command line accepted. */
#define SE_PROV_REQUEST_MAX 256

#define SE_PROV_CONFIRM_GENKEY "NEW KEY SLOT 0"

/* The reviewed image, the serial number of the one chip it is for, the Info
 * revision of that chip, and the SHA-256 of its configuration zone as it left
 * the factory (read from the chip; given in its chip file). */
extern const uint8_t se_prov_target[ATECC608_CONFIG_LEN];
extern const uint8_t se_prov_serial[ATECC608_SERIAL_LEN];
extern const uint8_t se_prov_revision[ATECC608_REVISION_LEN];
extern const uint8_t se_prov_factory_sha256[32];

/* The frames that change the element. The complete list. */
enum se_prov_frame {
    SE_PROV_FRAME_WRITE = 0,    /* index 0..12: one of the 13 writes of the image */
    SE_PROV_FRAME_LOCK_CONFIG,  /* index 0: Lock, configuration zone, CRC checked */
    SE_PROV_FRAME_GENKEY_SLOT0, /* index 0: GenKey, create, slot 0 */
    SE_PROV_FRAME_COUNT
};

/* Builds one of the fifteen frames. Returns its length, or 0 for any other
 * kind or index, or if `cap` is too small. */
size_t se_prov_build_frame(enum se_prov_frame kind, unsigned int index, uint8_t *frame,
                           size_t cap);

/* Decodes a finished frame and returns true only if it is one of the
 * fifteen: a Write to the configuration zone that lies wholly inside bytes
 * 16-83 or 88-127 and carries exactly the image's bytes for that span; the
 * Lock of the configuration zone with the CRC check on and the reviewed CRC;
 * or GenKey create for slot 0. Written independently of the builder. */
bool se_prov_frame_permitted(const uint8_t *frame, size_t len);

/* The bytes of the image that write `index` carries. False outside 0..12. */
bool se_prov_write_span(unsigned int index, uint8_t *offset, uint8_t *length);

/* Wait, further polling time and response length for a frame kind. Write 45,
 * Lock 35, GenKey 115 ms (CryptoAuthLib, device_execution_time_608_m0). */
uint32_t se_prov_exec_ms(enum se_prov_frame kind);
uint32_t se_prov_poll_ms(enum se_prov_frame kind);
size_t se_prov_response_len(enum se_prov_frame kind);
/* Payload bytes of a successful answer: 64 for GenKey, 0 (status) otherwise. */
size_t se_prov_response_data_len(enum se_prov_frame kind);

/* What the chip's configuration zone is, as far as this tool is concerned. */
enum se_prov_state {
    SE_PROV_STATE_UNKNOWN = 0,   /* anything not listed below: nothing is done */
    SE_PROV_STATE_BLANK,         /* the zone hashes to the factory value */
    SE_PROV_STATE_PARTIAL,       /* unlocked; some writable bytes differ from the image */
    SE_PROV_STATE_WRITTEN,       /* equals the image exactly; still unlocked */
    SE_PROV_STATE_CONFIG_LOCKED, /* LockConfig is 00 */
};

struct se_prov_view {
    enum se_prov_state state;
    bool serial_ok;      /* the zone carries the serial number this tool is bound to */
    /* WRITTEN: always true. CONFIG_LOCKED: the zone equals the image in every
     * byte but 87, which is 00, so the data zone is still unlocked and no
     * slot is locked. Otherwise false. */
    bool target_match;
    uint8_t diff_count;  /* bytes that differ from the image, 0..128 */
    uint16_t crc;        /* CRC-16 of the zone as read */
};

/* `sha256` is the SHA-256 of `zone`, computed by the caller. */
void se_prov_classify(const uint8_t zone[ATECC608_CONFIG_LEN], const uint8_t sha256[32],
                      struct se_prov_view *view);
const char *se_prov_state_str(enum se_prov_state state);

/* The element, as the command runner needs it. Every function is a fixed
 * operation; none accepts a frame. `send` transmits one of the fifteen
 * frames exactly once, with no retry; for GenKey it stores the public key.
 * `pubkey` and `sign` are the normal driver's operations on slot 0. */
struct se_prov_ops {
    void *ctx;
    enum atecc608_err (*read)(void *ctx, uint8_t revision[ATECC608_REVISION_LEN],
                              uint8_t zone[ATECC608_CONFIG_LEN]);
    enum atecc608_err (*send)(void *ctx, enum se_prov_frame kind, unsigned int index,
                              uint8_t pubkey[ATECC608_PUBKEY_LEN],
                              struct atecc608_detail *detail);
    enum atecc608_err (*pubkey)(void *ctx, uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                struct atecc608_detail *detail);
    enum atecc608_err (*sign)(void *ctx, const uint8_t digest[ATECC608_DIGEST_LEN],
                              uint8_t signature[ATECC608_SIGNATURE_LEN],
                              struct atecc608_detail *detail);
    bool (*sha256)(const uint8_t *data, size_t len, uint8_t out[32]);
};

/* Runs one console command line (a flat JSON object naming one of the six
 * se_prov_* commands) against the element and writes the one-line reply,
 * with its line ending, to `out`. Returns the reply length; it always
 * produces a reply. The caller must keep every other user of the element out
 * for the duration of the call. */
size_t se_prov_run(const struct se_prov_ops *ops, const char *line, char *out, size_t cap);

#endif /* SE_PROVISION_PROTO_H */
