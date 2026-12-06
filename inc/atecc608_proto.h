/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ATECC608 secure element: protocol logic with no hardware dependency.
 *
 * Everything here is pure computation (framing, checksums, response and
 * configuration-zone decoding, report formatting), so it is compiled both
 * into the firmware and into a host test (scripts/check_atecc.sh).
 *
 * NOTHING HERE CAN CHANGE THE ELEMENT. Locking the element is permanent, a
 * write before its configuration is reviewed can ruin the part, and creating
 * a key in a slot destroys the key that was there. So this layer cannot
 * express a command that does any of those. The only commands that exist are
 * the six in enum atecc608_cmd, each with every parameter fixed in one
 * table; the frame builder accepts nothing else, and there is no entry point
 * that takes an opcode, a mode or raw bytes.
 *
 * Three commands read (Info, Read of the configuration zone, Random). Three
 * use the key in a slot without changing anything stored:
 *   - Nonce, mode 0x43 only: copies 32 bytes into the volatile Message
 *     Digest Buffer;
 *   - Sign, mode 0xA0 only: signs what is in that buffer;
 *   - GenKey, mode 0x00 only: computes the public key of the stored private
 *     key. Mode bit 2 (create a new key) does not exist here.
 * Sign and GenKey take a key slot from a compile-time allow-list.
 *
 * The host test enumerates every input of the builder and fails unless the
 * set of frames it can emit is exactly that. Commands that modify the
 * element (Write, Lock, GenKey in create mode) exist only in the separate
 * provisioning build (src/se_provision_proto.c), never in this file.
 */
#ifndef ATECC608_PROTO_H
#define ATECC608_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Opcodes this driver may emit. The complete list. */
#define ATECC608_OP_INFO   0x30
#define ATECC608_OP_READ   0x02
#define ATECC608_OP_RANDOM 0x1B
#define ATECC608_OP_NONCE  0x16
#define ATECC608_OP_SIGN   0x41
#define ATECC608_OP_GENKEY 0x40

/* The first byte of every I2C write to the element says what follows. */
#define ATECC608_WORD_SLEEP   0x01
#define ATECC608_WORD_IDLE    0x02
#define ATECC608_WORD_COMMAND 0x03

/* Word address + count + opcode + param1 + param2[2] + crc[2]: the length of
 * a command frame that carries no data. Only Nonce carries data (32 bytes),
 * which makes the longest frame. */
#define ATECC608_CMD_FRAME_LEN 8
#define ATECC608_DIGEST_LEN 32
#define ATECC608_CMD_FRAME_MAX (ATECC608_CMD_FRAME_LEN + ATECC608_DIGEST_LEN)
/* A signature (r then s) or a public key (X then Y), big-endian. */
#define ATECC608_SIGNATURE_LEN 64
#define ATECC608_PUBKEY_LEN 64
/* Count + up to 64 data bytes + crc[2]. */
#define ATECC608_RSP_MAX_LEN 67
/* Count + status + crc[2]: every status answer, including bare success. */
#define ATECC608_STATUS_RSP_LEN 4
#define ATECC608_WAKE_RSP_LEN 4

#define ATECC608_CONFIG_LEN 128
#define ATECC608_BLOCK_LEN 32
#define ATECC608_CONFIG_BLOCKS 4
#define ATECC608_REVISION_LEN 4
#define ATECC608_SERIAL_LEN 9
#define ATECC608_RANDOM_LEN 32

/* A zone lock byte holds this value while the zone is still unlocked; any
 * other value means locked (the part writes 0x00). */
#define ATECC608_UNLOCKED 0x55
#define ATECC608_LOCKED 0x00
#define ATECC608_SLOT_COUNT 16
#define ATECC608_SLOT_NONE 0xFF
/* Configuration byte 16 as shipped: the 7-bit bus address 0x60, shifted. */
#define ATECC608_DEFAULT_ADDR_BYTE 0xC0

/* The commands that exist. Each is a fixed request: opcode and mode come
 * from one table. What varies is the configuration block number (Read), the
 * key slot (Sign, GenKey; allow-listed), and the 32 bytes Nonce carries. */
enum atecc608_cmd {
    ATECC608_CMD_INFO_REVISION = 0, /* 4-byte hardware revision */
    ATECC608_CMD_READ_CONFIG_BLOCK, /* 32 bytes of the configuration zone */
    ATECC608_CMD_RANDOM,            /* 32 bytes; see atecc608_is_test_pattern */
    ATECC608_CMD_NONCE_DIGEST,      /* 32 bytes into the Message Digest Buffer */
    ATECC608_CMD_SIGN_DIGEST,       /* sign that buffer with the key in a slot */
    ATECC608_CMD_GENKEY_PUBLIC,     /* public key of the key in a slot; creates nothing */
    ATECC608_CMD_COUNT
};

/* The key slots Sign and GenKey may name. Slot 0 is the one slot whose
 * configuration was reviewed for signing a digest supplied from outside
 * (docs/secure-element/DEV-CONFIG-01.md, section A, experiment 1). A slot is
 * added here only together with a review of what a signature from it means. */
bool atecc608_key_slot_allowed(uint8_t slot);

enum atecc608_ctl {
    ATECC608_CTL_SLEEP = 0, /* low power; clears all volatile state */
    ATECC608_CTL_IDLE,      /* stops the watchdog, keeps volatile state */
    ATECC608_CTL_COUNT
};

enum atecc608_err {
    ATECC608_OK = 0,
    ATECC608_ERR_ARG,         /* a request this driver does not make */
    ATECC608_ERR_BUS_NOT_READY,
    ATECC608_ERR_BUS_TIMEOUT, /* a transfer never finished: line stuck or no pull-ups */
    ATECC608_ERR_NO_WAKE,     /* nothing acknowledged the address after the wake pulse */
    ATECC608_ERR_BAD_WAKE,    /* something answered, but not with the wake response */
    ATECC608_ERR_SELF_TEST,   /* status 0x07 */
    ATECC608_ERR_NO_RESPONSE, /* command sent, the response was never offered */
    ATECC608_ERR_LENGTH,      /* count byte does not fit the command */
    ATECC608_ERR_CRC,         /* response checksum wrong */
    ATECC608_ERR_MISCOMPARE,  /* status 0x01 */
    ATECC608_ERR_PARSE,       /* status 0x03 */
    ATECC608_ERR_ECC_FAULT,   /* status 0x05 */
    ATECC608_ERR_HEALTH_TEST, /* status 0x08 */
    ATECC608_ERR_EXECUTION,   /* status 0x0F */
    ATECC608_ERR_WOKEN,       /* status 0x11 where a result was expected */
    ATECC608_ERR_WATCHDOG,    /* status 0xEE */
    ATECC608_ERR_COMMS,       /* status 0xFF: the element saw a bad frame */
    ATECC608_ERR_STATUS,      /* any other status, including a bare "success" where data was due */
    ATECC608_ERR_NO_ACK,      /* the element did not acknowledge the command frame */
};

/* CRC-16 as the element computes it: polynomial 0x8005, register starts at
 * zero, each byte fed least significant bit first, no final inversion. On the
 * wire the low byte of the result goes first. */
uint16_t atecc608_crc16(const uint8_t *data, size_t len);

/* Builds the complete I2C write for one command.
 *   `arg`: the configuration block (0..3) for READ_CONFIG_BLOCK; the key slot
 *          (allow-listed) for SIGN_DIGEST and GENKEY_PUBLIC; 0 otherwise.
 *   `data`, `data_len`: exactly ATECC608_DIGEST_LEN bytes for NONCE_DIGEST;
 *          NULL and 0 otherwise.
 * Returns the frame length (ATECC608_CMD_FRAME_LEN, or ATECC608_CMD_FRAME_MAX
 * for Nonce), or 0 for any other combination or if `cap` is too small. */
size_t atecc608_build_command(enum atecc608_cmd cmd, uint8_t arg, const uint8_t *data,
                              size_t data_len, uint8_t *frame, size_t cap);

/* The one-byte write that ends an exchange. Returns 1, or 0 if `ctl` is not
 * a control this driver uses. */
size_t atecc608_build_control(enum atecc608_ctl ctl, uint8_t frame[1]);

/* How long to leave the element alone after sending `cmd`, in ms; how much
 * longer to keep asking before deciding no response is coming; and the
 * length of the response to ask for. 0 for an unknown command. */
uint32_t atecc608_exec_ms(enum atecc608_cmd cmd);
uint32_t atecc608_poll_ms(enum atecc608_cmd cmd);
size_t atecc608_response_len(enum atecc608_cmd cmd);

/* Checks the four bytes read after a wake pulse. */
enum atecc608_err atecc608_check_wake(const uint8_t rsp[ATECC608_WAKE_RSP_LEN]);

/* Validates a response to `cmd` (length, checksum, status) and on success
 * points *data at its payload inside `rsp`. `len` is what was read; reading
 * past the end of a short status group yields 0xFF bytes, which is allowed.
 * NONCE_DIGEST returns no data: its success is the status 0x00, and *data
 * then points at that status byte. */
enum atecc608_err atecc608_parse_response(enum atecc608_cmd cmd, const uint8_t *rsp,
                                          size_t len, const uint8_t **data);

/* The same check for a response of a stated shape: `data_len` payload bytes,
 * or a bare success status when `data_len` is 0. The provisioning build
 * parses the answers to its own commands with this. */
enum atecc608_err atecc608_parse_group(const uint8_t *rsp, size_t len, size_t data_len,
                                       const uint8_t **data);

/* If `rsp` is a well-formed four-byte status group, stores its status byte
 * and returns true. This is the element's own answer, verbatim, for reports
 * that must show exactly what it said. */
bool atecc608_response_status(const uint8_t *rsp, size_t len, uint8_t *status);

/* Where an exchange with the element got to, for reports. Filled by the
 * transport's key operations. */
struct atecc608_detail {
    const char *stage;  /* the step that failed, NULL when none did */
    bool sent;          /* a frame of the failing (or last) step was acknowledged */
    bool have_status;   /* the element answered that step with a status byte */
    uint8_t status;     /* that byte as received */
    uint8_t attempts;   /* how many times the sequence was run */
};

/* True for errors where sending the same request again can help. */
bool atecc608_err_is_transient(enum atecc608_err err);
const char *atecc608_err_str(enum atecc608_err err);

/* The fields of the configuration zone this milestone reports. */
struct atecc608_config {
    uint8_t serial[ATECC608_SERIAL_LEN]; /* bytes 0-3 and 8-12 */
    uint8_t rev_num[4];                  /* bytes 4-7; NOT the device identity */
    uint8_t i2c_addr;                    /* byte 16 */
    uint8_t lock_value;                  /* byte 86: data and OTP zones */
    uint8_t lock_config;                 /* byte 87: configuration zone */
    uint16_t slot_locked;                /* bytes 88-89, bit n = slot n, 1 = not locked */
    bool data_locked;
    bool config_locked;
    uint16_t slot_config[ATECC608_SLOT_COUNT]; /* bytes 20-51, low byte first */
    uint16_t key_config[ATECC608_SLOT_COUNT];  /* bytes 96-127, low byte first */
};

void atecc608_decode_config(const uint8_t zone[ATECC608_CONFIG_LEN],
                            struct atecc608_config *out);

/* The reviewed access rules of the signing slot (DEV-CONFIG-01, slot 0):
 * SlotConfig 0x2081 = a secret P-256 private key that may sign a digest
 * supplied from outside and nothing else, regenerable until slot-locked;
 * KeyConfig 0x0033 = private, public key computable, P-256, lockable, no
 * authorization. */
#define ATECC608_SIGN_SLOT 0
#define ATECC608_SIGN_SLOT_CONFIG 0x2081
#define ATECC608_SIGN_KEY_CONFIG 0x0033

/* The slot the firmware may sign with on this element, or ATECC608_SLOT_NONE.
 * A slot qualifies only if the configuration zone is locked (LockConfig is
 * exactly 0x00, so its rules can no longer change) and the slot's two rule
 * words are exactly the reviewed ones: a key under any other rules is not
 * the key that was reviewed and is not used. It says nothing about whether a
 * key has been generated in the slot; only the element can answer that. */
uint8_t atecc608_reviewed_sign_slot(const struct atecc608_config *config);

/* Part name from the Info revision: the only supported way to tell the
 * variants apart (the package marking and the RevNum field do not). */
const char *atecc608_part_name(const uint8_t revision[ATECC608_REVISION_LEN]);

/* Until its configuration zone is locked the element's generator returns the
 * fixed bytes FF FF 00 00 repeated. That output must be recognised and never
 * mistaken for randomness. */
bool atecc608_is_test_pattern(const uint8_t random[ATECC608_RANDOM_LEN]);

enum atecc608_random {
    ATECC608_RANDOM_NOT_RUN = 0,
    ATECC608_RANDOM_TEST_PATTERN, /* fixed pattern: configuration unlocked */
    ATECC608_RANDOM_VARIED,       /* not the pattern; the bytes are discarded */
    ATECC608_RANDOM_ERROR,
};

/* One identification pass over the element. */
struct atecc608_report {
    bool present;                 /* the wake response was seen */
    enum atecc608_err error;      /* first failure, ATECC608_OK if complete */
    const char *stage;            /* what was being done when `error` occurred */
    uint8_t wake_rsp[ATECC608_WAKE_RSP_LEN]; /* as read, for ERR_BAD_WAKE */
    bool have_revision;
    uint8_t revision[ATECC608_REVISION_LEN];
    bool have_config;
    struct atecc608_config config;
    uint8_t config_sha256[32];
    enum atecc608_random random;
};

/* Bring-up tripwire: true only for the part the board is meant to carry, in
 * the state it is meant to arrive in (ATECC608B revision, both zones
 * unlocked, default address, generator still in its unlocked test mode).
 * Otherwise false, with a short reason. It catches a wrong, substituted or
 * already-configured part early. It is NOT proof of a genuine part: every
 * value checked is public and anything on the bus could answer the same way. */
bool atecc608_expected_blank(const struct atecc608_report *report, const char **reason);

/* Writes the fields of the se_info console line (no braces, no event name).
 * Returns the length, or -1 if `cap` is too small. */
int atecc608_format_report(const struct atecc608_report *report, char *out, size_t cap);

#endif /* ATECC608_PROTO_H */
