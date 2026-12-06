/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ATECC608 secure element: I2C transport.
 *
 * The protocol itself (what the bytes are) lives in atecc608_proto.c, which
 * is host-tested. This file only moves those bytes: wake, send, wait, read,
 * sleep, with bounded retries.
 *
 * It cannot change the element: every byte written to the element's address
 * comes from atecc608_build_command() or atecc608_build_control(), which can
 * produce Info, a configuration-zone Read, Random, Nonce to the Message
 * Digest Buffer, Sign of that buffer, GenKey in public-key mode, Sleep and
 * Idle, and nothing else. bus_write() below is the only place this file
 * writes to the bus and it is reached from exactly three functions (wake,
 * send_control, transact). Do not add a path that passes caller-supplied
 * bytes to it.
 *
 * The provisioning build (CONFIG_HIDHOP_SE_PROVISION) adds one section at
 * the end of this file, compiled only in that build, which sends the fixed
 * frames of src/se_provision_proto.c through the same transact(). It takes a
 * frame kind and an index, not bytes.
 *
 * Timing and framing facts are from the ATECC608A datasheet (sections 7 and
 * 9, table 10-3) and the ATECC608B summary datasheet's AC table; the full
 * 608B datasheet is not public. Wake, Info, the configuration Read and
 * Random were seen working on a real ATECC608B on 2026-11-30. Nonce, Sign
 * and GenKey have not been run on a part.
 */
#include "atecc608.h"

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/i2c.h>
#include <zephyr/logging/log.h>
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>
#include <string.h>

LOG_MODULE_REGISTER(atecc608, LOG_LEVEL_INF);

#define SE_BUS_NODE DT_NODELABEL(i2c0)

BUILD_ASSERT(DT_NODE_HAS_STATUS(SE_BUS_NODE, okay),
             "the secure element driver needs the board's i2c0 bus");
/* The wake pulse below is made of bit times, so it is only long enough at
 * standard speed. A faster bus needs a different wake method, not a tweak. */
BUILD_ASSERT(DT_PROP(SE_BUS_NODE, clock_frequency) <= 100000,
             "the wake pulse relies on a bus clock of 100 kHz or slower");

static const struct device *const bus = DEVICE_DT_GET(SE_BUS_NODE);

/* 7-bit bus address of a part whose configuration byte 16 is the default
 * 0xC0. A part answering elsewhere is reported as absent, on purpose. */
#define SE_ADDR 0x60
/* Address used only to form the wake pulse; see wake(). */
#define WAKE_PULSE_ADDR 0x00

/* tWHI is 1.5 ms minimum from the end of the pulse to the first transfer. */
#define WAKE_DELAY_MS 3
/* A part configured to self-test at power-up needs 20 ms instead (tWHIST). */
#define WAKE_SELF_TEST_DELAY_MS 20
#define WAKE_ATTEMPTS 3
#define COMMAND_ATTEMPTS 3
/* A sequence that uses a key (wake, Random, Nonce, Sign) is run again as a
 * whole on the errors where the datasheet says to resubmit. */
#define SEQUENCE_ATTEMPTS 3
/* After the nominal execution time, how often to ask again. How long to
 * keep asking is per command (atecc608_poll_ms). */
#define POLL_INTERVAL_MS 2
/* The element forces itself to sleep 0.7 s (minimum) after waking, whatever
 * it is doing. Start a fresh wake before a command once this much of that
 * has gone, so no exchange straddles the cut-off. */
#define AWAKE_BUDGET_MS 500
/* The I2C driver gives up on a transfer after CONFIG_I2C_NRFX_TRANSFER_TIMEOUT
 * (500 ms). A healthy bus answers or refuses within a few milliseconds, so a
 * transfer that took this long means a line is stuck or has no pull-up, and
 * repeating it would only stall the caller. */
#define BUS_STALL_MS 250

K_MUTEX_DEFINE(se_lock);
static int64_t woke_at;
static bool bus_stalled;

static int timed(int ret, int64_t started)
{
    if (ret != 0 && k_uptime_get() - started >= BUS_STALL_MS) {
        bus_stalled = true;
    }
    return ret;
}

/* The only write to the bus in this file. */
static int bus_write(uint16_t addr, const uint8_t *bytes, size_t len)
{
    int64_t started = k_uptime_get();

    return timed(i2c_write(bus, bytes, len, addr), started);
}

static int bus_read(uint8_t *bytes, size_t len)
{
    int64_t started = k_uptime_get();

    return timed(i2c_read(bus, bytes, len, SE_ADDR), started);
}

static void send_control(enum atecc608_ctl ctl)
{
    uint8_t frame[1];

    if (atecc608_build_control(ctl, frame) == 1) {
        (void)bus_write(SE_ADDR, frame, 1);
    }
}

/*
 * Wake pulse. The element sleeps until SDA is held low for at least 60 us
 * (tWLO); while asleep it ignores SCL and does not answer its address.
 *
 * Method: start a write to address 0x00 at 100 kHz. The address byte and its
 * write bit are eight zero bits, so SDA stays low from the start condition
 * through eight 10 us bit times: about 85 us. Nothing acknowledges address
 * 0x00, so the controller reports the refusal and stops. The one data byte
 * queued behind the address is 0x00 as well, so if the controller clocks it
 * out before its stop takes effect, SDA simply stays low a little longer.
 * This is the datasheet's own second method ("a data byte of 0x00 ... at a
 * clock rate sufficiently slow", 7.1.1) and the reference library's.
 *
 * Why not the alternatives on this controller: the TWIM peripheral offers
 * only 100, 250 and 400 kHz, so there is no slower rate to switch to and none
 * is needed; and driving SDA as a GPIO would mean taking the pins away from
 * the enabled peripheral and handing them back, which Zephyr's driver in this
 * SDK version only does through device power management, not enabled here.
 *
 * Consequence to expect in the log: the I2C driver reports the refused
 * address as "Error 0x0BAE0001 occurred for message 0" on every wake. That
 * line is the pulse working, not a fault. It is left visible because the
 * same driver message is how a real bus fault shows up during bring-up.
 *
 * The margin over 60 us is about 25 us and comes from the bus clock; the
 * build fails if the bus is configured faster (see BUILD_ASSERT above).
 */
static enum atecc608_err wake(uint8_t rsp[ATECC608_WAKE_RSP_LEN])
{
    enum atecc608_err err = ATECC608_ERR_NO_WAKE;

    for (int attempt = 0; attempt < WAKE_ATTEMPTS; attempt++) {
        /* Must be in RAM: the controller transfers by DMA. */
        uint8_t zero = 0x00;

        (void)bus_write(WAKE_PULSE_ADDR, &zero, 1); /* refusal is expected */
        if (bus_stalled) {
            return ATECC608_ERR_BUS_TIMEOUT;
        }
        k_sleep(K_MSEC(WAKE_DELAY_MS));

        int ret = bus_read(rsp, ATECC608_WAKE_RSP_LEN);

        if (ret != 0 && !bus_stalled) {
            k_sleep(K_MSEC(WAKE_SELF_TEST_DELAY_MS));
            ret = bus_read(rsp, ATECC608_WAKE_RSP_LEN);
        }
        if (bus_stalled) {
            return ATECC608_ERR_BUS_TIMEOUT;
        }
        if (ret != 0) {
            err = ATECC608_ERR_NO_WAKE;
        } else {
            err = atecc608_check_wake(rsp);
            if (err == ATECC608_OK) {
                woke_at = k_uptime_get();
                return ATECC608_OK;
            }
            if (err == ATECC608_ERR_SELF_TEST) {
                return err;
            }
        }
        /* It may have been awake already (for example the processor was
         * reset in the middle of an exchange), in which case the pulse did
         * nothing and the read returned stale or empty output. Sleep puts
         * it in the one state the next pulse is defined for. */
        send_control(ATECC608_CTL_SLEEP);
        if (bus_stalled) {
            return ATECC608_ERR_BUS_TIMEOUT;
        }
        k_sleep(K_MSEC(POLL_INTERVAL_MS));
    }
    return err;
}

/* Sends one finished frame and reads the answer, once. `frame` always comes
 * from a frame builder, never from a caller of this driver. Sets *sent when
 * the element acknowledged the frame. */
static enum atecc608_err transact(const uint8_t *frame, size_t frame_len, uint32_t exec_ms,
                                  uint32_t poll_ms, uint8_t *rsp, size_t rsp_len, bool *sent)
{
    *sent = false;
    if (bus_stalled) {
        return ATECC608_ERR_BUS_TIMEOUT;
    }
    if (bus_write(SE_ADDR, frame, frame_len) != 0) {
        return bus_stalled ? ATECC608_ERR_BUS_TIMEOUT : ATECC608_ERR_NO_ACK;
    }
    *sent = true;
    k_sleep(K_MSEC(exec_ms));

    /* While it is still executing, the element does not acknowledge its
     * address; that is the only "busy" signal it has. The whole expected
     * length is read in one transfer: a shorter status group is padded by
     * the element with 0xFF, and the count byte says which it was. */
    int64_t give_up_at = k_uptime_get() + poll_ms;

    for (;;) {
        if (bus_read(rsp, rsp_len) == 0) {
            return ATECC608_OK;
        }
        if (bus_stalled) {
            return ATECC608_ERR_BUS_TIMEOUT;
        }
        if (k_uptime_get() >= give_up_at) {
            return ATECC608_ERR_NO_RESPONSE;
        }
        k_sleep(K_MSEC(POLL_INTERVAL_MS));
    }
}

/* Puts the element to sleep and wakes it again: a full watchdog period ahead
 * and no volatile state (TempKey, Message Digest Buffer, authorization) left
 * over from whatever ran before. */
static enum atecc608_err fresh_wake(void)
{
    uint8_t wake_rsp[ATECC608_WAKE_RSP_LEN];

    send_control(ATECC608_CTL_SLEEP);
    k_sleep(K_MSEC(POLL_INTERVAL_MS));
    if (bus_stalled) {
        return ATECC608_ERR_BUS_TIMEOUT;
    }
    return wake(wake_rsp);
}

/* One command, sent once, in the wake period that is already open. `detail`
 * (optional) receives whether the frame went out and the element's status
 * byte if it answered with one. */
static enum atecc608_err command_once(enum atecc608_cmd cmd, uint8_t arg, const uint8_t *in,
                                      size_t in_len, uint8_t *out, size_t out_len,
                                      struct atecc608_detail *detail)
{
    uint8_t frame[ATECC608_CMD_FRAME_MAX];
    uint8_t rsp[ATECC608_RSP_MAX_LEN];
    size_t frame_len = atecc608_build_command(cmd, arg, in, in_len, frame, sizeof(frame));
    size_t rsp_len = atecc608_response_len(cmd);
    const uint8_t *data = NULL;
    bool sent = false;
    enum atecc608_err err;

    if (frame_len == 0 || rsp_len == 0 || rsp_len > sizeof(rsp)) {
        return ATECC608_ERR_ARG;
    }
    err = transact(frame, frame_len, atecc608_exec_ms(cmd), atecc608_poll_ms(cmd), rsp, rsp_len,
                   &sent);
    if (detail != NULL) {
        detail->sent = sent;
        detail->have_status = false;
    }
    if (err == ATECC608_OK) {
        if (detail != NULL) {
            detail->have_status = atecc608_response_status(rsp, rsp_len, &detail->status);
        }
        err = atecc608_parse_response(cmd, rsp, rsp_len, &data);
    }
    if (err == ATECC608_OK && out != NULL) {
        /* A command without a payload reports success through its status. */
        if (rsp_len == ATECC608_STATUS_RSP_LEN ? out_len != 0 : out_len != rsp_len - 3) {
            err = ATECC608_ERR_ARG;
        } else {
            memcpy(out, data, out_len);
        }
    }
    /* Neither buffer is secret (a digest, a signature, public values), but
     * nothing is left on the stack that the caller did not ask for. */
    memset(rsp, 0, sizeof(rsp));
    memset(frame, 0, sizeof(frame));
    return err;
}

/* One reading command and its result, re-sent on the errors where that can
 * help. Info, Read and Random only read, so repeating one changes nothing in
 * the element, and each stands alone, so a fresh wake between attempts loses
 * nothing. Not for Nonce or Sign: see atecc608_sign_digest(). */
static enum atecc608_err exchange(enum atecc608_cmd cmd, uint8_t block, uint8_t *out,
                                  size_t out_len)
{
    enum atecc608_err err = ATECC608_ERR_NO_RESPONSE;

    if (out == NULL || out_len != atecc608_response_len(cmd) - 3) {
        return ATECC608_ERR_ARG;
    }

    for (int attempt = 0; attempt < COMMAND_ATTEMPTS; attempt++) {
        /* A retry, or an exchange that would run into the element's own
         * watchdog, starts from a clean sleep-then-wake. */
        if (attempt > 0 || k_uptime_get() - woke_at > AWAKE_BUDGET_MS) {
            enum atecc608_err wake_err = fresh_wake();

            if (wake_err != ATECC608_OK) {
                return wake_err;
            }
        }
        err = command_once(cmd, block, NULL, 0, out, out_len, NULL);
        if (err == ATECC608_OK || !atecc608_err_is_transient(err) || bus_stalled) {
            break;
        }
    }
    return bus_stalled ? ATECC608_ERR_BUS_TIMEOUT : err;
}

static bool fail(struct atecc608_report *report, const char *stage, enum atecc608_err err)
{
    report->stage = stage;
    report->error = err;
    return false;
}

static bool identify_locked(struct atecc608_report *report)
{
    /* Static: 128 bytes that need not sit on a work-queue stack. Guarded by
     * se_lock like the rest of the pass. The contents are public. */
    static uint8_t zone[ATECC608_CONFIG_LEN];
    uint8_t random[ATECC608_RANDOM_LEN];
    enum atecc608_err err;

    if (!device_is_ready(bus)) {
        return fail(report, "bus", ATECC608_ERR_BUS_NOT_READY);
    }

    err = wake(report->wake_rsp);
    if (err != ATECC608_OK) {
        /* A self-test failure is an answer from the part; the rest is not. */
        report->present = err == ATECC608_ERR_SELF_TEST;
        return fail(report, "wake", err);
    }
    report->present = true;

    err = exchange(ATECC608_CMD_INFO_REVISION, 0, report->revision, ATECC608_REVISION_LEN);
    if (err != ATECC608_OK) {
        return fail(report, "info", err);
    }
    report->have_revision = true;

    for (uint8_t block = 0; block < ATECC608_CONFIG_BLOCKS; block++) {
        err = exchange(ATECC608_CMD_READ_CONFIG_BLOCK, block,
                       &zone[block * ATECC608_BLOCK_LEN], ATECC608_BLOCK_LEN);
        if (err != ATECC608_OK) {
            return fail(report, "read config", err);
        }
    }
    atecc608_decode_config(zone, &report->config);

    struct tc_sha256_state_struct sha;

    if (tc_sha256_init(&sha) != TC_CRYPTO_SUCCESS ||
        tc_sha256_update(&sha, zone, sizeof(zone)) != TC_CRYPTO_SUCCESS ||
        tc_sha256_final(report->config_sha256, &sha) != TC_CRYPTO_SUCCESS) {
        return fail(report, "hash", ATECC608_ERR_ARG);
    }
    report->have_config = true;

    /* Random is asked for one reason: to see whether the generator is still
     * in its unlocked test mode. The bytes are classified and wiped here and
     * are never returned, logged or used; the firmware's randomness comes
     * from the microcontroller's generator alone. A failure of this step
     * does not undo the identification above. */
    err = exchange(ATECC608_CMD_RANDOM, 0, random, sizeof(random));
    if (err != ATECC608_OK) {
        report->random = ATECC608_RANDOM_ERROR;
    } else {
        report->random = atecc608_is_test_pattern(random) ? ATECC608_RANDOM_TEST_PATTERN
                                                          : ATECC608_RANDOM_VARIED;
    }
    memset(random, 0, sizeof(random));
    return true;
}

bool atecc608_identify(struct atecc608_report *report)
{
    if (report == NULL) {
        return false;
    }
    memset(report, 0, sizeof(*report));

    k_mutex_lock(&se_lock, K_FOREVER);
    bus_stalled = false;

    bool ok = identify_locked(report);

    /* Always leave the element asleep: lowest power, and no volatile state
     * carried from one pass to the next. Harmless if it never woke. */
    if (!bus_stalled && report->error != ATECC608_ERR_BUS_NOT_READY) {
        send_control(ATECC608_CTL_SLEEP);
    }
    if (bus_stalled && report->error == ATECC608_OK) {
        /* Only the final sleep stalled; the data already read stands. */
        LOG_WRN("secure element: bus stalled while putting the element to sleep");
    }
    k_mutex_unlock(&se_lock);
    return ok;
}

/* Errors after which a key sequence is run again from a fresh wake: the
 * transient ones, the ECC fault ("the command will generally succeed if
 * resubmitted", datasheet 11.20) and a generator health-test failure, which
 * this configuration clears after the failing command. */
static bool sequence_should_repeat(enum atecc608_err err)
{
    return !bus_stalled && (atecc608_err_is_transient(err) || err == ATECC608_ERR_ECC_FAULT ||
                            err == ATECC608_ERR_HEALTH_TEST);
}

static void key_op_begin(struct atecc608_detail *detail)
{
    memset(detail, 0, sizeof(*detail));
    k_mutex_lock(&se_lock, K_FOREVER);
    bus_stalled = false;
}

static enum atecc608_err key_op_end(enum atecc608_err err)
{
    if (!bus_stalled && err != ATECC608_ERR_BUS_NOT_READY) {
        send_control(ATECC608_CTL_SLEEP);
    }
    if (bus_stalled && err != ATECC608_OK) {
        err = ATECC608_ERR_BUS_TIMEOUT;
    }
    k_mutex_unlock(&se_lock);
    return err;
}

/*
 * Random (discarded), Nonce, Sign: one wake period, nothing in between.
 *
 * Why nothing can come between Nonce and Sign. The Message Digest Buffer is
 * volatile: it is emptied by sleep and by the next command that is not Nonce
 * or SHA. So:
 *   - se_lock is held from before the wake until after the final sleep.
 *     Every function in this file that touches the bus takes the same lock
 *     for its whole pass, and bus_write() and bus_read() are static, so no
 *     other thread can put a frame between the two commands.
 *   - Inside the lock the three commands are sent with command_once(), which
 *     never sleeps, wakes or re-sends. A failure anywhere abandons the pass;
 *     a retry starts again from the wake and loads the digest again.
 *   - The pass starts from a fresh wake, so the three waits (at most 418 ms
 *     with polling) cannot reach the element's 0.7 s watchdog.
 *
 * Random first is what the reference library does before every Sign
 * ("make sure RNG has updated its seed", calib_sign.c). Its output is wiped
 * and never used.
 */
enum atecc608_err atecc608_sign_digest(uint8_t slot, const uint8_t digest[ATECC608_DIGEST_LEN],
                                       uint8_t signature[ATECC608_SIGNATURE_LEN],
                                       struct atecc608_detail *detail)
{
    struct atecc608_detail local;
    enum atecc608_err err = ATECC608_ERR_ARG;
    uint8_t random[ATECC608_RANDOM_LEN];

    if (detail == NULL) {
        detail = &local;
    }
    if (digest == NULL || signature == NULL || !atecc608_key_slot_allowed(slot)) {
        memset(detail, 0, sizeof(*detail));
        detail->stage = "request";
        return ATECC608_ERR_ARG;
    }

    key_op_begin(detail);
    if (!device_is_ready(bus)) {
        detail->stage = "bus";
        return key_op_end(ATECC608_ERR_BUS_NOT_READY);
    }
    for (uint8_t attempt = 1; attempt <= SEQUENCE_ATTEMPTS; attempt++) {
        detail->attempts = attempt;
        detail->sent = false;
        detail->have_status = false;

        detail->stage = "wake";
        err = fresh_wake();
        if (err == ATECC608_OK) {
            detail->stage = "random";
            err = command_once(ATECC608_CMD_RANDOM, 0, NULL, 0, random, sizeof(random), detail);
        }
        if (err == ATECC608_OK) {
            detail->stage = "nonce";
            err = command_once(ATECC608_CMD_NONCE_DIGEST, 0, digest, ATECC608_DIGEST_LEN, NULL,
                               0, detail);
        }
        if (err == ATECC608_OK) {
            detail->stage = "sign";
            err = command_once(ATECC608_CMD_SIGN_DIGEST, slot, NULL, 0, signature,
                               ATECC608_SIGNATURE_LEN, detail);
        }
        if (err == ATECC608_OK) {
            detail->stage = NULL;
            break;
        }
        if (!sequence_should_repeat(err)) {
            break;
        }
    }
    memset(random, 0, sizeof(random));
    if (err != ATECC608_OK) {
        memset(signature, 0, ATECC608_SIGNATURE_LEN);
    }
    return key_op_end(err);
}

/* GenKey in public-key mode: computes the public key of the private key in
 * the slot and changes nothing. One command in its own wake period. */
enum atecc608_err atecc608_public_key(uint8_t slot, uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                      struct atecc608_detail *detail)
{
    struct atecc608_detail local;
    enum atecc608_err err = ATECC608_ERR_ARG;

    if (detail == NULL) {
        detail = &local;
    }
    if (pubkey == NULL || !atecc608_key_slot_allowed(slot)) {
        memset(detail, 0, sizeof(*detail));
        detail->stage = "request";
        return ATECC608_ERR_ARG;
    }

    key_op_begin(detail);
    if (!device_is_ready(bus)) {
        detail->stage = "bus";
        return key_op_end(ATECC608_ERR_BUS_NOT_READY);
    }
    for (uint8_t attempt = 1; attempt <= SEQUENCE_ATTEMPTS; attempt++) {
        detail->attempts = attempt;
        detail->sent = false;
        detail->have_status = false;

        detail->stage = "wake";
        err = fresh_wake();
        if (err == ATECC608_OK) {
            detail->stage = "genkey";
            err = command_once(ATECC608_CMD_GENKEY_PUBLIC, slot, NULL, 0, pubkey,
                               ATECC608_PUBKEY_LEN, detail);
        }
        if (err == ATECC608_OK) {
            detail->stage = NULL;
            break;
        }
        if (!sequence_should_repeat(err)) {
            break;
        }
    }
    if (err != ATECC608_OK) {
        memset(pubkey, 0, ATECC608_PUBKEY_LEN);
    }
    return key_op_end(err);
}

#ifdef CONFIG_HIDHOP_SE_PROVISION
/*
 * PROVISIONING BUILD ONLY. The normal firmware does not contain this
 * section: it is the transport for the frames of src/se_provision_proto.c
 * (Write to the configuration zone, Lock of the configuration zone, GenKey
 * create for slot 0). It lives in this file because bus_write() is private
 * to it; making that function reachable from another file would give the
 * whole firmware a way to send arbitrary bytes.
 */
#include "se_provision.h"

/* se_lock is a Zephyr mutex, which the owning thread may take again. The
 * provisioning worker holds it across a whole command (read, decide, send,
 * read back), and the passes it calls take it again inside. So nothing else
 * (the console's se_info, the start-up log line) can reach the element
 * between the read that justifies a Lock and the Lock itself. */
void atecc608_prov_session_begin(void)
{
    k_mutex_lock(&se_lock, K_FOREVER);
}

void atecc608_prov_session_end(void)
{
    k_mutex_unlock(&se_lock);
}

/* The Info revision and the whole configuration zone, by the reading
 * commands of the normal driver (retried like any read). */
enum atecc608_err atecc608_prov_read(uint8_t revision[ATECC608_REVISION_LEN],
                                     uint8_t zone[ATECC608_CONFIG_LEN])
{
    struct atecc608_detail detail;
    enum atecc608_err err;

    key_op_begin(&detail);
    if (!device_is_ready(bus)) {
        return key_op_end(ATECC608_ERR_BUS_NOT_READY);
    }
    err = fresh_wake();
    if (err == ATECC608_OK) {
        err = exchange(ATECC608_CMD_INFO_REVISION, 0, revision, ATECC608_REVISION_LEN);
    }
    for (uint8_t block = 0; err == ATECC608_OK && block < ATECC608_CONFIG_BLOCKS; block++) {
        err = exchange(ATECC608_CMD_READ_CONFIG_BLOCK, block, &zone[block * ATECC608_BLOCK_LEN],
                       ATECC608_BLOCK_LEN);
    }
    return key_op_end(err);
}

/*
 * Sends one provisioning frame ONCE, in its own wake period, and reads its
 * answer. There is no retry at any level: these commands change the element,
 * and after an unclear outcome the only safe next step is to read the chip
 * and let a person decide.
 *
 * The frame is built here from (kind, index) by the provisioning builder
 * and then passed through the builder-independent check before it is
 * written to the bus. `pubkey` receives the GenKey answer and must be NULL
 * for the other kinds.
 */
enum atecc608_err atecc608_prov_send(enum se_prov_frame kind, unsigned int index,
                                     uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                     struct atecc608_detail *detail)
{
    uint8_t frame[SE_PROV_FRAME_MAX];
    uint8_t rsp[ATECC608_RSP_MAX_LEN];
    struct atecc608_detail local;
    const uint8_t *data = NULL;
    size_t frame_len = se_prov_build_frame(kind, index, frame, sizeof(frame));
    size_t rsp_len = se_prov_response_len(kind);
    size_t data_len = se_prov_response_data_len(kind);
    enum atecc608_err err;

    if (detail == NULL) {
        detail = &local;
    }
    if (frame_len == 0 || rsp_len == 0 || rsp_len > sizeof(rsp) ||
        (data_len != 0) != (pubkey != NULL) || !se_prov_frame_permitted(frame, frame_len)) {
        memset(detail, 0, sizeof(*detail));
        detail->stage = "frame check";
        return ATECC608_ERR_ARG;
    }

    key_op_begin(detail);
    detail->attempts = 1;
    if (!device_is_ready(bus)) {
        detail->stage = "bus";
        return key_op_end(ATECC608_ERR_BUS_NOT_READY);
    }
    detail->stage = "wake";
    err = fresh_wake();
    if (err == ATECC608_OK) {
        detail->stage = "command";
        err = transact(frame, frame_len, se_prov_exec_ms(kind), se_prov_poll_ms(kind), rsp,
                       rsp_len, &detail->sent);
    }
    if (err == ATECC608_OK) {
        detail->have_status = atecc608_response_status(rsp, rsp_len, &detail->status);
        err = atecc608_parse_group(rsp, rsp_len, data_len, &data);
    }
    if (err == ATECC608_OK) {
        detail->stage = NULL;
        if (pubkey != NULL) {
            memcpy(pubkey, data, ATECC608_PUBKEY_LEN);
        }
    }
    memset(rsp, 0, sizeof(rsp));
    return key_op_end(err);
}
#endif /* CONFIG_HIDHOP_SE_PROVISION */

void atecc608_log_status(void)
{
    /* Static: keeps the report off the caller's stack. Start-up only. */
    static struct atecc608_report report;

    if (!atecc608_identify(&report)) {
        LOG_INF("secure element: present=%d (%s%s%s)", report.present,
                report.present && report.stage ? report.stage : "",
                report.present && report.stage ? ": " : "",
                atecc608_err_str(report.error));
        return;
    }

    const char *reason = NULL;
    bool blank = atecc608_expected_blank(&report, &reason);

    LOG_INF("secure element: present=1 revision=%02x%02x%02x%02x (%s) "
            "config_locked=%d data_locked=%d expected_blank=%d%s%s",
            report.revision[0], report.revision[1], report.revision[2], report.revision[3],
            atecc608_part_name(report.revision), report.config.config_locked,
            report.config.data_locked, blank, blank ? "" : ": ", blank ? "" : reason);
    if (report.random == ATECC608_RANDOM_TEST_PATTERN) {
        /* Said loudly so nobody takes this part's generator for a source of
         * randomness: until its configuration is locked it has none. */
        LOG_WRN("secure element: random output is the fixed TEST PATTERN "
                "(configuration unlocked); it is not randomness and is not used");
    }
    if (atecc608_reviewed_sign_slot(&report.config) == ATECC608_SLOT_NONE) {
        LOG_INF("secure element: no signing slot with the reviewed configuration");
    } else {
        LOG_INF("secure element: slot %u has the reviewed signing configuration",
                (unsigned int)ATECC608_SIGN_SLOT);
    }
}
