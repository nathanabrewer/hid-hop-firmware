/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element provisioning, stage A: console commands on their own thread.
 *
 * PROVISIONING BUILD ONLY. All decisions are in src/se_provision_proto.c,
 * which is host-tested against a simulated element; this file gives that
 * logic a thread, the real element and the console.
 *
 * WHY A THREAD OF ITS OWN. A command is a conversation with the element of
 * up to about a second (thirteen writes at 45 ms each, plus two full reads).
 * Console lines are handled on the system work queue, which must not be held
 * for that long, so the line is copied and handed to a dedicated work queue.
 * The reply goes back through the console's own queued path.
 *
 * WHY THE DRIVER'S LOCK IS HELD FOR THE WHOLE COMMAND. A command reads the
 * chip, decides, acts, and reads again. The decision is only as good as the
 * read it rests on, so nothing else may talk to the element in between (the
 * console's se_info would run on another thread). atecc608_prov_session_
 * begin() takes the driver's lock, every pass inside takes it again, and it
 * is released only when the reply is complete.
 */
#include "se_provision.h"

#include "atecc608.h"
#include "jsonl_serial.h"

#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>
#include <stdio.h>
#include <string.h>

LOG_MODULE_REGISTER(se_provision, LOG_LEVEL_INF);

BUILD_ASSERT(SE_PROV_REQUEST_MAX >= JSONL_MAX_LINE_LEN,
             "every console line must fit the request buffer");

/* The command logic keeps its 128-byte snapshot off the stack; what is left
 * is the I2C driver, the frame and response buffers, one SHA-256 state and
 * logging. */
#define SE_PROV_STACK_SIZE 4096
#define SE_PROV_PRIORITY (CONFIG_NUM_PREEMPT_PRIORITIES - 1)

K_THREAD_STACK_DEFINE(se_prov_stack, SE_PROV_STACK_SIZE);
static struct k_work_q se_prov_workq;
static struct k_work se_prov_work;

/* The line in flight. `busy` is taken on the console's thread and released
 * by the worker once the reply has been handed over. */
static atomic_t busy;
static char request[SE_PROV_REQUEST_MAX];
static char reply[SE_PROV_LINE_MAX];

static enum atecc608_err op_read(void *ctx, uint8_t revision[ATECC608_REVISION_LEN],
                                 uint8_t zone[ATECC608_CONFIG_LEN])
{
    ARG_UNUSED(ctx);
    return atecc608_prov_read(revision, zone);
}

static enum atecc608_err op_send(void *ctx, enum se_prov_frame kind, unsigned int index,
                                 uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                 struct atecc608_detail *detail)
{
    ARG_UNUSED(ctx);
    return atecc608_prov_send(kind, index, pubkey, detail);
}

/* The public key and the trial signature go through the normal driver, on
 * purpose: stage A ends by exercising the exact path the normal firmware
 * will use. */
static enum atecc608_err op_pubkey(void *ctx, uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                   struct atecc608_detail *detail)
{
    ARG_UNUSED(ctx);
    return atecc608_public_key(ATECC608_SIGN_SLOT, pubkey, detail);
}

/* The one place a digest chosen at the console is signed. It exists so that
 * the question "does Sign work before the data zone is locked" can be put to
 * the real chip; it is not in the normal firmware. */
static enum atecc608_err op_sign(void *ctx, const uint8_t digest[ATECC608_DIGEST_LEN],
                                 uint8_t signature[ATECC608_SIGNATURE_LEN],
                                 struct atecc608_detail *detail)
{
    ARG_UNUSED(ctx);
    return atecc608_sign_digest(ATECC608_SIGN_SLOT, digest, signature, detail);
}

static bool op_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    struct tc_sha256_state_struct sha;

    return tc_sha256_init(&sha) == TC_CRYPTO_SUCCESS &&
           tc_sha256_update(&sha, data, len) == TC_CRYPTO_SUCCESS &&
           tc_sha256_final(out, &sha) == TC_CRYPTO_SUCCESS;
}

static const struct se_prov_ops ops = {
    .read = op_read,
    .send = op_send,
    .pubkey = op_pubkey,
    .sign = op_sign,
    .sha256 = op_sha256,
};

static void se_prov_work_fn(struct k_work *work)
{
    ARG_UNUSED(work);

    atecc608_prov_session_begin();

    size_t n = se_prov_run(&ops, request, reply, sizeof(reply));

    atecc608_prov_session_end();

    /* The log keeps a second record of every command and the start of its
     * reply, in case the console line is lost. Short copies: the logger
     * formats later, after these buffers have been reused. */
    char request_head[64];
    char reply_head[160];

    snprintf(request_head, sizeof(request_head), "%s", request);
    snprintf(reply_head, sizeof(reply_head), "%s", n > 0 ? reply : "(no reply)");
    LOG_INF("provisioning: %s -> %s", request_head, reply_head);
    if (n == 0 || !jsonl_serial_post_line(reply, n)) {
        LOG_ERR("provisioning: the reply could not be queued to the console");
    }
    memset(request, 0, sizeof(request));
    atomic_clear(&busy);
}

const char *se_provision_handle_line(const char *line)
{
    if (line == NULL || strlen(line) >= sizeof(request)) {
        return "{\"event\":\"se_prov\",\"ok\":false,"
               "\"refused\":\"bad request: line too long\"}\r\n";
    }
    if (!atomic_cas(&busy, 0, 1)) {
        return "{\"event\":\"se_prov\",\"ok\":false,"
               "\"refused\":\"busy: an earlier command is still running\"}\r\n";
    }
    strcpy(request, line);
    if (k_work_submit_to_queue(&se_prov_workq, &se_prov_work) < 0) {
        atomic_clear(&busy);
        return "{\"event\":\"se_prov\",\"ok\":false,"
               "\"refused\":\"internal: the command could not be queued\"}\r\n";
    }
    return NULL;
}

static int se_provision_init(void)
{
    k_work_queue_init(&se_prov_workq);
    k_work_queue_start(&se_prov_workq, se_prov_stack, K_THREAD_STACK_SIZEOF(se_prov_stack),
                       SE_PROV_PRIORITY, NULL);
    k_thread_name_set(&se_prov_workq.thread, "se_provision");
    k_work_init(&se_prov_work, se_prov_work_fn);
    LOG_WRN("PROVISIONING BUILD: this image can write and lock the secure element "
            "configuration of chip " SE_PROV_SERIAL_TEXT);
    return 0;
}

SYS_INIT(se_provision_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
