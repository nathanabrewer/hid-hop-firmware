/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * JSONL Serial Interface for HID-HOP
 */

#include "jsonl_serial.h"
#include "ble_hid_service.h"
#include "mesh_hid.h"
#include "rc_drive.h"
#include "gpio_control.h"
#include "device_mode.h"
#include "config.h"
#if defined(CONFIG_HIDHOP_FIDO2_DEV_TOUCH) || defined(CONFIG_HIDHOP_FIDO2_LAB)
#include "fido2_usb.h"
#endif
#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
#include <zephyr/drivers/gpio.h>
#endif
#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
#include "atecc608.h"
#include "se_service.h"
#endif
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
#include "status_light.h"
#endif
#ifdef CONFIG_HIDHOP_SE_PROVISION
#include "se_provision.h"
#endif
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/reboot.h>
#ifdef CONFIG_HIDHOP_FIDO2_LAB
#include <zephyr/drivers/uart/cdc_acm.h>
#ifndef CONFIG_CDC_ACM_DTE_RATE_CALLBACK_SUPPORT
#error "the signing session ends on a new line coding: needs CONFIG_CDC_ACM_DTE_RATE_CALLBACK_SUPPORT"
#endif
#endif
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

LOG_MODULE_REGISTER(jsonl_serial, LOG_LEVEL_INF);

/* CDC ACM device */
static const struct device *cdc_dev;

/* Ring buffers for RX/TX */
/* Room for a whole signing message (~800 bytes of hex lines) in one burst. */
#define RX_RING_BUF_SIZE 2048
#ifdef CONFIG_HIDHOP_SE_PROVISION
/* A provisioning reply is one line of up to SE_PROV_LINE_MAX bytes (thirteen
 * frames in hex, or a 50-entry difference list). It must fit whole. */
#define TX_RING_BUF_SIZE 1024
#else
#define TX_RING_BUF_SIZE 512
#endif

static uint8_t rx_ring_buf_data[RX_RING_BUF_SIZE];
static uint8_t tx_ring_buf_data[TX_RING_BUF_SIZE];
static struct ring_buf rx_ring_buf;
static struct ring_buf tx_ring_buf;
/* The serial work queue and other threads put into tx_ring_buf; the CDC
 * class's callback, on the USB work queue, takes from it. */
static struct k_spinlock tx_lock;
#ifdef CONFIG_HIDHOP_FIDO2_LAB
/* What fido2_usb_transport_ends() said when tx_ring_buf was last emptied. */
static uint32_t tx_ends_seen;

/* Output queued before the transport last ended (the port closed or changed
 * hands, the USB bus was reset or suspended) is not sent after it: a reply
 * to the old holder, a signature or ACTIVATE's answer, does not reach
 * whoever opens the port next. Run under tx_lock before every put and take,
 * so whatever is put after an end is kept, whatever thread or work queue
 * the end and the put come from. What the CDC class already holds when the
 * host stops reading stays at the endpoint: usually one packet's 64 or 65
 * bytes, up to about 129 at the class buffer's wrap, which can hold one
 * signature over the old holder's own request
 * (docs/continuous-signing-design.md, section 7). */
static void tx_drop_if_ended_locked(void)
{
    uint32_t ends = fido2_usb_transport_ends();

    if (ends != tx_ends_seen) {
        tx_ends_seen = ends;
        ring_buf_reset(&tx_ring_buf);
    }
}
#endif

/* Line buffer for parsing */
static char line_buf[JSONL_MAX_LINE_LEN];
static size_t line_pos = 0;
/* Set when a line is too long. The rest of that line is thrown away up to
 * its newline: the tail of a damaged line must never be taken for a command
 * of its own. */
static bool line_discard;
/* Set while discarding because input was lost (see below). */
static bool loss_discard;

/*
 * Several programs on the computer can write to the port. If one stops in
 * the middle of a line (its write timed out, it was stopped), the next
 * program's line should not be joined to the leftover bytes: the joined
 * line could be routed to the phone as if one program had sent it. So a
 * partial line is dropped, and the host told, when the next byte comes more
 * than LINE_IDLE_GAP_MS after the one before. A program writes a whole line
 * at once, far faster than that.
 *
 * This guards against accidents, not against a hostile program on the
 * computer, and it has limits. A line that follows within LINE_IDLE_GAP_MS
 * is still joined. The pause is timed when the CDC ACM callback takes the
 * bytes from the USB driver, which is a work item on the USB work queue, not
 * when they cross the cable: if the stick was not taking bytes during the
 * pause, the fragment and the next line come in together and are joined.
 *
 * The callback records the stream position of the first byte after each
 * pause, so a busy reader cannot make a whole line look paused; the reader
 * drops its partial line when it reaches that position. Lost input (the
 * receive ring was full, or more pauses came than can be recorded) is
 * recorded as a range of stream positions, never as a bare flag: the reader
 * discards from the line in progress at the first loss up to the first
 * newline at or after the last, so a damaged line is never joined to the
 * next and the wrong line is never thrown away instead.
 */
#define LINE_IDLE_GAP_MS 250U
#define RX_GAPS_MAX 4
static struct k_spinlock rx_gap_lock;     /* guards the callback's records */
static bool rx_seen;                      /* callback only */
static uint32_t rx_last_ms;               /* callback only */
static uint32_t rx_put_total;             /* bytes put into the ring */
static uint32_t rx_gap_at[RX_GAPS_MAX];   /* positions after a pause, ascending */
static size_t rx_gap_count;
static bool rx_lost;                      /* a loss range is recorded */
static uint32_t rx_lost_from;             /* position just after the first loss */
static uint32_t rx_lost_to;               /* position just after the last loss */
static uint32_t rx_got_total;             /* reader: bytes taken from the ring */
static uint32_t lines_dropped_after_pause;

/* State */
static bool initialized = false;
static bool enabled = true;
static bool host_connected = false;

/* Callback for BLE routing */
static jsonl_to_ble_callback_t ble_callback = NULL;

/* Work queue for processing */
static struct k_work serial_work;

/* Forward declarations */
static void uart_irq_handler(const struct device *dev, void *user_data);
static void serial_work_handler(struct k_work *work);
static void process_line(const char *line, size_t len);
static void handle_local_command(const char *line, size_t len);
static bool send_raw(const char *data, size_t len);

/**
 * Initialize the JSONL serial interface
 */
#ifdef CONFIG_HIDHOP_FIDO2_LAB
/* Continuous-signing session messages over serial (prototype transport):
 *   {"cmd":"sess","h":"<hex>","more":1}  ... then a last line without "more".
 * The reply is {"event":"sess","h":"<hex>"}. Lines are 256 bytes, so a
 * message is split across lines of up to 100 bytes (200 hex digits). */
static uint8_t sess_rx[FIDO2_SESSION_MAX_REQUEST];
static size_t sess_rx_len;
static uint8_t sess_tx[256];
static size_t sess_tx_len;
/* What fido2_usb_transport_ends() said when sess_rx was last emptied. */
static uint32_t rx_ends_seen;

static void sess_send_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    static char data[16 + 2 * sizeof(sess_tx)];
    /* A reply to a request queued before the port last changed hands is
     * dropped here (see sess_ends in fido2_usb.c). An end that comes after
     * this check, from any context (host_gone() on this work queue, or the
     * USB stack's reset, suspend or line coding), is caught at the send
     * buffer instead: tx_drop_if_ended_locked() empties everything put
     * before it. Neither step depends on how the work queues are scheduled. */
    bool current = fido2_usb_session_reply_current();
    if (current) {
        int n = snprintf(data, sizeof(data), "\"h\":\"");
        for (size_t i = 0; i < sess_tx_len && n < (int)sizeof(data) - 3; i++) {
            n += snprintf(data + n, sizeof(data) - n, "%02x", sess_tx[i]);
        }
        snprintf(data + n, sizeof(data) - n, "\"");
    }
    /* The reply may hold a session's handle: keep no copy once it is sent. */
    memset(sess_tx, 0, sizeof(sess_tx));
    sess_tx_len = 0;
    fido2_usb_session_done();
    if (current) {
        jsonl_serial_send_event("sess", data);
        memset(data, 0, sizeof(data));
    }
}
static K_WORK_DEFINE(sess_send_work, sess_send_fn);

static void sess_response(const uint8_t *resp, size_t len)
{
    sess_tx_len = MIN(len, sizeof(sess_tx));
    memcpy(sess_tx, resp, sess_tx_len);
    k_work_submit(&sess_send_work);
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static void sess_line(const char *line)
{
    /* A message half received when the transport ended, whatever the end
     * (DTR, a new line coding, the USB bus), is dropped: the next holder's
     * lines never complete the old holder's message. */
    uint32_t ends = fido2_usb_transport_ends();
    if (ends != rx_ends_seen) {
        rx_ends_seen = ends;
        memset(sess_rx, 0, sizeof(sess_rx));
        sess_rx_len = 0;
    }
    const char *h = strstr(line, "\"h\":\"");
    if (!h) { jsonl_serial_send_event("sess", "\"error\":\"no h\""); return; }
    h += 5;
    /* The first line of each message says "start":1; a sender that gave up
     * mid-message can't leave its bytes in front of the next one. */
    if (strstr(line, "\"start\":1")) { sess_rx_len = 0; }
    for (; h[0] && h[0] != '"'; h += 2) {
        int hi = hexval(h[0]), lo = h[1] ? hexval(h[1]) : -1;
        if (hi < 0 || lo < 0 || sess_rx_len >= sizeof(sess_rx)) {
            sess_rx_len = 0;
            jsonl_serial_send_event("sess", "\"error\":\"bad hex or too long\"");
            return;
        }
        sess_rx[sess_rx_len++] = (uint8_t)(hi << 4 | lo);
    }
    if (strstr(line, "\"more\":1")) { return; }
    bool queued = sess_rx_len > 0 && fido2_usb_session_request(sess_rx, sess_rx_len);
    memset(sess_rx, 0, sizeof(sess_rx));
    sess_rx_len = 0;
    if (!queued) { jsonl_serial_send_event("sess", "\"error\":\"busy\""); }
}

/* The stick cannot tell which program sends a session message. What keeps
 * the next holder of the port out of the session is its handle, which the
 * opener made at ACTIVATE from a secret it sent and the stick's half, and
 * must put in front of every message (docs/continuous-signing-design.md,
 * section 3). On top of that, the session ends when the holder lets go (DTR
 * drops: the tab closed, reloaded or crashed, the program exited). The DTR
 * line is read here every DTR_POLL_MS as well as when input arrives,
 * because input alone would only show the drop once the next holder
 * writes. DTR is a level, so a drop and a new open within one poll leave no
 * trace; the handle covers that gap. */
#define DTR_POLL_MS 20
static struct k_work_delayable dtr_watch;

/* A host sets the line coding when it opens the port (a browser does on
 * every open()), so this ends the session too. Zephyr calls it only when the
 * rate differs from the last one set (cdc_acm.c), so it catches a reopen at
 * another rate, not every reopen; it is a second line behind the handle.
 * Called from the USB stack's context: fido2_usb_session_end() only sets
 * atomics. */
static void line_coding_set(const struct device *dev, uint32_t rate)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(rate);
    fido2_usb_session_end();
}
#endif

/* System work queue only (as is everything that reads the port). */
static void host_gone(void)
{
    host_connected = false;
    LOG_INF("Serial host disconnected");
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    /* Asked for before any later input is handled, so a message from the
     * next holder is served only after the session has ended. A message
     * half received from the old holder is dropped too. */
    fido2_usb_session_end();
    memset(sess_rx, 0, sizeof(sess_rx));
    sess_rx_len = 0;
#endif
}

#ifdef CONFIG_HIDHOP_FIDO2_LAB
static void dtr_watch_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    uint32_t dtr = 0;

    if (host_connected && uart_line_ctrl_get(cdc_dev, UART_LINE_CTRL_DTR, &dtr) == 0 && !dtr) {
        host_gone();
    }
    k_work_schedule(&dtr_watch, K_MSEC(DTR_POLL_MS));
}
#endif

int jsonl_serial_init(void)
{
    /* Get CDC ACM device */
    cdc_dev = DEVICE_DT_GET_ONE(zephyr_cdc_acm_uart);
    if (!device_is_ready(cdc_dev)) {
        LOG_ERR("CDC ACM device not ready");
        return -ENODEV;
    }

    /* Initialize ring buffers */
    ring_buf_init(&rx_ring_buf, sizeof(rx_ring_buf_data), rx_ring_buf_data);
    ring_buf_init(&tx_ring_buf, sizeof(tx_ring_buf_data), tx_ring_buf_data);

    /* Initialize work queue item */
    k_work_init(&serial_work, serial_work_handler);
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    fido2_usb_set_session_listener(sess_response);
#endif

    /* Set up UART interrupt */
    uart_irq_callback_set(cdc_dev, uart_irq_handler);
    uart_irq_rx_enable(cdc_dev);

    initialized = true;
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    k_work_init_delayable(&dtr_watch, dtr_watch_fn);
    k_work_schedule(&dtr_watch, K_MSEC(DTR_POLL_MS));
    if (cdc_acm_dte_rate_callback_set(cdc_dev, line_coding_set) != 0) {
        LOG_WRN("CDC ACM: no line coding callback; sessions end on DTR only");
    }
#endif
    LOG_INF("JSONL serial initialized");

    return 0;
}

/**
 * Register callback for messages destined for BLE/phone
 */
void jsonl_serial_set_ble_callback(jsonl_to_ble_callback_t callback)
{
    ble_callback = callback;
}

/* Callback, lock held: input was lost just before stream position pos. */
static void note_loss_locked(uint32_t pos)
{
    if (!rx_lost) {
        rx_lost = true;
        rx_lost_from = pos;
    }
    rx_lost_to = pos;
}

/* Callback, lock held: the byte at stream position pos follows a pause. */
static void note_pause_locked(uint32_t pos)
{
    if (rx_gap_count > 0 && rx_gap_at[rx_gap_count - 1] == pos) {
        return;  /* already recorded (nothing was accepted since) */
    }
    if (rx_gap_count < RX_GAPS_MAX) {
        rx_gap_at[rx_gap_count++] = pos;
    } else {
        note_loss_locked(pos);
    }
}

/**
 * UART callback. With the CDC ACM class this runs as a work item on the USB
 * work queue, not in an interrupt.
 */
static void uart_irq_handler(const struct device *dev, void *user_data)
{
    ARG_UNUSED(user_data);

    while (uart_irq_update(dev) && uart_irq_is_pending(dev)) {
        /* Handle RX */
        if (uart_irq_rx_ready(dev)) {
            uint8_t buf[64];
            int len = uart_fifo_read(dev, buf, sizeof(buf));
            if (len > 0) {
                uint32_t now = k_uptime_get_32();
                k_spinlock_key_t key = k_spin_lock(&rx_gap_lock);

                if (rx_seen && (uint32_t)(now - rx_last_ms) > LINE_IDLE_GAP_MS) {
                    note_pause_locked(rx_put_total);
                }
                rx_seen = true;
                rx_last_ms = now;
                uint32_t put = ring_buf_put(&rx_ring_buf, buf, len);
                rx_put_total += put;
                if (put < (uint32_t)len) {
                    note_loss_locked(rx_put_total);
                }
                k_spin_unlock(&rx_gap_lock, key);
                /* Schedule processing */
                k_work_submit(&serial_work);
            }
        }

        /* Handle TX. The class is handed at most one packet's worth at a
         * time, and the next only once the host has taken it (tx_ready). */
        if (uart_irq_tx_ready(dev)) {
            uint8_t buf[64];
            k_spinlock_key_t key = k_spin_lock(&tx_lock);
#ifdef CONFIG_HIDHOP_FIDO2_LAB
            tx_drop_if_ended_locked();
#endif
            uint32_t len = ring_buf_get(&tx_ring_buf, buf, sizeof(buf));
            k_spin_unlock(&tx_lock, key);
            if (len > 0) {
                uart_fifo_fill(dev, buf, len);
            } else {
                uart_irq_tx_disable(dev);
            }
        }
    }
}

/**
 * Work handler for processing received data
 */
static void serial_work_handler(struct k_work *work)
{
    ARG_UNUSED(work);
    jsonl_serial_process();
}

/* Stream positions wrap at 4 GiB; compare them by difference. */
static bool at_or_before(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) <= 0;
}

/* What the callback recorded about the byte at stream position pos. */
struct rx_marks {
    bool pause;  /* it is the first byte after a pause */
    bool lost;   /* input was lost at or before it and is not yet passed */
};

static struct rx_marks marks_at(uint32_t pos)
{
    struct rx_marks m = { false, false };
    size_t passed = 0;
    k_spinlock_key_t key = k_spin_lock(&rx_gap_lock);

    /* Remove every pause at or before pos, so that no stale entry can stay
     * at the front of the list and fill it. */
    while (passed < rx_gap_count && at_or_before(rx_gap_at[passed], pos)) {
        if (rx_gap_at[passed] == pos) {
            m.pause = true;
        }
        passed++;
    }
    if (passed > 0) {
        rx_gap_count -= passed;
        memmove(&rx_gap_at[0], &rx_gap_at[passed], rx_gap_count * sizeof(rx_gap_at[0]));
    }
    m.lost = rx_lost && at_or_before(rx_lost_from, pos);
    k_spin_unlock(&rx_gap_lock, key);
    return m;
}

/* The newline at stream position pos ends a loss discard only if it comes at
 * or after the last loss; then the loss range is cleared. */
static bool loss_ends_at(uint32_t pos)
{
    bool ends = true;
    k_spinlock_key_t key = k_spin_lock(&rx_gap_lock);

    if (rx_lost) {
        if (at_or_before(rx_lost_to, pos)) {
            rx_lost = false;
        } else {
            ends = false;
        }
    }
    k_spin_unlock(&rx_gap_lock, key);
    return ends;
}

/**
 * Process pending serial data
 */
void jsonl_serial_process(void)
{
    uint8_t c;

    if (!initialized || !enabled) {
        return;
    }

    /* Check DTR for host connection status */
    uint32_t dtr = 0;
    uart_line_ctrl_get(cdc_dev, UART_LINE_CTRL_DTR, &dtr);
    if (dtr && !host_connected) {
        host_connected = true;
        LOG_INF("Serial host connected");
        /* Send welcome message */
        jsonl_serial_send_event("connected", "\"device\":\"HID-HOP\"");
    } else if (!dtr && host_connected) {
        host_gone();
    }

    /* Process received bytes */
    while (ring_buf_get(&rx_ring_buf, &c, 1) == 1) {
        uint32_t pos = rx_got_total++;
        struct rx_marks marks = marks_at(pos);

        if (marks.lost && !loss_discard) {
            /* The line in progress lost bytes at its end: discard it and
             * everything up to the first newline after the last loss. */
            LOG_WRN("JSONL input lost, discarding the damaged line");
            loss_discard = true;
            line_pos = 0;
        } else if (marks.pause && line_pos > 0 && !line_discard && !loss_discard) {
            /* A damaged line keeps being discarded up to its newline
             * whatever the timing; only a partial line is dropped here. */
            lines_dropped_after_pause++;
            LOG_WRN("Partial line dropped after a %u ms pause (%u so far)",
                    LINE_IDLE_GAP_MS, lines_dropped_after_pause);
            line_pos = 0;
            jsonl_serial_send_error("line discarded: unfinished line, then a pause", NULL);
        }
        if (c == '\n' || c == '\r') {
            if (loss_discard) {
                if (loss_ends_at(pos)) {
                    loss_discard = false;
                    line_discard = false;
                    line_pos = 0;
                    jsonl_serial_send_error("line discarded: too long or input lost", NULL);
                }
            } else if (line_discard) {
                line_discard = false;
                line_pos = 0;
                jsonl_serial_send_error("line discarded: too long or input lost", NULL);
            } else if (line_pos > 0) {
                line_buf[line_pos] = '\0';
                process_line(line_buf, line_pos);
                line_pos = 0;
            }
        } else if (line_discard || loss_discard) {
            /* Still inside a damaged line. */
        } else if (line_pos < JSONL_MAX_LINE_LEN - 1) {
            line_buf[line_pos++] = c;
        } else {
            /* Line too long: discard all of it, up to its newline. */
            LOG_WRN("JSONL line too long, discarding");
            line_pos = 0;
            line_discard = true;
        }
    }
}

/**
 * Process a complete JSONL line
 */
static void process_line(const char *line, size_t len)
{
    /* Signing-session lines carry the session's handle: never logged. */
    if (!strstr(line, "\"cmd\":\"sess\"")) {
        LOG_DBG("RX: %s", line);
    }

    /* Quick validation - must start with { */
    if (len < 2 || line[0] != '{') {
        jsonl_serial_send_error("Invalid JSON", line);
        return;
    }

    /* Check for "to" field to determine routing */
    const char *to_phone = strstr(line, "\"to\":\"phone\"");
    const char *to_local = strstr(line, "\"to\":\"local\"");

    if (to_phone) {
        /* Route to BLE/phone */
        if (ble_callback) {
            ble_callback(line, len);
        } else {
            jsonl_serial_send_error("No BLE connection", NULL);
        }
    } else if (to_local || !strstr(line, "\"to\":")) {
        /* Handle locally (default if no "to" field) */
        handle_local_command(line, len);
    } else {
        /* Unknown target */
        jsonl_serial_send_error("Unknown target", line);
    }
}

#ifndef CONFIG_BT_MESH
/* The commands that exist only in a bench build with Bluetooth mesh. Without
 * mesh they get an error instead of the generic acknowledgement, so a script
 * cannot mistake a command that did nothing for one that worked. */
static const char *const bench_only_cmds[] = {
    "mesh_status",
    "mesh_discover",
    "beacon",
    "mesh_reset",
    "mesh_ping",
    "mesh_text",
    "hid_type",
    "hid_click",
    "hid_move",
    "hid_key",
    "hid_media",
    "peers",
    "peer_info",
    "clear_peers",
    "discovery_settings",
    "set_discovery_interval",
    "set_name",
    "get_name",
    "mesh_auth",
    "set_pin_required",
    "peer_auth_status",
    "key_exchange",
    "set_encryption",
    "encryption_status",
    "text_enc",
    "hid_type_enc",
    "hid_key_enc",
    "hid_click_enc",
    "mesh_gpio_led_enc",
    "mesh_gpio_led",
    "mesh_gpio_toggle_enc",
    "mesh_gpio_toggle",
    "mesh_gpio_blink_enc",
    "mesh_gpio_blink",
};

static const char *bench_only_command(const char *line)
{
    char key[48];

    for (size_t i = 0; i < ARRAY_SIZE(bench_only_cmds); i++) {
        snprintf(key, sizeof(key), "\"cmd\":\"%s\"", bench_only_cmds[i]);
        if (strstr(line, key)) {
            return bench_only_cmds[i];
        }
    }
    return NULL;
}
#endif

/**
 * Handle a command destined for this device
 */
#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
/* One audit record per line during a fido_log dump. */
static void fido_log_emit(const char *data)
{
    jsonl_serial_send_event("fido_log", data);
}
#endif

#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
/* {"cmd":"se_info"}: identify the secure element (read-only) and report it.
 * Everything printed is public: the serial number and configuration zone can
 * be read by anyone with access to the part's two bus pins.
 *
 * The line carries a 64-digit hash and is longer than JSONL_MAX_LINE_LEN, so
 * it is built in its own buffer and queued directly. Both buffers are static
 * to keep them off the work-queue stack; commands are handled one at a time. */
static void se_info_command(void)
{
    static struct atecc608_report report;
    static char out[448];
    static const char head[] = "{\"event\":\"se_info\",";
    static const char tail[] = "}\r\n";

    (void)atecc608_identify(&report);

    BUILD_ASSERT(sizeof(out) < TX_RING_BUF_SIZE, "se_info must fit the transmit buffer");
    memcpy(out, head, sizeof(head) - 1);
    int n = atecc608_format_report(&report, out + sizeof(head) - 1,
                                   sizeof(out) - sizeof(head) - sizeof(tail) + 1);
    if (n < 0) {
        jsonl_serial_send_error("se_info too long", "se_info");
        return;
    }
    memcpy(out + sizeof(head) - 1 + n, tail, sizeof(tail));
    send_raw(out, sizeof(head) - 1 + n + sizeof(tail) - 1);
}

/*
 * Replies that are produced on another thread.
 *
 * The element is slow (0.1 to 1 s per command), so the commands that use it
 * run on their own threads and answer later. The transmit ring has one
 * writer, the system work queue, so a finished line is not written from the
 * worker: it is copied here and sent by a work item on that queue. One line
 * waits at a time; a second caller waits briefly for the first to go.
 */
#ifdef CONFIG_HIDHOP_SE_PROVISION
#define POSTED_LINE_MAX SE_PROV_LINE_MAX
#else
#define POSTED_LINE_MAX JSONL_MAX_LINE_LEN
#endif
BUILD_ASSERT(POSTED_LINE_MAX < TX_RING_BUF_SIZE, "a posted line must fit the transmit buffer");

static char posted_line[POSTED_LINE_MAX];
static size_t posted_len;
static atomic_t posted_pending;
static int posted_tries;

static void posted_send_fn(struct k_work *work)
{
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);

    /* Wait for room for the whole line rather than send part of one: half a
     * reply is worse than a late one. Give up after about a second. */
    if (ring_buf_space_get(&tx_ring_buf) < posted_len) {
        if (posted_tries++ < 100) {
            k_work_reschedule(dwork, K_MSEC(10));
            return;
        }
        LOG_ERR("console reply dropped: no room in the transmit buffer");
    } else if (!send_raw(posted_line, posted_len)) {
        LOG_ERR("console reply dropped: no host on the serial port");
    }
    atomic_clear(&posted_pending);
}
static K_WORK_DELAYABLE_DEFINE(posted_send_work, posted_send_fn);

bool jsonl_serial_post_line(const char *line, size_t len)
{
    if (line == NULL || len == 0 || len > sizeof(posted_line)) {
        return false;
    }
    for (int waited = 0; !atomic_cas(&posted_pending, 0, 1); waited++) {
        if (waited >= 200) {
            return false;
        }
        k_sleep(K_MSEC(10));
    }
    memcpy(posted_line, line, len);
    posted_len = len;
    posted_tries = 0;
    k_work_reschedule(&posted_send_work, K_NO_WAIT);
    return true;
}

/* One line for a challenge or public-key answer. With status 0 it carries
 * the 64 result bytes: 128 hex digits, which with the rest of the line stays
 * under JSONL_MAX_LINE_LEN (about 210 bytes). */
static size_t se_key_line(char *out, size_t cap, uint8_t request_type,
                          enum se_ble_status status, long slot, const uint8_t *result)
{
    bool challenge = request_type == SE_BLE_CMD_CHALLENGE;
    int n = snprintf(out, cap, "{\"event\":\"%s\",\"status\":%d,\"slot\":%ld,\"meaning\":\"%s\"",
                     challenge ? "se_challenge" : "se_pubkey", (int)status, slot,
                     se_ble_status_str(status));

    if (status == SE_BLE_STATUS_OK && result != NULL) {
        n += snprintf(out + n, cap - n, ",\"%s\":\"", challenge ? "signature" : "pubkey");
        for (size_t i = 0; i < 2 * SE_BLE_HALF_LEN; i++) {
            n += snprintf(out + n, cap - n, "%02x", result[i]);
        }
        n += snprintf(out + n, cap - n, "\"");
    }
    n += snprintf(out + n, cap - n, "}\r\n");
    return (size_t)n;
}
BUILD_ASSERT(JSONL_MAX_LINE_LEN >= 96 + 4 * SE_BLE_HALF_LEN,
             "a signature or public key line must fit one console line");

/* Runs on the secure element thread when a console request is answered. */
static void se_key_done(uint8_t request_type, enum se_ble_status status, uint8_t slot,
                        const uint8_t *result)
{
    static char line[JSONL_MAX_LINE_LEN];
    size_t n = se_key_line(line, sizeof(line), request_type, status, slot, result);

    (void)jsonl_serial_post_line(line, n);
    memset(line, 0, sizeof(line));
}

/* {"cmd":"se_challenge","slot":0,"challenge":"<64 hex digits>"} and
 * {"cmd":"se_pubkey","slot":0}: the bench forms of the Bluetooth challenge
 * and public-key requests, for testing without a phone. They run the same
 * validation and the same backends, on the secure element thread, and print
 * the protocol's status value (docs/SECURE-ELEMENT-BLE.md) with the
 * signature or key when it is 0. No session is involved: the console is a
 * development interface on the USB port. What is signed is the challenge
 * digest of that document, never the 32 bytes given here. */
static void se_key_command(const char *line, uint8_t request_type)
{
    const char *slot_str = strstr(line, "\"slot\":");
    const char *hex = strstr(line, "\"challenge\":\"");
    uint8_t challenge[SE_BLE_CHALLENGE_LEN];
    enum se_ble_status status = SE_BLE_STATUS_BAD_REQUEST;
    char *slot_end = NULL;
    long slot = slot_str ? strtol(slot_str + 7, &slot_end, 10) : -1;
    bool is_challenge = request_type == SE_BLE_CMD_CHALLENGE;

    /* A number and nothing else: "0x", "0junk" or a quoted value is not a slot. */
    if (slot_str == NULL || slot_end == slot_str + 7 || (*slot_end != ',' && *slot_end != '}')) {
        slot = -1;
    }

    if (slot >= 0 && slot < SE_BLE_SLOT_COUNT &&
        (!is_challenge ||
         (hex != NULL && se_ble_parse_hex(hex + 13, challenge, sizeof(challenge))))) {
        status = se_service_console_request(request_type, (uint8_t)slot,
                                            is_challenge ? challenge : NULL, se_key_done);
    }
    if (status != SE_BLE_STATUS_OK) {
        /* Refused here; nothing was queued. OK means the answer follows. */
        static char refusal[JSONL_MAX_LINE_LEN];
        size_t n = se_key_line(refusal, sizeof(refusal), request_type, status, slot, NULL);

        send_raw(refusal, n);
    }
}
#endif

#ifdef CONFIG_HIDHOP_STATUS_LIGHT
/* Bench forms of the status light commands (docs/STATUS-LIGHT.md):
 *   {"cmd":"light_get"}
 *   {"cmd":"light_set","mode":"quiet","motion":"reduced"}
 * Either field of light_set may be left out and then keeps its value. Both
 * answer {"event":"light",...} with the settings in force afterwards. No
 * session is involved: the console is a development interface on the USB
 * port. */

/* Finds "key":"value" and reports the value's extent. Returns 0 if the key
 * is absent, 1 if a quoted value was found, -1 if the key is there with
 * anything else after it. */
static int light_field(const char *line, const char *key, const char **value, size_t *len)
{
    const char *at = strstr(line, key);

    if (at == NULL) {
        return 0;
    }
    at += strlen(key);
    if (*at != '"') {
        return -1;
    }
    const char *end = strchr(at + 1, '"');

    if (end == NULL) {
        return -1;
    }
    *value = at + 1;
    *len = (size_t)(end - (at + 1));
    return 1;
}

static void light_report(const char *problem)
{
    struct status_light_settings s;
    char data[96];

    status_light_get_settings(&s);
    if (problem != NULL) {
        snprintf(data, sizeof(data), "\"mode\":\"%s\",\"motion\":\"%s\",\"error\":\"%s\"",
                 status_light_mode_name(s.mode), status_light_motion_name(s.motion), problem);
    } else {
        snprintf(data, sizeof(data), "\"mode\":\"%s\",\"motion\":\"%s\"",
                 status_light_mode_name(s.mode), status_light_motion_name(s.motion));
    }
    jsonl_serial_send_event("light", data);
}

static void light_set_command(const char *line)
{
    struct status_light_settings s;
    const char *value = NULL;
    size_t value_len = 0;

    status_light_get_settings(&s);

    int has_mode = light_field(line, "\"mode\":", &value, &value_len);

    if (has_mode < 0 ||
        (has_mode > 0 && !status_light_mode_from_name(value, value_len, &s.mode))) {
        light_report("mode must be normal, dim, quiet or dark");
        return;
    }

    int has_motion = light_field(line, "\"motion\":", &value, &value_len);

    if (has_motion < 0 ||
        (has_motion > 0 && !status_light_motion_from_name(value, value_len, &s.motion))) {
        light_report("motion must be on or reduced");
        return;
    }
    if (has_mode == 0 && has_motion == 0) {
        light_report("give mode, motion or both");
        return;
    }

    switch (status_light_set_settings(&s)) {
    case STATUS_LIGHT_WIRE_OK:
        light_report(NULL);
        break;
    case STATUS_LIGHT_WIRE_NOT_SAVED:
        light_report("not saved; nothing changed");
        break;
    default:
        light_report("bad request");
        break;
    }
}
#endif

#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
/*
 * {"cmd":"forget_phones","confirm":"forget every phone"}: delete every
 * stored phone and drop every link. For boards with no button (the XIAO),
 * whose only control, the reset button, opens the pairing window.
 *
 * Any program on the computer can send this, so it was weighed as such: it
 * can only take trust away, never add it. A new phone still needs the
 * pairing window, which only a press of the reset button opens, and the
 * code typed on this computer. The worst it does is make the owner pair
 * again (denial of service). The confirmation text must match exactly, so
 * no stray or truncated line can trigger it, and it runs only while a host
 * holds the port open, so the sender sees the result.
 */
#define FORGET_PHONES_CONFIRM "\"confirm\":\"forget every phone\""

static void forget_phones_command(const char *line)
{
    if (!host_connected) {
        LOG_WRN("forget_phones ignored: no host on the serial port");
        return;
    }
    if (!strstr(line, FORGET_PHONES_CONFIRM)) {
        /* The message goes out unescaped, so it holds no quotes. */
        jsonl_serial_send_error("forget_phones needs confirm set to: forget every phone", NULL);
        return;
    }
    ble_hid_service_forget_all_phones();
    char data[64];
    snprintf(data, sizeof(data), "\"done\":true,\"phones_forgotten\":%u",
             (unsigned)ble_hid_service_phones_forgotten());
    jsonl_serial_send_event("forget_phones", data);
}
#endif

static void handle_local_command(const char *line, size_t len)
{
#ifdef CONFIG_HIDHOP_SE_PROVISION
    /* The provisioning image is a single-purpose tool. Bluetooth and mesh
     * are not started in it, so the commands that drive them are not
     * offered; everything but identification and the provisioning steps is
     * refused here. A se_prov_ line is parsed strictly by the provisioning
     * module itself (this prefix test only routes it there). */
    if (strstr(line, "\"cmd\":\"se_prov_")) {
        /* A provisioning step is not run for an operator who cannot be shown
         * its result. Replies are sent only while a host holds the port open
         * (DTR), so without one the line is not handed over at all. */
        if (!host_connected) {
            LOG_WRN("provisioning command ignored: no host on the serial port");
            return;
        }
        const char *refusal = se_provision_handle_line(line);

        if (refusal != NULL) {
            send_raw(refusal, strlen(refusal));
        }
        return;
    }
    if (!strstr(line, "\"cmd\":\"ping\"") && !strstr(line, "\"cmd\":\"info\"") &&
        !strstr(line, "\"cmd\":\"version\"") && !strstr(line, "\"cmd\":\"se_info\"") &&
        !strstr(line, "\"cmd\":\"se_pubkey\"") && !strstr(line, "\"cmd\":\"se_challenge\"") &&
        !strstr(line, "\"cmd\":\"reboot\"")) {
        jsonl_serial_send_error("provisioning image: command not available", NULL);
        return;
    }
#endif
    /* Parse command type */
    if (strstr(line, "\"cmd\":\"ping\"")) {
        char data[64];
        snprintf(data, sizeof(data), "\"uptime_ms\":%lld", k_uptime_get());
        jsonl_serial_send_event("pong", data);
    }
    else if (strstr(line, "\"cmd\":\"info\"") || strstr(line, "\"cmd\":\"version\"")) {
        /* "phone_relay":"authenticated" says lines sent {"to":"phone"} go
         * only to phones with an authenticated bond that subscribed, never
         * to whichever link came last. Firmware without it may relay to an
         * unpaired device, so a host program should not relay to it. This
         * identifies firmware behaviour; it is not authentication.
         * "bond_wipe" shows a one-time wipe of older bonds that the stick
         * could not finish or record, which otherwise only the log says. */
        char data[256];
        snprintf(data, sizeof(data),
            "\"device\":\"HID-HOP\",\"version\":\"%s\",\"git\":\"%s\",\"build\":\"%s\",\"serial_enabled\":%s,"
            "\"phone_relay\":\"authenticated\",\"phones_forgotten\":%u,\"bond_wipe\":\"%s\"",
            APP_VERSION, APP_GIT_HASH, APP_BUILD_TIME,
            enabled ? "true" : "false",
            (unsigned)ble_hid_service_phones_forgotten(),
            ble_hid_service_bond_wipe_state());
        jsonl_serial_send_event("info", data);
    }
    else if (strstr(line, "\"cmd\":\"status\"")) {
        char data[128];
        snprintf(data, sizeof(data),
            "\"ble_connected\":%s,\"serial_connected\":%s",
            "false", /* TODO: get actual BLE status */
            host_connected ? "true" : "false");
        jsonl_serial_send_event("status", data);
    }
#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
    else if (strstr(line, "\"cmd\":\"se_info\"")) {
        se_info_command();
    }
    else if (strstr(line, "\"cmd\":\"se_challenge\"")) {
        se_key_command(line, SE_BLE_CMD_CHALLENGE);
    }
    else if (strstr(line, "\"cmd\":\"se_pubkey\"")) {
        se_key_command(line, SE_BLE_CMD_PUBKEY);
    }
#endif
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    else if (strstr(line, "\"cmd\":\"light_get\"")) {
        light_report(NULL);
    }
    else if (strstr(line, "\"cmd\":\"light_set\"")) {
        light_set_command(line);
    }
#endif
#ifdef CONFIG_BT_MESH
    else if (strstr(line, "\"cmd\":\"mesh_status\"")) {
        mesh_status_t status;
        mesh_hid_get_status(&status);
        char data[256];
        snprintf(data, sizeof(data),
            "\"provisioned\":%s,\"addr\":\"0x%04x\",\"founder\":%s,\"relay\":%s,\"app_key_bound\":%s,\"peer_count\":%d,\"name\":\"%s\"",
            status.provisioned ? "true" : "false",
            status.addr,
            mesh_hid_is_founder() ? "true" : "false",
            status.relay_enabled ? "true" : "false",
            mesh_hid_app_key_bound() ? "true" : "false",
            status.peer_count,
            mesh_hid_get_name());
        jsonl_serial_send_event("mesh_status", data);
    }
    else if (strstr(line, "\"cmd\":\"mesh_discover\"")) {
        int err = mesh_hid_send_discovery();
        if (err) {
            char data[64];
            snprintf(data, sizeof(data), "\"error\":%d", err);
            jsonl_serial_send_event("mesh_discover", data);
        } else {
            jsonl_serial_send_event("mesh_discover", "\"sent\":true");
        }
    }
    else if (strstr(line, "\"cmd\":\"beacon\"")) {
        int err = mesh_hid_send_beacon();
        char data[128];
        if (err) {
            snprintf(data, sizeof(data),
                     "\"error\":%d,\"app_key_bound\":%s,\"provisioned\":%s",
                     err,
                     mesh_hid_app_key_bound() ? "true" : "false",
                     mesh_hid_is_provisioned() ? "true" : "false");
            jsonl_serial_send_event("beacon", data);
        } else {
            snprintf(data, sizeof(data),
                     "\"sent\":true,\"app_key_bound\":%s",
                     mesh_hid_app_key_bound() ? "true" : "false");
            jsonl_serial_send_event("beacon", data);
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_reset\"")) {
        mesh_hid_reset();
        jsonl_serial_send_event("mesh_reset", "\"done\":true,\"reboot_required\":true");
    }
#endif /* CONFIG_BT_MESH */
#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
    else if (strstr(line, "\"cmd\":\"forget_phones\"")) {
        forget_phones_command(line);
    }
#endif
    else if (strstr(line, "\"cmd\":\"reboot\"")) {
        jsonl_serial_send_event("reboot", "\"rebooting\":true");
        k_msleep(100);  /* Let the message send */
#ifdef CONFIG_HIDHOP_FIDO2_LAB
        fido2_usb_log_flush(); /* what the sign-in log holds only in RAM */
#endif
        sys_reboot(SYS_REBOOT_COLD);
    }
#ifdef CONFIG_BT_MESH
    else if (strstr(line, "\"cmd\":\"mesh_ping\"")) {
        /* Parse target address: {"cmd":"mesh_ping","addr":"0x1c04"} */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            int err = mesh_hid_send_ping(addr);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"err\":%d", addr, err);
            jsonl_serial_send_event("mesh_ping", data);
        } else {
            jsonl_serial_send_error("missing addr", "mesh_ping");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_text\"")) {
        /* Parse: {"cmd":"mesh_text","addr":"0x1c04","text":"hello"} */
        /* addr is optional - omit for broadcast */
        uint16_t addr = 0xFFFF;  /* Default: broadcast */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
        }
        const char *text_str = strstr(line, "\"text\":\"");
        if (text_str) {
            text_str += 8;  /* Skip past "text":" */
            char text[64];
            int i = 0;
            while (text_str[i] && text_str[i] != '"' && i < 63) {
                text[i] = text_str[i];
                i++;
            }
            text[i] = '\0';
            int err = mesh_hid_send_text(addr, text);
            char data[96];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"text\":\"%s\",\"err\":%d", addr, text, err);
            jsonl_serial_send_event("mesh_text", data);
        } else {
            jsonl_serial_send_error("missing text", "mesh_text");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_type\"")) {
        /* {"cmd":"hid_type","addr":"0x1c04","text":"hello"} */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *text_str = strstr(line, "\"text\":\"");
        if (addr_str && text_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            text_str += 8;
            char text[64];
            int i = 0;
            while (text_str[i] && text_str[i] != '"' && i < 58) {
                text[i] = text_str[i];
                i++;
            }
            text[i] = '\0';
            int err = mesh_hid_send_keyboard_type(addr, text);
            char data[96];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"text\":\"%s\",\"err\":%d", addr, text, err);
            jsonl_serial_send_event("hid_type", data);
        } else {
            jsonl_serial_send_error("missing addr or text", "hid_type");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_click\"")) {
        /* {"cmd":"hid_click","addr":"0x1c04","btn":1} - 1=left, 2=right, 4=middle */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *btn_str = strstr(line, "\"btn\":");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t btn = btn_str ? (uint8_t)strtol(btn_str + 6, NULL, 10) : 1;
            int err = mesh_hid_send_mouse_click(addr, btn);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"btn\":%d,\"err\":%d", addr, btn, err);
            jsonl_serial_send_event("hid_click", data);
        } else {
            jsonl_serial_send_error("missing addr", "hid_click");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_move\"")) {
        /* {"cmd":"hid_move","addr":"0x1c04","dx":10,"dy":-5} */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *dx_str = strstr(line, "\"dx\":");
        const char *dy_str = strstr(line, "\"dy\":");
        if (addr_str && dx_str && dy_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            int16_t dx = (int16_t)strtol(dx_str + 5, NULL, 10);
            int16_t dy = (int16_t)strtol(dy_str + 5, NULL, 10);
            int err = mesh_hid_send_mouse_move(addr, dx, dy);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"dx\":%d,\"dy\":%d,\"err\":%d", addr, dx, dy, err);
            jsonl_serial_send_event("hid_move", data);
        } else {
            jsonl_serial_send_error("missing addr, dx, or dy", "hid_move");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_key\"")) {
        /* {"cmd":"hid_key","addr":"0x1c04","key":40,"mod":0} - key=HID keycode, mod=modifier */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *key_str = strstr(line, "\"key\":");
        if (addr_str && key_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t keycode = (uint8_t)strtol(key_str + 6, NULL, 10);
            const char *mod_str = strstr(line, "\"mod\":");
            uint8_t mod = mod_str ? (uint8_t)strtol(mod_str + 6, NULL, 10) : 0;
            int err = mesh_hid_send_keyboard_tap(addr, keycode, mod);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"key\":%d,\"mod\":%d,\"err\":%d", addr, keycode, mod, err);
            jsonl_serial_send_event("hid_key", data);
        } else {
            jsonl_serial_send_error("missing addr or key", "hid_key");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_media\"")) {
        /* {"cmd":"hid_media","addr":"0x1c04","usage":205} - usage=consumer usage ID */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *usage_str = strstr(line, "\"usage\":");
        if (addr_str && usage_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint16_t usage = (uint16_t)strtol(usage_str + 8, NULL, 10);
            int err = mesh_hid_send_consumer(addr, usage);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"usage\":%d,\"err\":%d", addr, usage, err);
            jsonl_serial_send_event("hid_media", data);
        } else {
            jsonl_serial_send_error("missing addr or usage", "hid_media");
        }
    }
#endif /* CONFIG_BT_MESH */
    else if (strstr(line, "\"cmd\":\"gpio_status\"")) {
        /* Get GPIO status */
        gpio_state_t state;
        gpio_get_state(&state);
        char data[96];
        snprintf(data, sizeof(data),
            "\"led_count\":%d,\"btn_count\":%d,\"leds\":%d,\"btns\":%d",
            GPIO_LED_COUNT, GPIO_BTN_COUNT, state.led_state, state.btn_state);
        jsonl_serial_send_event("gpio_status", data);
    }
    else if (strstr(line, "\"cmd\":\"gpio_led\"")) {
        /* {"cmd":"gpio_led","id":0,"on":true} */
        const char *id_str = strstr(line, "\"id\":");
        const char *on_str = strstr(line, "\"on\":");
        if (id_str) {
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            bool on = on_str && strstr(on_str, "true");
            bool ok = gpio_led_set(id, on);
            char data[64];
            snprintf(data, sizeof(data), "\"id\":%d,\"on\":%s,\"ok\":%s",
                id, on ? "true" : "false", ok ? "true" : "false");
            jsonl_serial_send_event("gpio_led", data);
        } else {
            jsonl_serial_send_error("missing id", "gpio_led");
        }
    }
    else if (strstr(line, "\"cmd\":\"gpio_toggle\"")) {
        /* {"cmd":"gpio_toggle","id":0} */
        const char *id_str = strstr(line, "\"id\":");
        if (id_str) {
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            bool new_state = gpio_led_toggle(id);
            char data[48];
            snprintf(data, sizeof(data), "\"id\":%d,\"on\":%s", id, new_state ? "true" : "false");
            jsonl_serial_send_event("gpio_toggle", data);
        } else {
            jsonl_serial_send_error("missing id", "gpio_toggle");
        }
    }
    else if (strstr(line, "\"cmd\":\"gpio_btn\"")) {
        /* {"cmd":"gpio_btn","id":0} or {"cmd":"gpio_btn"} for all */
        const char *id_str = strstr(line, "\"id\":");
        if (id_str) {
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            bool pressed = gpio_btn_read(id);
            char data[48];
            snprintf(data, sizeof(data), "\"id\":%d,\"pressed\":%s", id, pressed ? "true" : "false");
            jsonl_serial_send_event("gpio_btn", data);
        } else {
            uint8_t state = gpio_btn_read_all();
            char data[32];
            snprintf(data, sizeof(data), "\"btns\":%d", state);
            jsonl_serial_send_event("gpio_btn", data);
        }
    }
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    else if (strstr(line, "\"cmd\":\"sess\"")) {
        sess_line(line);
    }
#endif
#ifdef CONFIG_HIDHOP_FIDO2_DEV_TOUCH
    else if (strstr(line, "\"cmd\":\"fido_dbg\"")) {
        char data[64];
        snprintf(data, sizeof(data), "\"presses\":%u,\"waiting\":%s",
                 (unsigned)fido2_usb_press_count(),
                 fido2_usb_waiting_for_touch() ? "true" : "false");
        jsonl_serial_send_event("fido_dbg", data);
    }
    else if (strstr(line, "\"cmd\":\"fido_touch\"")) {
        fido2_usb_dev_touch();
        jsonl_serial_send_event("fido_touch", "\"queued\":true");
    }
    else if (strstr(line, "\"cmd\":\"fido_log_clear\"")) {
        fido2_usb_log_clear();
        jsonl_serial_send_event("fido_log_clear", "\"cleared\":true");
    }
    else if (strstr(line, "\"cmd\":\"fido_log\"")) {
        fido2_usb_log_dump(fido_log_emit);
        uint32_t next_seq = 0; uint16_t boot = 0, count = 0;
        bool ready = fido2_usb_log_stats(&next_seq, &boot, &count);
        char data[96];
        snprintf(data, sizeof(data), "\"ready\":%s,\"count\":%u,\"next_seq\":%u,\"boot\":%u",
                 ready ? "true" : "false", count, (unsigned)next_seq, boot);
        jsonl_serial_send_event("fido_log_end", data);
    }
    else if (strstr(line, "\"cmd\":\"bl_info\"")) {
        /* Where the bootloader lives (UICR NRFFW[0]) and MBR params page
         * (NRFFW[1]); first words at those addresses show if code is there. */
        uint32_t bl = NRF_UICR->NRFFW[0], mbr = NRF_UICR->NRFFW[1];
        uint32_t w0 = 0, w1 = 0;
        if (bl != 0xFFFFFFFF && bl < 0x100000) {
            w0 = *(volatile uint32_t *)bl; w1 = *(volatile uint32_t *)(bl + 4);
        }
        char data[128];
        snprintf(data, sizeof(data),
                 "\"bootloader\":\"%08x\",\"mbr_params\":\"%08x\",\"w0\":\"%08x\",\"w1\":\"%08x\",\"pselreset0\":\"%08x\"",
                 (unsigned)bl, (unsigned)mbr, (unsigned)w0, (unsigned)w1, (unsigned)NRF_UICR->PSELRESET[0]);
        jsonl_serial_send_event("bl_info", data);
    }
    else if (strstr(line, "\"cmd\":\"pin_scan\"")) {
        /* Raw levels of the free pins with pull-ups and with pull-downs.
         * Floating pins follow the pull; a button to GND reads 0/0 when
         * pressed and a button to VDD reads 1/1, so either wiring shows up
         * as a change. Skips 32 kHz crystal (P0.00/01), NFC (P0.09/10), LEDs. */
        static const uint32_t skip0 = BIT(0) | BIT(1) | BIT(6) | BIT(8) | BIT(9) | BIT(10);
        const struct device *ports[2] = { DEVICE_DT_GET(DT_NODELABEL(gpio0)),
                                          DEVICE_DT_GET(DT_NODELABEL(gpio1)) };
        gpio_port_value_t up[2] = { 0, 0 }, down[2] = { 0, 0 };
        for (int pass = 0; pass < 3; pass++) {
            gpio_flags_t pull = pass == 1 ? GPIO_PULL_DOWN : GPIO_PULL_UP;
            for (int p = 0; p < 2; p++) {
                for (int pin = 0; pin < (p ? 16 : 32); pin++) {
                    if (p == 0 && (skip0 & BIT(pin))) { continue; }
                    if (p == 1 && pin == 6) { continue; } /* the button (DK owns it) */
                    gpio_pin_configure(ports[p], pin, GPIO_INPUT | pull);
                }
            }
            if (pass == 2) { break; } /* leave everything pulled up */
            k_busy_wait(50);
            for (int p = 0; p < 2; p++) {
                gpio_port_get_raw(ports[p], pass ? &down[p] : &up[p]);
            }
        }
        char data[96];
        snprintf(data, sizeof(data),
                 "\"up0\":\"%08x\",\"down0\":\"%08x\",\"up1\":\"%04x\",\"down1\":\"%04x\"",
                 (unsigned)(up[0] & ~skip0), (unsigned)(down[0] & ~skip0),
                 (unsigned)(up[1] & 0xFFFF), (unsigned)(down[1] & 0xFFFF));
        jsonl_serial_send_event("pin_scan", data);
    }
#endif
    else if (strstr(line, "\"cmd\":\"gpio_blink\"")) {
        /* {"cmd":"gpio_blink","id":0,"count":3,"on":100,"off":100} */
        const char *id_str = strstr(line, "\"id\":");
        const char *count_str = strstr(line, "\"count\":");
        if (id_str) {
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            uint8_t count = count_str ? (uint8_t)strtol(count_str + 8, NULL, 10) : 3;
            const char *on_str = strstr(line, "\"on\":");
            const char *off_str = strstr(line, "\"off\":");
            uint16_t on_ms = on_str ? (uint16_t)strtol(on_str + 5, NULL, 10) : 100;
            uint16_t off_ms = off_str ? (uint16_t)strtol(off_str + 6, NULL, 10) : 100;
            gpio_led_blink(id, count, on_ms, off_ms);
            char data[64];
            snprintf(data, sizeof(data), "\"id\":%d,\"count\":%d,\"on\":%d,\"off\":%d",
                id, count, on_ms, off_ms);
            jsonl_serial_send_event("gpio_blink", data);
        } else {
            jsonl_serial_send_error("missing id", "gpio_blink");
        }
    }
    else if (strstr(line, "\"cmd\":\"rc_status\"")) {
        /* Get RC PWM channel status with mode info */
        char data[256];
        uint8_t mode = rc_drive_get_mode();
        uint8_t invert = rc_drive_get_invert();
        snprintf(data, sizeof(data),
            "\"rc_count\":%d,\"ch0_us\":%d,\"ch1_us\":%d,\"center_us\":%d,\"min_us\":%d,\"max_us\":%d,"
            "\"failsafe\":%s,\"mode\":\"%s\",\"invert_ch0\":%s,\"invert_ch1\":%s,\"swap\":%s",
            GPIO_RC_COUNT,
            GPIO_RC_COUNT > 0 ? gpio_rc_get(0) : 0,
            GPIO_RC_COUNT > 1 ? gpio_rc_get(1) : 0,
            RC_PWM_CENTER_US, RC_PWM_MIN_US, RC_PWM_MAX_US,
            gpio_rc_failsafe_enabled() ? "true" : "false",
            mode == MESH_RC_MODE_SKID_STEER ? "skid_steer" : "normal",
            (invert & MESH_RC_INVERT_CH0) ? "true" : "false",
            (invert & MESH_RC_INVERT_CH1) ? "true" : "false",
            (invert & MESH_RC_SWAP_CHANNELS) ? "true" : "false");
        jsonl_serial_send_event("rc_status", data);
    }
    else if (strstr(line, "\"cmd\":\"rc_failsafe\"")) {
        /* {"cmd":"rc_failsafe","enabled":true} - enable/disable failsafe */
        const char *enabled_str = strstr(line, "\"enabled\":");
        if (enabled_str) {
            bool enabled = strstr(enabled_str, "true") != NULL;
            gpio_rc_set_failsafe(enabled);
            char data[48];
            snprintf(data, sizeof(data), "\"failsafe\":%s", enabled ? "true" : "false");
            jsonl_serial_send_event("rc_failsafe", data);
        } else {
            /* No enabled param - just report current state */
            char data[48];
            snprintf(data, sizeof(data), "\"failsafe\":%s",
                gpio_rc_failsafe_enabled() ? "true" : "false");
            jsonl_serial_send_event("rc_failsafe", data);
        }
    }
    else if (strstr(line, "\"cmd\":\"rc_set\"")) {
        /* {"cmd":"rc_set","ch":0,"us":1500} - set RC channel pulse width */
        const char *ch_str = strstr(line, "\"ch\":");
        const char *us_str = strstr(line, "\"us\":");
        if (ch_str && us_str) {
            uint8_t ch = (uint8_t)strtol(ch_str + 5, NULL, 10);
            uint16_t us = (uint16_t)strtol(us_str + 5, NULL, 10);
            bool ok = gpio_rc_set(ch, us);
            char data[64];
            snprintf(data, sizeof(data), "\"ch\":%d,\"us\":%d,\"ok\":%s",
                ch, us, ok ? "true" : "false");
            jsonl_serial_send_event("rc_set", data);
        } else {
            jsonl_serial_send_error("missing ch or us", "rc_set");
        }
    }
    else if (strstr(line, "\"cmd\":\"rc_center\"")) {
        /* Center all RC channels */
        gpio_rc_center_all();
        char data[64];
        snprintf(data, sizeof(data), "\"rc_count\":%d,\"center_us\":%d", GPIO_RC_COUNT, RC_PWM_CENTER_US);
        jsonl_serial_send_event("rc_center", data);
    }
    else if (strstr(line, "\"cmd\":\"rc_disable\"")) {
        /* {"cmd":"rc_disable","ch":0} - disable RC channel */
        const char *ch_str = strstr(line, "\"ch\":");
        if (ch_str) {
            uint8_t ch = (uint8_t)strtol(ch_str + 5, NULL, 10);
            bool ok = gpio_rc_disable(ch);
            char data[48];
            snprintf(data, sizeof(data), "\"ch\":%d,\"ok\":%s", ch, ok ? "true" : "false");
            jsonl_serial_send_event("rc_disable", data);
        } else {
            jsonl_serial_send_error("missing ch", "rc_disable");
        }
    }
    else if (strstr(line, "\"cmd\":\"rc_mode\"")) {
        /* {"cmd":"rc_mode","mode":"skid_steer"} or {"cmd":"rc_mode"} to query */
        const char *mode_str = strstr(line, "\"mode\":\"");
        if (mode_str) {
            /* Set mode */
            if (strstr(mode_str, "skid_steer")) {
                rc_drive_set_mode(MESH_RC_MODE_SKID_STEER);
            } else if (strstr(mode_str, "normal")) {
                rc_drive_set_mode(MESH_RC_MODE_NORMAL);
            }
        }
        /* Report current mode */
        char data[96];
        uint8_t mode = rc_drive_get_mode();
        uint8_t invert = rc_drive_get_invert();
        snprintf(data, sizeof(data),
            "\"mode\":\"%s\",\"invert_ch0\":%s,\"invert_ch1\":%s,\"swap\":%s",
            mode == MESH_RC_MODE_SKID_STEER ? "skid_steer" : "normal",
            (invert & MESH_RC_INVERT_CH0) ? "true" : "false",
            (invert & MESH_RC_INVERT_CH1) ? "true" : "false",
            (invert & MESH_RC_SWAP_CHANNELS) ? "true" : "false");
        jsonl_serial_send_event("rc_mode", data);
    }
    else if (strstr(line, "\"cmd\":\"rc_invert\"")) {
        /* {"cmd":"rc_invert","ch0":true,"ch1":false,"swap":false} */
        uint8_t invert = 0;
        if (strstr(line, "\"ch0\":true")) invert |= MESH_RC_INVERT_CH0;
        if (strstr(line, "\"ch1\":true")) invert |= MESH_RC_INVERT_CH1;
        if (strstr(line, "\"swap\":true")) invert |= MESH_RC_SWAP_CHANNELS;
        rc_drive_set_invert(invert);
        char data[64];
        snprintf(data, sizeof(data),
            "\"invert_ch0\":%s,\"invert_ch1\":%s,\"swap\":%s",
            (invert & MESH_RC_INVERT_CH0) ? "true" : "false",
            (invert & MESH_RC_INVERT_CH1) ? "true" : "false",
            (invert & MESH_RC_SWAP_CHANNELS) ? "true" : "false");
        jsonl_serial_send_event("rc_invert", data);
    }
    else if (strstr(line, "\"cmd\":\"mouse_rc\"")) {
        /* {"cmd":"mouse_rc","enabled":true} or {"cmd":"mouse_rc"} to query */
        if (strstr(line, "\"enabled\":true")) {
            config_set_mouse_to_rc(true);
        } else if (strstr(line, "\"enabled\":false")) {
            config_set_mouse_to_rc(false);
        }
        char data[32];
        snprintf(data, sizeof(data), "\"enabled\":%s",
                 config_get_mouse_to_rc() ? "true" : "false");
        jsonl_serial_send_event("mouse_rc", data);
    }
#ifdef CONFIG_BT_MESH
    else if (strstr(line, "\"cmd\":\"peers\"")) {
        /* List all known peers with stale status */
        int count = mesh_hid_get_peer_count();
        uint32_t now = k_uptime_get_32();
        char data[384];
        int pos = snprintf(data, sizeof(data), "\"count\":%d,\"peers\":[", count);
        for (int i = 0; i < count && pos < sizeof(data) - 96; i++) {
            mesh_peer_t peer;
            if (mesh_hid_get_peer(i, &peer) == 0) {
                if (i > 0) data[pos++] = ',';
                bool stale = mesh_hid_is_peer_stale(peer.addr);
                uint32_t age_s = peer.last_seen > 0 ? (now - peer.last_seen) / 1000 : 0;
                pos += snprintf(data + pos, sizeof(data) - pos,
                    "{\"addr\":\"0x%04x\",\"rssi\":%d,\"name\":\"%s\",\"stale\":%s,\"age_s\":%u}",
                    peer.addr, peer.rssi, peer.name, stale ? "true" : "false", age_s);
            }
        }
        snprintf(data + pos, sizeof(data) - pos, "]");
        jsonl_serial_send_event("peers", data);
    }
    else if (strstr(line, "\"cmd\":\"peer_info\"")) {
        /* {"cmd":"peer_info","addr":"0x1c04"} */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            mesh_peer_t peer;
            if (mesh_hid_get_peer_by_addr(addr, &peer) == 0) {
                char data[128];
                snprintf(data, sizeof(data),
                    "\"addr\":\"0x%04x\",\"rssi\":%d,\"caps\":\"0x%02x\",\"name\":\"%s\",\"last_seen\":%u",
                    peer.addr, peer.rssi, peer.capabilities, peer.name, peer.last_seen);
                jsonl_serial_send_event("peer_info", data);
            } else {
                jsonl_serial_send_error("peer not found", "peer_info");
            }
        } else {
            jsonl_serial_send_error("missing addr", "peer_info");
        }
    }
    else if (strstr(line, "\"cmd\":\"clear_peers\"")) {
        /* Clear peer list */
        mesh_hid_clear_peers();
        jsonl_serial_send_event("clear_peers", "\"done\":true");
    }
    else if (strstr(line, "\"cmd\":\"discovery_settings\"")) {
        /* Get periodic discovery settings */
        char data[128];
        snprintf(data, sizeof(data),
            "\"enabled\":%s,\"interval_ms\":%u,\"stale_timeout_ms\":%u",
            mesh_hid_periodic_discovery_enabled() ? "true" : "false",
            (unsigned)mesh_hid_get_discovery_interval(),
            180000);  /* PEER_STALE_TIMEOUT_MS constant */
        jsonl_serial_send_event("discovery_settings", data);
    }
    else if (strstr(line, "\"cmd\":\"set_discovery_interval\"")) {
        /* {"cmd":"set_discovery_interval","interval":60000} or {"cmd":"set_discovery_interval","enabled":false} */
        const char *interval_str = strstr(line, "\"interval\":");
        const char *enabled_str = strstr(line, "\"enabled\":");
        if (interval_str) {
            uint32_t interval = (uint32_t)strtol(interval_str + 11, NULL, 10);
            mesh_hid_set_discovery_interval(interval);
            char data[64];
            snprintf(data, sizeof(data), "\"interval_ms\":%u", (unsigned)interval);
            jsonl_serial_send_event("set_discovery_interval", data);
        } else if (enabled_str) {
            bool enabled = strstr(enabled_str, "true") != NULL;
            mesh_hid_set_periodic_discovery(enabled);
            char data[64];
            snprintf(data, sizeof(data), "\"enabled\":%s", enabled ? "true" : "false");
            jsonl_serial_send_event("set_discovery_interval", data);
        } else {
            jsonl_serial_send_error("missing interval or enabled", "set_discovery_interval");
        }
    }
    else if (strstr(line, "\"cmd\":\"set_name\"")) {
        /* {"cmd":"set_name","name":"MyNode"} */
        const char *name_str = strstr(line, "\"name\":\"");
        if (name_str) {
            name_str += 8;
            char name[16];
            int i = 0;
            while (name_str[i] && name_str[i] != '"' && i < 15) {
                name[i] = name_str[i];
                i++;
            }
            name[i] = '\0';
            mesh_hid_set_name(name);
            char data[64];
            snprintf(data, sizeof(data), "\"name\":\"%s\"", name);
            jsonl_serial_send_event("set_name", data);
        } else {
            jsonl_serial_send_error("missing name", "set_name");
        }
    }
    else if (strstr(line, "\"cmd\":\"get_name\"")) {
        const char *name = mesh_hid_get_name();
        char data[64];
        snprintf(data, sizeof(data), "\"name\":\"%s\"", name);
        jsonl_serial_send_event("get_name", data);
    }
#endif /* CONFIG_BT_MESH */
#ifdef CONFIG_BT_MESH
    else if (strstr(line, "\"cmd\":\"mesh_auth\"")) {
        /* {"cmd":"mesh_auth","addr":"0x1c04","pin":"123456"} */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *pin_str = strstr(line, "\"pin\":\"");
        if (addr_str && pin_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            pin_str += 7;
            char pin[16];
            int i = 0;
            while (pin_str[i] && pin_str[i] != '"' && i < 8) {
                pin[i] = pin_str[i];
                i++;
            }
            pin[i] = '\0';
            int err = mesh_hid_send_pin(addr, pin);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"err\":%d", addr, err);
            jsonl_serial_send_event("mesh_auth", data);
        } else {
            jsonl_serial_send_error("missing addr or pin", "mesh_auth");
        }
    }
    else if (strstr(line, "\"cmd\":\"set_pin_required\"")) {
        /* {"cmd":"set_pin_required","enabled":true} */
        const char *enabled_str = strstr(line, "\"enabled\":");
        bool enabled = enabled_str && strstr(enabled_str, "true");
        mesh_hid_set_pin_required(enabled);
        char data[48];
        snprintf(data, sizeof(data), "\"pin_required\":%s", enabled ? "true" : "false");
        jsonl_serial_send_event("set_pin_required", data);
    }
    else if (strstr(line, "\"cmd\":\"peer_auth_status\"")) {
        /* {"cmd":"peer_auth_status","addr":"0x1c04"} or just check all */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            bool auth = mesh_hid_is_peer_authenticated(addr);
            char data[64];
            snprintf(data, sizeof(data), "\"addr\":\"0x%04x\",\"authenticated\":%s",
                addr, auth ? "true" : "false");
            jsonl_serial_send_event("peer_auth_status", data);
        } else {
            /* List all peer auth status */
            char data[48];
            snprintf(data, sizeof(data), "\"pin_required\":%s",
                mesh_hid_pin_required() ? "true" : "false");
            jsonl_serial_send_event("pin_config", data);
        }
    }
    else if (strstr(line, "\"cmd\":\"key_exchange\"")) {
        /* {"cmd":"key_exchange","addr":"0x1c04"} - initiate E2E key exchange */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            int err = mesh_hid_key_exchange(addr);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"err\":%d", addr, err);
            jsonl_serial_send_event("key_exchange", data);
        } else {
            jsonl_serial_send_error("missing addr", "key_exchange");
        }
    }
    else if (strstr(line, "\"cmd\":\"set_encryption\"")) {
        /* {"cmd":"set_encryption","required":true} */
        const char *req_str = strstr(line, "\"required\":");
        bool required = req_str && strstr(req_str, "true");
        mesh_hid_set_encryption_required(required);
        char data[48];
        snprintf(data, sizeof(data), "\"encryption_required\":%s", required ? "true" : "false");
        jsonl_serial_send_event("set_encryption", data);
    }
    else if (strstr(line, "\"cmd\":\"encryption_status\"")) {
        /* {"cmd":"encryption_status","addr":"0x1c04"} or just global status */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            bool has_key = mesh_hid_has_session_key(addr);
            bool auth = mesh_hid_is_peer_authenticated(addr);
            char data[96];
            snprintf(data, sizeof(data),
                "\"addr\":\"0x%04x\",\"has_session_key\":%s,\"authenticated\":%s",
                addr, has_key ? "true" : "false", auth ? "true" : "false");
            jsonl_serial_send_event("encryption_status", data);
        } else {
            char data[64];
            snprintf(data, sizeof(data),
                "\"encryption_required\":%s,\"pin_required\":%s",
                mesh_hid_encryption_required() ? "true" : "false",
                mesh_hid_pin_required() ? "true" : "false");
            jsonl_serial_send_event("encryption_status", data);
        }
    }
    else if (strstr(line, "\"cmd\":\"text_enc\"")) {
        /* {"cmd":"text_enc","addr":"0x1c04","text":"hello"} - encrypted text */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *text_str = strstr(line, "\"text\":\"");
        if (addr_str && text_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            text_str += 8;
            char text[64];
            int i = 0;
            while (text_str[i] && text_str[i] != '"' && i < 48) {
                text[i] = text_str[i];
                i++;
            }
            text[i] = '\0';
            int err = mesh_hid_send_text_encrypted(addr, text);
            char data[96];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"encrypted\":true,\"err\":%d", addr, err);
            jsonl_serial_send_event("text_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or text", "text_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_type_enc\"")) {
        /* {"cmd":"hid_type_enc","addr":"0x1c04","text":"hello"} - encrypted type */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *text_str = strstr(line, "\"text\":\"");
        if (addr_str && text_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            text_str += 8;
            char text[64];
            int i = 0;
            while (text_str[i] && text_str[i] != '"' && i < 46) {
                text[i] = text_str[i];
                i++;
            }
            text[i] = '\0';
            int err = mesh_hid_send_keyboard_type_encrypted(addr, text);
            char data[96];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"encrypted\":true,\"err\":%d", addr, err);
            jsonl_serial_send_event("hid_type_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or text", "hid_type_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_key_enc\"")) {
        /* {"cmd":"hid_key_enc","addr":"0x1c04","key":40,"mod":0} - encrypted key tap */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *key_str = strstr(line, "\"key\":");
        if (addr_str && key_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t keycode = (uint8_t)strtol(key_str + 6, NULL, 10);
            const char *mod_str = strstr(line, "\"mod\":");
            uint8_t mod = mod_str ? (uint8_t)strtol(mod_str + 6, NULL, 10) : 0;
            int err = mesh_hid_send_keyboard_tap_encrypted(addr, keycode, mod);
            char data[80];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"encrypted\":true,\"err\":%d", addr, err);
            jsonl_serial_send_event("hid_key_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or key", "hid_key_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"hid_click_enc\"")) {
        /* {"cmd":"hid_click_enc","addr":"0x1c04","btn":1} - encrypted click */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *btn_str = strstr(line, "\"btn\":");
        if (addr_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t btn = btn_str ? (uint8_t)strtol(btn_str + 6, NULL, 10) : 1;
            int err = mesh_hid_send_mouse_click_encrypted(addr, btn);
            char data[80];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"encrypted\":true,\"err\":%d", addr, err);
            jsonl_serial_send_event("hid_click_enc", data);
        } else {
            jsonl_serial_send_error("missing addr", "hid_click_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_led_enc\"")) {
        /* {"cmd":"mesh_gpio_led_enc","addr":"0x1c04","id":0,"on":true} - encrypted */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        const char *on_str = strstr(line, "\"on\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            bool on = on_str && strstr(on_str, "true");
            int err = mesh_hid_send_gpio_led_encrypted(addr, id, on);
            char data[80];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"on\":%s,\"encrypted\":true,\"err\":%d",
                addr, id, on ? "true" : "false", err);
            jsonl_serial_send_event("mesh_gpio_led_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_led_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_led\"")) {
        /* {"cmd":"mesh_gpio_led","addr":"0x1c04","id":0,"on":true} - plaintext */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        const char *on_str = strstr(line, "\"on\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            bool on = on_str && strstr(on_str, "true");
            int err = mesh_hid_send_gpio_led(addr, id, on);
            char data[80];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"on\":%s,\"err\":%d",
                addr, id, on ? "true" : "false", err);
            jsonl_serial_send_event("mesh_gpio_led", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_led");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_toggle_enc\"")) {
        /* {"cmd":"mesh_gpio_toggle_enc","addr":"0x1c04","id":0} - encrypted */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            int err = mesh_hid_send_gpio_toggle_encrypted(addr, id);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"encrypted\":true,\"err\":%d",
                addr, id, err);
            jsonl_serial_send_event("mesh_gpio_toggle_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_toggle_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_toggle\"")) {
        /* {"cmd":"mesh_gpio_toggle","addr":"0x1c04","id":0} - plaintext */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            int err = mesh_hid_send_gpio_toggle(addr, id);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"err\":%d",
                addr, id, err);
            jsonl_serial_send_event("mesh_gpio_toggle", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_toggle");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_blink_enc\"")) {
        /* {"cmd":"mesh_gpio_blink_enc","addr":"0x1c04","id":0,"count":3} - encrypted */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        const char *count_str = strstr(line, "\"count\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            uint8_t count = count_str ? (uint8_t)strtol(count_str + 8, NULL, 10) : 3;
            int err = mesh_hid_send_gpio_blink_encrypted(addr, id, count);
            char data[80];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"count\":%d,\"encrypted\":true,\"err\":%d",
                addr, id, count, err);
            jsonl_serial_send_event("mesh_gpio_blink_enc", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_blink_enc");
        }
    }
    else if (strstr(line, "\"cmd\":\"mesh_gpio_blink\"")) {
        /* {"cmd":"mesh_gpio_blink","addr":"0x1c04","id":0,"count":3} - plaintext */
        const char *addr_str = strstr(line, "\"addr\":\"0x");
        const char *id_str = strstr(line, "\"id\":");
        const char *count_str = strstr(line, "\"count\":");
        if (addr_str && id_str) {
            uint16_t addr = (uint16_t)strtol(addr_str + 10, NULL, 16);
            uint8_t id = (uint8_t)strtol(id_str + 5, NULL, 10);
            uint8_t count = count_str ? (uint8_t)strtol(count_str + 8, NULL, 10) : 3;
            int err = mesh_hid_send_gpio_blink(addr, id, count);
            char data[64];
            snprintf(data, sizeof(data), "\"to\":\"0x%04x\",\"id\":%d,\"count\":%d,\"err\":%d",
                addr, id, count, err);
            jsonl_serial_send_event("mesh_gpio_blink", data);
        } else {
            jsonl_serial_send_error("missing addr or id", "mesh_gpio_blink");
        }
    }
#endif /* CONFIG_BT_MESH */
    else if (strstr(line, "\"cmd\":\"get_mode\"")) {
        /* Return current mode and list available modes */
        device_mode_t mode = device_mode_get();
        const device_mode_info_t *info = device_mode_get_info(mode);
        char data[256];
        /* Offer only the modes this build can enter: set_mode refuses mesh
         * in a build without it. */
        snprintf(data, sizeof(data),
#ifdef CONFIG_BT_MESH
            "\"mode\":\"%s\",\"description\":\"%s\",\"modes\":[\"hid\",\"mesh\",\"tunnel\",\"rc\"]",
#else
            "\"mode\":\"%s\",\"description\":\"%s\",\"modes\":[\"hid\",\"tunnel\",\"rc\"]",
#endif
            info ? info->name : "unknown",
            info ? info->description : "");
        jsonl_serial_send_event("get_mode", data);
    }
    else if (strstr(line, "\"cmd\":\"set_mode\"")) {
        /* {"cmd":"set_mode","mode":"tunnel"} */
        const char *mode_str = strstr(line, "\"mode\":\"");
        if (mode_str) {
            mode_str += 8;
            char mode_name[16];
            int i = 0;
            while (mode_str[i] && mode_str[i] != '"' && i < 15) {
                mode_name[i] = mode_str[i];
                i++;
            }
            mode_name[i] = '\0';
            device_mode_t new_mode = device_mode_from_name(mode_name);
            int err = device_mode_set(new_mode);
            const device_mode_info_t *info = device_mode_get_info(new_mode);
            char data[192];
            snprintf(data, sizeof(data),
                "\"mode\":\"%s\",\"description\":\"%s\",\"err\":%d,\"reboot_required\":%s",
                info ? info->name : mode_name,
                info ? info->description : "",
                err,
                err == 0 ? "true" : "false");
            jsonl_serial_send_event("set_mode", data);
        } else {
            jsonl_serial_send_error("missing mode", "set_mode");
        }
    }
    else if (strstr(line, "\"cmd\":\"help\"")) {
#ifdef CONFIG_BT_MESH
        jsonl_serial_send_event("help", "\"cmds\":[\"ping\",\"status\",\"mesh_status\",\"mesh_discover\",\"mesh_ping\",\"mesh_text\",\"mesh_auth\",\"key_exchange\",\"set_encryption\",\"encryption_status\",\"text_enc\",\"hid_type\",\"hid_type_enc\",\"hid_click\",\"hid_click_enc\",\"hid_move\",\"hid_key\",\"hid_key_enc\",\"hid_media\",\"gpio_status\",\"gpio_led\",\"gpio_toggle\",\"gpio_btn\",\"gpio_blink\",\"rc_status\",\"rc_set\",\"rc_center\",\"rc_disable\",\"mesh_gpio_led\",\"mesh_gpio_toggle\",\"mesh_gpio_blink\",\"mesh_gpio_led_enc\",\"mesh_gpio_toggle_enc\",\"mesh_gpio_blink_enc\",\"peers\",\"peer_info\",\"clear_peers\",\"set_name\",\"get_name\",\"set_pin_required\",\"peer_auth_status\",\"get_mode\",\"set_mode\",\"mesh_reset\",\"help\"]");
#else
        jsonl_serial_send_event("help", "\"cmds\":[\"ping\",\"status\",\"gpio_status\",\"gpio_led\",\"gpio_toggle\",\"gpio_btn\",\"gpio_blink\",\"rc_status\",\"rc_set\",\"rc_center\",\"rc_disable\",\"get_mode\",\"set_mode\",\"help\"]");
#endif
    }
#ifndef CONFIG_BT_MESH
    else if (bench_only_command(line) != NULL) {
        jsonl_serial_send_error("mesh is not in this build", bench_only_command(line));
    }
#endif
    else {
        /* Unknown command - could be HID command, try to parse */
        /* For now, just acknowledge */
        jsonl_serial_send_event("ack", "\"received\":true");
    }
}

/**
 * Send raw data to serial
 */
static bool send_raw(const char *data, size_t len)
{
    if (!initialized || !enabled || !host_connected) {
        return false;
    }

    /* Put data in TX ring buffer */
    k_spinlock_key_t key = k_spin_lock(&tx_lock);
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    tx_drop_if_ended_locked();
#endif
    uint32_t written = ring_buf_put(&tx_ring_buf, (uint8_t *)data, len);
    k_spin_unlock(&tx_lock, key);
    if (written < len) {
        LOG_WRN("TX buffer overflow, dropped %zu bytes", len - written);
    }

    /* Enable TX interrupt to send */
    uart_irq_tx_enable(cdc_dev);

    return written == len;
}

/**
 * Send a message from BLE/phone to serial
 */
bool jsonl_serial_send_from_ble(const char *json_line, size_t len)
{
    if (!initialized || !enabled) {
        return false;
    }

    /* Add "from":"phone" wrapper if not present */
    char buf[JSONL_MAX_LINE_LEN];
    if (strstr(json_line, "\"from\":") == NULL) {
        /* Insert from field after opening brace */
        snprintf(buf, sizeof(buf), "{\"from\":\"phone\",%s\r\n", json_line + 1);
    } else {
        snprintf(buf, sizeof(buf), "%s\r\n", json_line);
    }

    return send_raw(buf, strlen(buf));
}

/**
 * Send an event to serial
 */
bool jsonl_serial_send_event(const char *event_type, const char *json_data)
{
    char buf[JSONL_MAX_LINE_LEN];
    int len;

    if (json_data && strlen(json_data) > 0) {
        len = snprintf(buf, sizeof(buf), "{\"event\":\"%s\",%s}\r\n",
                      event_type, json_data);
    } else {
        len = snprintf(buf, sizeof(buf), "{\"event\":\"%s\"}\r\n", event_type);
    }

    if (len < 0 || len >= sizeof(buf)) {
        LOG_ERR("Event message too long");
        return false;
    }

    if (strcmp(event_type, "sess") != 0) {
        LOG_DBG("TX: %s", buf); /* a session reply may hold its handle */
    }
    return send_raw(buf, len);
}

/**
 * Send an error to serial
 */
bool jsonl_serial_send_error(const char *error_msg, const char *cmd)
{
    char buf[JSONL_MAX_LINE_LEN];
    int len;

    if (cmd) {
        len = snprintf(buf, sizeof(buf),
            "{\"error\":\"%s\",\"cmd\":\"%s\"}\r\n", error_msg, cmd);
    } else {
        len = snprintf(buf, sizeof(buf), "{\"error\":\"%s\"}\r\n", error_msg);
    }

    if (len < 0 || len >= sizeof(buf)) {
        return false;
    }

    return send_raw(buf, len);
}

/**
 * Check if serial port is connected
 */
bool jsonl_serial_is_connected(void)
{
    return host_connected;
}

/**
 * Enable or disable the serial interface
 */
void jsonl_serial_set_enabled(bool enable)
{
    enabled = enable;
    LOG_INF("JSONL serial %s", enable ? "enabled" : "disabled");
}

/**
 * Check if serial interface is enabled
 */
bool jsonl_serial_is_enabled(void)
{
    return enabled;
}

#ifdef CONFIG_BT_MESH
/**
 * Send mesh event to serial (called from mesh callback)
 */
void jsonl_serial_send_mesh_event(uint16_t src_addr, const char *event_type,
                                   const char *extra_data)
{
    char data[192];
    if (extra_data && strlen(extra_data) > 0) {
        snprintf(data, sizeof(data), "\"addr\":\"0x%04x\",%s", src_addr, extra_data);
    } else {
        snprintf(data, sizeof(data), "\"addr\":\"0x%04x\"", src_addr);
    }
    jsonl_serial_send_event(event_type, data);
}
#endif /* CONFIG_BT_MESH */
