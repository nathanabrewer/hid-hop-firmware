/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP - Main Entry Point
 *
 * This firmware bridges BLE commands from an iOS app to USB HID
 * keyboard/mouse events on a connected PC.
 */

#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/sys/reboot.h>

/*
 * Debug boot LED blinks - helps identify which init stage crashes.
 * DISABLED by default (adds ~10+ seconds to boot time).
 * To enable: add CONFIG_DEBUG_BOOT_BLINKS=y to prj.conf
 */
#ifdef CONFIG_DEBUG_BOOT_BLINKS
#define P0_OUTSET    (*(volatile uint32_t *)0x50000508)
#define P0_OUTCLR    (*(volatile uint32_t *)0x5000050C)
#define P0_DIRSET    (*(volatile uint32_t *)0x50000518)
#define P0_PIN_CNF(n) (*(volatile uint32_t *)(0x50000700 + (n)*4))
#define DBG_LED1 6
#define DBG_LED2 8

static void dbg_delay(void) {
    for (volatile int i = 0; i < 800000; i++) { __asm__("nop"); }
}

static void dbg_blink(int count) {
    for (int j = 0; j < count; j++) {
        P0_OUTCLR = (1 << DBG_LED1) | (1 << DBG_LED2);
        dbg_delay();
        P0_OUTSET = (1 << DBG_LED1) | (1 << DBG_LED2);
        dbg_delay();
    }
    /* Pause between blink sets */
    dbg_delay(); dbg_delay();
}

static int dbg_pre_kernel_1(void) {
    P0_PIN_CNF(DBG_LED1) = 3;
    P0_PIN_CNF(DBG_LED2) = 3;
    P0_DIRSET = (1 << DBG_LED1) | (1 << DBG_LED2);
    dbg_blink(1);  /* 1 blink = PRE_KERNEL_1 */
    return 0;
}
SYS_INIT(dbg_pre_kernel_1, PRE_KERNEL_1, 0);

static int dbg_pre_kernel_2(void) {
    dbg_blink(2);  /* 2 blinks = PRE_KERNEL_2 */
    return 0;
}
SYS_INIT(dbg_pre_kernel_2, PRE_KERNEL_2, 99);

static int dbg_post_kernel(void) {
    dbg_blink(3);  /* 3 blinks = POST_KERNEL */
    return 0;
}
SYS_INIT(dbg_post_kernel, POST_KERNEL, 99);

static int dbg_application(void) {
    dbg_blink(4);  /* 4 blinks = APPLICATION */
    return 0;
}
SYS_INIT(dbg_application, APPLICATION, 99);
#endif /* CONFIG_DEBUG_BOOT_BLINKS */
#include <zephyr/logging/log.h>
#include <zephyr/usb/usb_device.h>
#include <zephyr/usb/usb_ch9.h>
#include <errno.h>
#include <dk_buttons_and_leds.h>

#include "ble_hid_service.h"
#include <stdio.h>
#include <zephyr/sys/byteorder.h>
#ifdef CONFIG_HIDHOP_FIDO2_LAB
#include "fido2_usb.h"
#include <zephyr/bluetooth/conn.h>
static void fido_log_appended(void);
static void fido_log_event(uint8_t what, uint32_t id);
static void phone_ctap_response(const uint8_t *resp, size_t len);
static void phone_press_wanted(void);
#endif
#include "hid_keyboard.h"
#include "hid_mouse.h"
#include "hid_consumer.h"
#include "protocol.h"
#include "security.h"
#include "config.h"
#include "gpio_control.h"
#include "jsonl_serial.h"
#include "mesh_hid.h"
#include "device_mode.h"
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
#include "status_light.h"
#endif
#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
#include "atecc608.h"
#include "se_service.h"
#endif

#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
#include <zephyr/drivers/hwinfo.h>
#endif

LOG_MODULE_REGISTER(main, LOG_LEVEL_INF);

#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
/* Whether this start came from the reset pin, i.e. a person pressed the
 * board's reset button. The chip's reset-cause register accumulates causes
 * until cleared, so it is cleared here at every start: a cause seen at the
 * next start then happened after this one. */
static bool started_by_reset_pin(void)
{
    uint32_t cause = 0;
    if (hwinfo_get_reset_cause(&cause) != 0) {
        return false;
    }
    (void)hwinfo_clear_reset_cause();
    return (cause & RESET_PIN) != 0;
}
#endif

/* LED definitions */
#define STATUS_LED          DK_LED1  /* General status */
#define BLE_CONNECTED_LED   DK_LED2  /* BLE connection active */
#define USB_ACTIVE_LED      DK_LED3  /* USB HID active */
#define ERROR_LED           DK_LED4  /* Error indicator */

/* Status LED blink intervals */
#define STATUS_BLINK_IDLE_MS     1000
#define STATUS_BLINK_ACTIVE_MS   200

/* Forward declarations */
static void ble_command_handler(const uint8_t *data, size_t length);
static void button_handler(uint32_t button_state, uint32_t has_changed);
static void serial_to_ble_callback(const char *json_line, size_t len);
#ifdef CONFIG_BT_MESH
static void mesh_msg_handler(uint16_t src_addr, mesh_msg_type_t type,
                             const uint8_t *payload, size_t len);
#endif

/* Global state */
static bool usb_enabled = false;

/*
 * Start-up lights. Before the main loop the LEDs are plain outputs: a short
 * run of blinks after each stage shows how far start-up got, and a steady
 * error LED shows that it stopped. A plain output is full drive or nothing,
 * so on a board with the adjustable status light these are shown only when
 * the stored settings allow them (docs/STATUS-LIGHT.md): the blinks with
 * normal brightness and motion on, the error LED in every mode but dark.
 * Other boards have no such settings and always show them.
 */
static bool boot_blinks_wanted(void)
{
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    return status_light_boot_blinks();
#else
    return true;
#endif
}

/* The time each stage's blinks take is kept even when they are not shown,
 * so start-up runs to the same schedule whatever the light setting. */
static void boot_blink(int count)
{
    const bool lit = boot_blinks_wanted();

    for (int i = 0; i < count; i++) {
        if (lit) {
            dk_set_led_on(STATUS_LED);
        }
        k_sleep(K_MSEC(200));
        if (lit) {
            dk_set_led_off(STATUS_LED);
        }
        k_sleep(K_MSEC(200));
    }
}

static void boot_error_light(void)
{
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    if (!status_light_any_light()) {
        return;
    }
#endif
    dk_set_led_on(ERROR_LED);
}
static uint32_t uptime_seconds = 0;

/**
 * Get device uptime in seconds
 */
uint32_t get_uptime_seconds(void)
{
    return uptime_seconds;
}

/**
 * Check if USB is ready
 */
bool is_usb_ready(void)
{
    return usb_enabled;
}

/**
 * Initialize GPIO and LEDs
 * Note: Button init failure is non-fatal (dongle may not have buttons)
 */
static int init_gpio(void)
{
    int err;

    err = dk_leds_init();
    if (err) {
        LOG_ERR("Failed to initialize LEDs: %d", err);
        return err;
    }

    err = dk_buttons_init(button_handler);
    if (err) {
        /* Non-fatal - dongle may not have GPIO buttons */
        LOG_WRN("Button init failed: %d (continuing without buttons)", err);
    }

    /* Initial LED state - all off */
    dk_set_leds(0);

    return 0;
}

/*
 * The USB device release number (bcdDevice) this firmware reports. The SDK
 * fills in the Zephyr version; HID-HOP reports its own, so that a program on
 * the computer can tell from the USB descriptor alone, without opening the
 * device, which rules the firmware follows. The USB IDs are the same as
 * earlier firmware's until the product has its own.
 *   0x1001: lines relayed to the phone ({"to":"phone"}) go only to phones
 *           with an authenticated bond that subscribed (docs/PAIRING.md).
 * The number only goes up, and every higher release keeps every rule of the
 * lower ones; so a host program requires 0x1001 or higher, never exactly
 * 0x1001. A build that drops one of these rules must not report a release
 * at or above the one that introduced it. Raise it when a rule is added.
 * It identifies firmware behaviour; it is not authentication, since any USB
 * device can report any number.
 */
#define HIDHOP_USB_DEVICE_RELEASE 0x1001

/* The SDK's descriptors start with the device descriptor (linker section
 * .usb.descriptor, in RAM, filled in before usb_enable()). */
extern struct usb_desc_header __usb_descriptor_start[];

static int set_usb_device_release(void)
{
    struct usb_device_descriptor *dev =
        (struct usb_device_descriptor *)__usb_descriptor_start;
    if (dev->bLength != sizeof(*dev) || dev->bDescriptorType != USB_DESC_DEVICE) {
        LOG_ERR("USB device descriptor not where expected");
        return -EINVAL;
    }
    dev->bcdDevice = sys_cpu_to_le16(HIDHOP_USB_DEVICE_RELEASE);
    return 0;
}

/**
 * Initialize USB HID subsystem
 */
static int init_usb(void)
{
    int err;

    /* If the SDK's descriptor layout ever changes, fail here, where the
     * bench sees it, rather than enumerate with the wrong release number. */
    err = set_usb_device_release();
    if (err) {
        return err;
    }

    /* Initialize keyboard HID device */
    if (!hid_keyboard_init()) {
        LOG_ERR("Failed to initialize HID keyboard");
        return -1;
    }

    /* Initialize mouse HID device */
    if (!hid_mouse_init()) {
        LOG_ERR("Failed to initialize HID mouse");
        return -1;
    }

    /* Initialize consumer control HID device (media keys) */
    if (!hid_consumer_init()) {
        LOG_ERR("Failed to initialize HID consumer control");
        return -1;
    }

    /* Enable all interfaces in one composite USB device. */
#ifdef CONFIG_HIDHOP_FIDO2_LAB
    fido2_usb_set_log_listener(fido_log_appended);
    fido2_usb_set_log_event_listener(fido_log_event);
    fido2_usb_set_phone_listener(phone_ctap_response);
    fido2_usb_set_phone_press_listener(phone_press_wanted);
    err = fido2_usb_init();
    if (err) { return err; }
    err = usb_enable(fido2_usb_status);
#else
    err = usb_enable(NULL);
#endif
    if (err) {
        LOG_ERR("Failed to enable USB: %d", err);
        return err;
    }

    /* Wait for USB to be ready */
    k_sleep(K_MSEC(1000));

    usb_enabled = true;
    /* On a board whose LEDs are the status light this is the white LED at
     * full drive, so it follows the same rule as the start-up blinks. */
    if (boot_blinks_wanted()) {
        dk_set_led_on(USB_ACTIVE_LED);
    }
    LOG_INF("USB HID initialized");

    return 0;
}

/**
 * Handle button presses
 * Button 1: Manual pairing mode / disconnect
 * Button 2: Reserved for future use
 */
#define PAIRING_HOLD_MS 2000
/* A much longer hold deletes every bond (a lost phone, a full bond table).
 * Released between the two, the hold opens the pairing window. */
#define FORGET_PHONES_HOLD_MS 10000

/* Set once the button has been held FORGET_PHONES_HOLD_MS: the light changes
 * to say so (status_led_task), and letting go then forgets every phone.
 * What the light shows and what the release does come from this one flag,
 * so they cannot disagree. Set and cleared on the system work queue, where
 * the button handler also runs. */
static atomic_t forget_armed;

static void forget_arm_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    atomic_set(&forget_armed, 1);
    LOG_INF("Button held %d s: letting go now forgets every phone",
            FORGET_PHONES_HOLD_MS / 1000);
}
static K_WORK_DELAYABLE_DEFINE(forget_arm_work, forget_arm_fn);

static void button_handler(uint32_t button_state, uint32_t has_changed)
{
    static int64_t pressed_at;
    static bool counts_for_pairing;

    if (has_changed & DK_BTN1_MSK) {
        if (button_state & DK_BTN1_MSK) {
            pressed_at = k_uptime_get();
            counts_for_pairing = true;
#ifdef CONFIG_HIDHOP_FIDO2_LAB
            /* A press that answers a security-key prompt belongs to FIDO.
             * One made within 3 s after a key slot wait ended (approved,
             * cancelled, expired) was most likely meant for it: an erase's
             * 3 s hold must never open pairing instead. */
            if (fido2_usb_waiting_for_touch() || fido2_usb_slot_wait_recent()) {
                counts_for_pairing = false;
            }
#endif
            atomic_clear(&forget_armed);
            if (counts_for_pairing) {
                k_work_reschedule(&forget_arm_work, K_MSEC(FORGET_PHONES_HOLD_MS));
            }
        } else {
            k_work_cancel_delayable(&forget_arm_work);
            bool armed = atomic_clear(&forget_armed) != 0;

            if (counts_for_pairing) {
                int64_t held = k_uptime_get() - pressed_at;
                if (armed) {
                    /* Held past the signal: forget every phone. */
                    ble_hid_service_forget_all_phones();
                } else if (held >= PAIRING_HOLD_MS) {
                    /* Hold 2 s: allow one new phone to pair for 30 s. */
                    ble_hid_service_open_pairing_window();
                }
            }
        }
    }

    if (has_changed & DK_BTN2_MSK) {
        if (button_state & DK_BTN2_MSK) {
            LOG_INF("Button 2 pressed");
            /* Reserved for future use */
        }
    }
}

/**
 * Callback for routing serial messages to BLE phone
 */
static void serial_to_ble_callback(const char *json_line, size_t len)
{
    LOG_DBG("Serial->BLE: %zu bytes", len);
    ble_hid_service_send_jsonl(json_line, len);
}

#ifdef CONFIG_BT_MESH
/**
 * Handle incoming mesh messages and forward to serial
 */
static void mesh_msg_handler(uint16_t src_addr, mesh_msg_type_t type,
                             const uint8_t *payload, size_t len)
{
    LOG_INF("Mesh msg from 0x%04x, type=%d, len=%zu", src_addr, type, len);

    switch (type) {
    case MESH_MSG_DISCOVERY_RESP: {
        /* Discovery response - node announced itself */
        if (len >= sizeof(mesh_discovery_t)) {
            const mesh_discovery_t *disc = (const mesh_discovery_t *)payload;
            char extra[128];
            snprintf(extra, sizeof(extra),
                "\"name\":\"%.*s\",\"caps\":\"0x%02x\"",
                disc->name_len, disc->name, disc->capabilities);
            jsonl_serial_send_mesh_event(src_addr, "mesh_discovered", extra);
        }
        break;
    }
    case MESH_MSG_HID_CMD:
        /* HID command from another node - would execute locally */
        jsonl_serial_send_mesh_event(src_addr, "mesh_hid_cmd", NULL);
        break;

    case MESH_MSG_STATUS:
        jsonl_serial_send_mesh_event(src_addr, "mesh_status_rcvd", NULL);
        break;

    default:
        LOG_DBG("Unhandled mesh msg type: %d", type);
        break;
    }
}
#endif /* CONFIG_BT_MESH */

#ifdef CONFIG_HIDHOP_FIDO2_LAB
/* Push each new audit record to the phone holding the PIN-unlocked session so
 * it hears a sign-in as it happens instead of on its next sync. Without a
 * session nothing is pushed: data nobody asked for goes to the session's
 * connection or nowhere, and a locked phone reads the log after unlocking. */
static void fido_log_push_work_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    if (!ble_hid_service_is_connected()) {
        return;
    }
    uint8_t frame[2 + 8 + FIDO2_LOG_RECORD_LEN];
    uint32_t next_seq = 0; uint16_t boot = 0, count = 0;
    if (!fido2_usb_log_stats(&next_seq, &boot, &count)) {
        return; /* never counters from a log that has not been read */
    }
    frame[0] = CMD_FIDO_LOG_EVENT;
    sys_put_le16(count, &frame[2]);
    sys_put_le32(next_seq, &frame[4]);
    sys_put_le16(boot, &frame[8]);
    struct bt_conn *owner = security_session_conn_ref();
    if (owner == NULL) {
        return;
    }
    if (fido2_usb_log_latest(&frame[10])) {
        frame[1] = 8 + FIDO2_LOG_RECORD_LEN;
        ble_hid_service_notify_to_retry(owner, frame, 2 + 8 + FIDO2_LOG_RECORD_LEN);
    } else {
        frame[1] = 8;
        ble_hid_service_notify_to_retry(owner, frame, 2 + 8);
    }
    bt_conn_unref(owner);
}
static K_WORK_DEFINE(fido_log_push_work, fido_log_push_work_fn);

static void fido_log_appended(void)
{
    k_work_submit(&fido_log_push_work);
}

/* Until the log has been read at power-up (or for good, if it could not be),
 * a log read is answered with STATUS_ERR_NOT_READY: never an empty log,
 * which an app would take for an erased stick. */
static bool log_not_ready(uint8_t cmd, uint8_t *response)
{
    if (fido2_usb_log_ready()) { return false; }
    ble_hid_service_send_response(response,
                                  protocol_build_status(response, STATUS_ERR_NOT_READY, cmd));
    return true;
}

/* The new log format (docs/AUDIT-LOG-TOUCHLESS.md, section 4) goes only to
 * the connection that announced it (CMD_LOG_FORMAT), so an older app never
 * gets an op it does not know. */
static struct k_spinlock log_v2_lock;
static struct bt_conn *log_v2_conn;

static struct bt_conn *log_v2_conn_ref(void)
{
    k_spinlock_key_t key = k_spin_lock(&log_v2_lock);
    struct bt_conn *conn = log_v2_conn ? bt_conn_ref(log_v2_conn) : NULL;
    k_spin_unlock(&log_v2_lock, key);
    return conn;
}

static void log_v2_set(struct bt_conn *conn)
{
    struct bt_conn *ref = conn ? bt_conn_ref(conn) : NULL;
    k_spinlock_key_t key = k_spin_lock(&log_v2_lock);
    struct bt_conn *old = log_v2_conn;
    log_v2_conn = ref;
    k_spin_unlock(&log_v2_lock, key);
    if (old) { bt_conn_unref(old); }
}

static void log_v2_disconnected(struct bt_conn *conn, uint8_t reason)
{
    ARG_UNUSED(reason);
    k_spinlock_key_t key = k_spin_lock(&log_v2_lock);
    struct bt_conn *old = log_v2_conn == conn ? log_v2_conn : NULL;
    if (old) { log_v2_conn = NULL; }
    k_spin_unlock(&log_v2_lock, key);
    if (old) { bt_conn_unref(old); }
}
BT_CONN_CB_DEFINE(log_v2_conn_cb) = { .disconnected = log_v2_disconnected };

#define LOG_STATS_BODY 35
/* 0 while the log is not ready: nothing to send. */
static size_t build_log_stats(uint8_t *frame)
{
    struct fido2_log_stats st;
    if (!fido2_usb_log_stats_full(&st)) { return 0; }
    frame[0] = CMD_LOG_STATS;
    frame[1] = LOG_STATS_BODY;
    uint8_t *b = &frame[2];
    b[0] = 2; /* format */
    sys_put_le16(st.count, &b[1]);
    sys_put_le32(st.next_seq, &b[3]);
    sys_put_le16(st.boot, &b[7]);
    sys_put_le32(st.update, &b[9]);
    sys_put_le32(st.requests_total, &b[13]);
    sys_put_le32(st.silent_total, &b[17]);
    sys_put_le32(st.bursts_total, &b[21]);
    b[25] = st.open_burst;
    b[26] = st.epochs;
    memcpy(&b[27], st.log_id, sizeof(st.log_id));
    return 2 + LOG_STATS_BODY;
}

/* Writes the phone may want, queued by the FIDO worker (which holds the
 * log's lock then, so it only copies) and sent from the work queue. If the
 * queue overflows, the stats go out instead: their counters tell the app
 * to re-read. */
struct log_event { uint32_t id; uint8_t what; };
K_MSGQ_DEFINE(log_events, sizeof(struct log_event), 16, 4);
static atomic_t log_events_lost;

static void log_v2_push_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    struct bt_conn *conn = log_v2_conn_ref();
    if (!conn) {
        k_msgq_purge(&log_events);
        atomic_clear(&log_events_lost);
        return;
    }
    /* A record names a site: only to the connection holding the session. */
    struct bt_conn *owner = security_session_conn_ref();
    bool records = owner == conn;
    if (owner) { bt_conn_unref(owner); }
    struct log_event ev;
    while (k_msgq_get(&log_events, &ev, K_NO_WAIT) == 0) {
        if (ev.what == FIDO2_LOG_EV_RECORD) {
            uint8_t frame[2 + FIDO2_LOG_RECORD_MAX];
            size_t len = 0;
            if (records && fido2_usb_log_read_seq(ev.id, &frame[2], &len)) {
                frame[0] = CMD_LOG_RECORD_PUSH;
                frame[1] = (uint8_t)len;
                ble_hid_service_notify_to_retry(conn, frame, 2 + len);
            }
        } else {
            uint8_t frame[4] = { CMD_LOG_BURST_PUSH, 2, ev.what, (uint8_t)ev.id };
            ble_hid_service_notify_to_retry(conn, frame, sizeof(frame));
        }
    }
    /* The stats name no site, but they say when something was signed: like
     * the records, only to the session's connection. */
    if (atomic_clear(&log_events_lost) && records) {
        uint8_t frame[2 + LOG_STATS_BODY];
        size_t len = build_log_stats(frame);
        if (len) { ble_hid_service_notify_to_retry(conn, frame, len); }
    }
    bt_conn_unref(conn);
}
static K_WORK_DEFINE(log_v2_push_work, log_v2_push_fn);

static void fido_log_event(uint8_t what, uint32_t id)
{
    struct log_event ev = { .id = id, .what = what };
    if (k_msgq_put(&log_events, &ev, K_NO_WAIT)) { atomic_set(&log_events_lost, 1); }
    k_work_submit(&log_v2_push_work);
}

/* CTAP PIN management from the phone. Requests and responses exceed one BLE
 * packet (a changePIN request is ~230 bytes), so both directions are split
 * into fragments of [offset u16][total u16][bytes]. Fragments must arrive in
 * order; a fragment at offset 0 starts over. */
#define CTAP_FRAG_DATA 56 /* 2-byte frame header + 4 + 56 = 62, the notify limit at MTU 65 */
static uint8_t ctap_rx[FIDO2_PHONE_MAX_REQUEST];
static size_t ctap_rx_len;
static uint8_t ctap_tx[FIDO2_PHONE_MAX_RESPONSE];
static size_t ctap_tx_len;
static struct bt_conn *ctap_conn; /* requester of the request in flight */

static void phone_ctap_send_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    uint8_t frame[2 + 4 + CTAP_FRAG_DATA];
    for (size_t off = 0; off < ctap_tx_len; off += CTAP_FRAG_DATA) {
        size_t n = MIN(CTAP_FRAG_DATA, ctap_tx_len - off);
        frame[0] = CMD_CTAP_RESP;
        frame[1] = (uint8_t)(4 + n);
        sys_put_le16((uint16_t)off, &frame[2]);
        sys_put_le16((uint16_t)ctap_tx_len, &frame[4]);
        memcpy(&frame[6], &ctap_tx[off], n);
        if (!ble_hid_service_notify_to_retry(ctap_conn, frame, 6 + n)) { break; }
    }
    memset(ctap_tx, 0, sizeof(ctap_tx));
    if (ctap_conn) { bt_conn_unref(ctap_conn); ctap_conn = NULL; }
    fido2_usb_phone_done();
}
static K_WORK_DEFINE(phone_ctap_send_work, phone_ctap_send_fn);

static void phone_ctap_response(const uint8_t *resp, size_t len)
{
    ctap_tx_len = MIN(len, sizeof(ctap_tx));
    memcpy(ctap_tx, resp, ctap_tx_len);
    k_work_submit(&phone_ctap_send_work);
}

/* The phone's request now waits for a press on the stick: its connection is
 * told so, and the app asks for a press only then. It never has to guess
 * from a delay, which on firmware without the wait could prompt a press
 * while a computer's request waits for one. Sent on the same work queue as
 * the final answer, so it always comes first; the request stays open. */
static void phone_press_fn(struct k_work *work)
{
    ARG_UNUSED(work);
    if (!ctap_conn) { return; }
    uint8_t frame[4];
    size_t len = protocol_build_status(frame, STATUS_PRESS_NEEDED, CMD_CTAP_FRAG);
    (void)ble_hid_service_notify_to_retry(ctap_conn, frame, len);
}
static K_WORK_DEFINE(phone_press_work, phone_press_fn);

static void phone_press_wanted(void)
{
    k_work_submit(&phone_press_work);
}

/* Phone verification (Face ID instead of the PIN) is not built. As first
 * built, the stick took the phone's word that verification passed, so anyone
 * holding the stick who knew the Bluetooth access PIN could pair a phone and
 * stand in for the security-key PIN. CMD_UV_SET and CMD_UV_RESULT are
 * therefore unknown commands, no connection is ever offered verification,
 * and GetInfo never reports "uv". It returns only as a design in which the
 * stick checks a signature made by a key the phone holds behind Face ID,
 * enrolled with the security-key PIN and a press (docs/FIDO2.md). */

/* Returns a status for the fragment: OK while collecting or once handed over. */
static status_code_t phone_ctap_fragment(const uint8_t *payload, size_t len)
{
    if (len < 4) { return STATUS_ERR_INVALID_LEN; }
    uint16_t off = sys_get_le16(payload);
    uint16_t total = sys_get_le16(payload + 2);
    size_t n = len - 4;
    if (off == 0) { ctap_rx_len = 0; }
    if (total == 0 || total > sizeof(ctap_rx) || off != ctap_rx_len || off + n > total) {
        ctap_rx_len = 0;
        return STATUS_ERR_INVALID_DATA;
    }
    memcpy(&ctap_rx[off], payload + 4, n);
    ctap_rx_len += n;
    if (ctap_rx_len < total) { return STATUS_OK; }
    /* Remember who asked before handing over: the reply goes back to them.
     * The slot admits one request at a time, so ctap_conn is free here. */
    struct bt_conn *requester = ble_hid_service_command_conn();
    bool queued = false;
    if (requester && !ctap_conn) {
        ctap_conn = bt_conn_ref(requester);
        queued = fido2_usb_phone_request(ctap_rx, total);
        if (!queued) { bt_conn_unref(ctap_conn); ctap_conn = NULL; }
    }
    memset(ctap_rx, 0, sizeof(ctap_rx));
    ctap_rx_len = 0;
    return queued ? STATUS_OK : STATUS_ERR_USB_BUSY;
}
#endif

/**
 * Handle incoming BLE commands
 */
static void ble_command_handler(const uint8_t *data, size_t length)
{
    uint8_t response[64];
    size_t response_len;
    status_code_t status;

    LOG_HEXDUMP_DBG(data, length, "Received command");

    /* Validate minimum command size */
    if (length < sizeof(cmd_header_t)) {
        LOG_WRN("Command too short: %zu bytes", length);
        response_len = protocol_build_status(response, STATUS_ERR_INVALID_LEN, 0);
        ble_hid_service_send_response(response, response_len);
        return;
    }

    const cmd_header_t *header = (const cmd_header_t *)data;
    const uint8_t *payload = data + sizeof(cmd_header_t);

    /* Authorize before any command runs, including the special cases below
     * (reboot, GPIO/RC/mode reads) that do not reach protocol_process_command. */
    if (security_requires_auth(header->type)) {
        response_len = protocol_build_status(response, STATUS_ERR_AUTH_REQUIRED, header->type);
        ble_hid_service_send_response(response, response_len);
        return;
    }

    /* Handle commands that need special responses */
    switch (header->type) {
    case CMD_PING:
        /* Send pong response */
        if (length >= sizeof(cmd_header_t) + sizeof(cmd_ping_t)) {
            response_len = protocol_build_pong(response, (const cmd_ping_t *)payload);
            ble_hid_service_send_response(response, response_len);
        }
        return;

    case CMD_GET_INFO:
        /* Send info response */
        response_len = protocol_build_info(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_VERIFY_PIN:
        /* Handle PIN verification */
        /* The log never says how long the message or the PIN is: either
         * would tell anyone who can read it the length of the PIN. */
        LOG_INF(">>> VERIFY_PIN received");
        if (length >= sizeof(cmd_header_t) + 1) {
            const cmd_verify_pin_t *pin_cmd = (const cmd_verify_pin_t *)payload;
            uint8_t attempts_left = 0;
            bool success = config_verify_pin((const char *)pin_cmd->pin, pin_cmd->length, &attempts_left);
            LOG_INF("    PIN verify result: success=%d, attempts_left=%u", success, attempts_left);
            if (success) {
                /* Start authenticated session on successful PIN */
                security_start_session();
                LOG_INF("PIN verified - session started");
            }
            response_len = protocol_build_pin_result(response, success, attempts_left);
            LOG_INF("    Sending PIN result: %zu bytes", response_len);
            bool sent = ble_hid_service_send_response(response, response_len);
            LOG_INF("    Response sent: %d", sent);
        } else {
            LOG_WRN("    VERIFY_PIN too short!");
        }
        return;

    case CMD_GET_NAME:
        /* Send name response */
        response_len = protocol_build_name_response(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_GPIO_GET_LED:
    case CMD_GPIO_GET_RELAY:
    case CMD_GPIO_READ_DIN:
    case CMD_GPIO_READ_AIN:
    case CMD_GPIO_GET_ALL:
        /* Send GPIO state response */
        response_len = protocol_build_gpio_state(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_GET_KBD_LEDS:
        /* Send keyboard LED state (NumLock, CapsLock, etc.) */
        response_len = protocol_build_kbd_leds_state(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_RC_GET:
        /* Send single RC channel state */
        if (length >= sizeof(cmd_header_t) + sizeof(cmd_rc_get_t)) {
            const cmd_rc_get_t *rc_cmd = (const cmd_rc_get_t *)payload;
            response_len = protocol_build_rc_state(response, rc_cmd->channel);
            ble_hid_service_send_response(response, response_len);
        }
        return;

    case CMD_RC_GET_ALL:
        /* Send all RC channel states */
        response_len = protocol_build_rc_state_all(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_RC_GET_MOUSE_RC:
        /* Send mouse-to-RC routing state */
        response_len = protocol_build_mouse_rc_state(response);
        ble_hid_service_send_response(response, response_len);
        return;

    case CMD_GET_MODE:
        /* Send current device mode */
        response_len = protocol_build_mode_state(response);
        ble_hid_service_send_response(response, response_len);
        return;

#ifdef CONFIG_HIDHOP_FIDO2_LAB
    case CMD_FIDO_LOG_INFO: {
        /* Ring stats for the phone's log sync. Session-gated like other reads
         * (the auth check ran above); must stay gated once BLE is hardened. */
        uint32_t next_seq = 0; uint16_t boot = 0, count = 0;
        if (!fido2_usb_log_stats(&next_seq, &boot, &count)) {
            (void)log_not_ready(CMD_FIDO_LOG_INFO, response);
            return;
        }
        response[0] = CMD_FIDO_LOG_INFO_RESP;
        response[1] = 8;
        sys_put_le16(count, &response[2]);
        sys_put_le32(next_seq, &response[4]);
        sys_put_le16(boot, &response[8]);
        ble_hid_service_send_response(response, 10);
        return;
    }
    case CMD_FIDO_LOG_GET: {
        /* One record by ring index (oldest = 0). Empty body if out of range. */
        uint16_t index = 0;
        if (length >= sizeof(cmd_header_t) + 2) {
            index = sys_get_le16(payload);
        }
        /* 60 bytes (47 if older firmware wrote it): today's app reads the
         * first 47 of a record up to 64 bytes long. */
        uint8_t rec[FIDO2_LOG_RECORD_MAX];
        size_t len = 0;
        if (log_not_ready(CMD_FIDO_LOG_GET, response)) { return; }
        response[0] = CMD_FIDO_LOG_RECORD;
        if (fido2_usb_log_read(index, rec, &len)) {
            response[1] = (uint8_t)len;
            memcpy(&response[2], rec, len);
            ble_hid_service_send_response(response, 2 + len);
        } else {
            response[1] = 0;
            ble_hid_service_send_response(response, 2);
        }
        return;
    }
    case CMD_TIME_SYNC: {
        /* Phone clock -> anchor for this power session. Session-gated: only a
         * PIN-unlocked phone may set the time the log is dated by. */
        uint32_t unix_s = 0; uint16_t unix_ms = 0;
        if (length >= sizeof(cmd_header_t) + 6) {
            unix_s = sys_get_le32(payload);
            unix_ms = sys_get_le16(payload + 4);
        }
        uint16_t boot = 0; uint32_t uptime = 0; uint8_t anchors = 0;
        if (!fido2_usb_time_sync(unix_s, unix_ms, &boot, &uptime, &anchors)) {
            (void)log_not_ready(CMD_TIME_SYNC, response);
            return;
        }
        response[0] = CMD_TIME_STATE;
        response[1] = 7;
        sys_put_le16(boot, &response[2]);
        sys_put_le32(uptime, &response[4]);
        response[8] = anchors;
        ble_hid_service_send_response(response, 9);
        security_refresh_session();
        return;
    }
    case CMD_CTAP_FRAG: {
        /* Session-gated (checked above): only a PIN-unlocked phone may ask. */
        status = phone_ctap_fragment(payload, length - sizeof(cmd_header_t));
        security_refresh_session();
        if (status != STATUS_OK) {
            response_len = protocol_build_status(response, status, CMD_CTAP_FRAG);
            ble_hid_service_send_response(response, response_len);
        }
        return;
    }
    case CMD_TIME_ANCHOR_GET: {
        uint8_t index = length >= sizeof(cmd_header_t) + 1 ? payload[0] : 0;
        if (log_not_ready(CMD_TIME_ANCHOR_GET, response)) { return; }
        response[0] = CMD_TIME_ANCHOR;
        if (fido2_usb_time_anchor(index, &response[2])) {
            response[1] = FIDO2_TIME_ANCHOR_LEN;
            ble_hid_service_send_response(response, 2 + FIDO2_TIME_ANCHOR_LEN);
        } else {
            response[1] = 0;
            ble_hid_service_send_response(response, 2);
        }
        return;
    }
    case CMD_LOG_FORMAT:
        /* Session-gated (not exempt). Format 2 is the only one this
         * firmware speaks; any other request leaves the connection on
         * today's ops. The answer says which format the stick speaks.
         * While the log is not ready the app asks again. */
        if (log_not_ready(CMD_LOG_FORMAT, response)) { return; }
        if (length >= sizeof(cmd_header_t) + 1 && payload[0] == 2) {
            log_v2_set(ble_hid_service_command_conn());
        }
        response_len = build_log_stats(response);
        if (response_len) {
            ble_hid_service_send_response(response, response_len);
        } else {
            (void)log_not_ready(CMD_LOG_FORMAT, response);
        }
        return;
    case CMD_LOG_STATS_GET:
        response_len = build_log_stats(response);
        if (response_len) {
            ble_hid_service_send_response(response, response_len);
        } else {
            (void)log_not_ready(CMD_LOG_STATS_GET, response);
        }
        return;
    case CMD_LOG_UPDATED_GET: {
        uint32_t since = 0, from = 0;
        if (length >= sizeof(cmd_header_t) + 8) {
            since = sys_get_le32(payload);
            from = sys_get_le32(payload + 4);
        }
        uint32_t seqs[13];
        uint32_t next = UINT32_MAX;
        if (log_not_ready(CMD_LOG_UPDATED_GET, response)) { return; }
        unsigned n = fido2_usb_log_updated_since(since, from, seqs, ARRAY_SIZE(seqs), &next);
        response[0] = CMD_LOG_UPDATED;
        response[1] = (uint8_t)(5 + 4 * n);
        sys_put_le32(next, &response[2]);
        response[6] = (uint8_t)n;
        for (unsigned i = 0; i < n; i++) { sys_put_le32(seqs[i], &response[7 + 4 * i]); }
        ble_hid_service_send_response(response, 7 + 4 * n);
        return;
    }
    case CMD_LOG_BURST_GET: {
        uint8_t index = 0xff, part = 0;
        if (length >= sizeof(cmd_header_t) + 2) {
            index = payload[0];
            part = payload[1];
        }
        uint8_t burst[FIDO2_LOG_BURST_LEN];
        if (log_not_ready(CMD_LOG_BURST_GET, response)) { return; }
        response[0] = CMD_LOG_BURST;
        response[2] = index;
        response[3] = part;
        if (part < 2 && fido2_usb_log_burst_read(index, burst)) {
            response[1] = 2 + FIDO2_LOG_BURST_LEN / 2;
            memcpy(&response[4], &burst[part * (FIDO2_LOG_BURST_LEN / 2)], FIDO2_LOG_BURST_LEN / 2);
            ble_hid_service_send_response(response, 4 + FIDO2_LOG_BURST_LEN / 2);
        } else {
            response[1] = 2;
            ble_hid_service_send_response(response, 4);
        }
        return;
    }
    case CMD_LOG_SITES_GET: {
        uint8_t index = 0xff, entry = 0;
        if (length >= sizeof(cmd_header_t) + 2) {
            index = payload[0];
            entry = payload[1];
        }
        uint8_t entries = 0;
        if (log_not_ready(CMD_LOG_SITES_GET, response)) { return; }
        response[0] = CMD_LOG_SITE;
        response[2] = index;
        response[4] = entry;
        if (fido2_usb_log_site_read(index, entry, &response[5], &entries)) {
            response[1] = 3 + FIDO2_LOG_SITE_LEN;
            response[3] = entries;
            ble_hid_service_send_response(response, 5 + FIDO2_LOG_SITE_LEN);
        } else {
            response[1] = 3;
            response[3] = entries;
            ble_hid_service_send_response(response, 5);
        }
        return;
    }
#endif

#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
    case CMD_SE_INFO:
    case CMD_SE_CHALLENGE:
    case CMD_SE_PUBKEY:
        /* Session-gated: the auth check above has run, and these types are
         * not on the exempt list. Reading the element takes about 0.1 s of
         * bus time, so the answer comes later from the secure element
         * service's own thread, to this connection; only refusals are sent
         * from here. On boards without the element these cases do not exist
         * and the types take the unknown-command path below, which is how a
         * phone learns there is no secure element. */
        se_service_handle_command(data, length);
        return;
#endif

#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    case CMD_LIGHT_GET:
    case CMD_LIGHT_SET:
        /* Session-gated: the auth check above has run, and these types are
         * not on the exempt list, so only the phone that verified the PIN
         * can read or change how the stick looks. The answer is always a
         * CMD_LIGHT_STATE frame carrying the settings in force afterwards,
         * including when the request was refused. On boards without the
         * adjustable light these cases do not exist and the types take the
         * unknown-command path below, which is how a phone learns to hide
         * its controls. */
        response_len = status_light_handle_command(data, length, response);
        ble_hid_service_send_response(response, response_len);
        security_refresh_session();
        return;
#endif

    case CMD_REBOOT:
#ifdef CONFIG_HIDHOP_FIDO2_LAB
        /* The key slot limit and its count live in RAM only. A restart the
         * session can order would clear both and let the same phone start
         * over, so it is refused (the protocol's busy answer) while either
         * holds anything; removing power still clears them. */
        if (fido2_usb_slot_counts_held()) {
            response_len = protocol_build_status(response, STATUS_ERR_USB_BUSY, CMD_REBOOT);
            ble_hid_service_send_response(response, response_len);
            return;
        }
#endif
        /* Send OK status before rebooting */
        response_len = protocol_build_status(response, STATUS_OK, CMD_REBOOT);
        ble_hid_service_send_response(response, response_len);
        k_msleep(100);  /* Let response send */
#ifdef CONFIG_HIDHOP_FIDO2_LAB
        fido2_usb_log_flush(); /* what the sign-in log holds only in RAM */
#endif
        sys_reboot(SYS_REBOOT_COLD);
        return;

    default:
        break;
    }

    /* Process the command */
    status = protocol_process_command(data, length);

    /* Build and send response */
    response_len = protocol_build_status(response, status, data[0]);
    ble_hid_service_send_response(response, response_len);

    /* Refresh session on successful command */
    if (status == STATUS_OK) {
        security_refresh_session();
    }
}

/**
 * Status LED update task
 */
static void status_led_task(void)
{
#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    /* Boards with the dimmable two-colour light show one steady appearance
     * per state; the blinking single-LED scheme below is for the others. */
    struct status_light_inputs in = {
        .forget_armed = atomic_get(&forget_armed) != 0,
        .pairing_open = ble_hid_service_pairing_window_open(),
        .phone_connected = ble_hid_service_is_connected(),
        .phone_unlocked = security_session_live(),
#ifdef CONFIG_HIDHOP_FIDO2_LAB
        .touch_wanted = fido2_usb_touch_for_host(),
        .phone_touch_wanted = fido2_usb_touch_for_phone(),
        .erase_touch_wanted = fido2_usb_touch_for_erase(),
#endif
    };

    status_light_update(&in);
    return;
#endif
    static bool led_state = false;
    static int64_t last_toggle = 0;
    int64_t now = k_uptime_get();
    int blink_interval;

    /* Held long enough to forget every phone: the LED, which otherwise
     * always blinks, stays on until the button is let go. Checked first,
     * as the status light shows it before any wait: the warning that
     * letting go forgets every phone must not be hidden by a wait that
     * began while the button was already held. */
    if (atomic_get(&forget_armed) != 0) {
        dk_set_led_on(STATUS_LED);
        led_state = true;
        last_toggle = now;
        return;
    }

#ifdef CONFIG_HIDHOP_FIDO2_LAB
    /* Only the phone's own request waits for a press (a PIN set or change,
     * a key slot change; an erase shows the same here), so a press goes to
     * the phone: two short blinks and a pause, a rhythm no other state uses
     * (docs/STATUS-LIGHT.md). */
    if (fido2_usb_touch_for_phone()) {
        int64_t phase = now % 1000;
        if (phase < 150 || (phase >= 300 && phase < 450)) {
            dk_set_led_on(STATUS_LED);
        } else {
            dk_set_led_off(STATUS_LED);
        }
        return;
    }
#endif

    /* Determine blink rate based on state */
    if (ble_hid_service_pairing_window_open()) {
        blink_interval = 60;  /* fast flicker: ready to pair */
    } else if (ble_hid_service_is_connected() && security_session_live()) {
        blink_interval = STATUS_BLINK_ACTIVE_MS;
    } else {
        blink_interval = STATUS_BLINK_IDLE_MS;
    }

    if (now - last_toggle >= blink_interval) {
        led_state = !led_state;
        if (led_state) {
            dk_set_led_on(STATUS_LED);
        } else {
            dk_set_led_off(STATUS_LED);
        }
        last_toggle = now;
    }
}

/**
 * Main application entry point
 */
int main(void)
{
    int err;
#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
    const bool reset_pin_start = started_by_reset_pin();
#endif

#ifdef CONFIG_DEBUG_BOOT_BLINKS
    /* Debug: 5 blinks = reached main() */
    dbg_blink(5);
#endif

    LOG_INF("=== HID-HOP starting ===");
    LOG_INF("Protocol version: %d.%d", PROTOCOL_VERSION_MAJOR, PROTOCOL_VERSION_MINOR);

    /* Initialize GPIO/LEDs first */
    LOG_INF("Step 1: init_gpio...");
    err = init_gpio();
    if (err) {
        LOG_ERR("GPIO init failed");
        /* Can't use dk_set_led_on if init failed */
        return err;
    }
    LOG_INF("Step 1: init_gpio DONE");

#ifndef CONFIG_HIDHOP_STATUS_LIGHT
    /* Flash LED 1x = passed GPIO init */
    boot_blink(1);
#endif

    /* Initialize configuration storage */
    LOG_INF("Step 2: config_init...");
    if (!config_init()) {
        LOG_ERR("Config init failed");
        /* The light settings are part of what failed to load, so the
         * defaults apply and the error is shown. */
        boot_error_light();
        return -1;
    }
    LOG_INF("Step 2: config_init DONE");

#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    /* The light settings live in the configuration record, so nothing can
     * be known about them before this point. The blink for "passed GPIO
     * init" is therefore held back until now, when it can respect them; it
     * is followed at once by the two for this stage, so the sequence seen is
     * the same. What is lost is the single blink of a board that stops
     * inside config_init: that board now shows nothing. */
    status_light_load_settings();
    boot_blink(1);
#endif

    /* Initialize device mode system (loads saved mode from settings) */
    device_mode_init();
    device_mode_t mode = device_mode_get();
    const device_mode_info_t *mode_info = device_mode_get_info(mode);
    LOG_INF("=== Device Mode: %s ===", mode_info->description);

    /* Flash LED 2x = passed config init */
    boot_blink(2);

    /* Initialize security module (needed for all modes with BLE) */
    LOG_INF("Step 3: security_init...");
    if (!security_init()) {
        LOG_ERR("Security init failed");
        boot_error_light();
        return -1;
    }
    LOG_INF("Step 3: security_init DONE");

    /* Flash LED 3x = passed security init */
    boot_blink(3);

    /* Initialize GPIO control module (for modes with GPIO or RC PWM) */
    if (device_mode_has_feature(MODE_FEAT_GPIO) || device_mode_has_feature(MODE_FEAT_RC_PWM)) {
        LOG_INF("Step 3b: gpio_control_init...");
        if (!gpio_control_init()) {
            LOG_WRN("GPIO control init failed - continuing without GPIO");
        } else {
            LOG_INF("Step 3b: gpio_control_init DONE");
        }
    }

    /* Initialize USB HID devices (only for modes that support USB HID) */
    if (device_mode_has_feature(MODE_FEAT_USB_HID)) {
        LOG_INF("Step 4: init_usb (HID)...");
        err = init_usb();
        if (err) {
            LOG_ERR("USB init failed");
            boot_error_light();
            return err;
        }
        LOG_INF("Step 4: init_usb DONE");
    } else if (device_mode_has_feature(MODE_FEAT_USB_CDC)) {
        /* USB CDC only (no HID) - still need to enable USB */
        LOG_INF("Step 4: init_usb (CDC only)...");
        /* Hosts read the release number to know which rules this firmware
         * keeps; it is the same in every mode. */
        err = set_usb_device_release();
        if (err) {
            LOG_ERR("USB release number not set: %d", err);
            boot_error_light();
            return err;
        }
        err = usb_enable(NULL);
        if (err) {
            LOG_ERR("Failed to enable USB: %d", err);
            return err;
        }
        k_sleep(K_MSEC(500));
        usb_enabled = true;
        LOG_INF("Step 4: USB CDC enabled");
    } else {
        LOG_INF("Step 4: Skipping USB init (not needed for mode)");
    }

    /* Flash LED 4x = passed USB init */
    boot_blink(4);

    /* Initialize JSONL serial interface (only for modes with JSONL CLI) */
    if (device_mode_has_feature(MODE_FEAT_JSONL_CLI)) {
        LOG_INF("Step 5: jsonl_serial_init...");
        err = jsonl_serial_init();
        if (err) {
            LOG_WRN("JSONL serial init failed: %d (continuing without serial)", err);
        } else {
            /* Set callback for routing serial->BLE messages */
            jsonl_serial_set_ble_callback(serial_to_ble_callback);
            LOG_INF("Step 5: jsonl_serial_init DONE");
        }
    } else {
        LOG_INF("Step 5: Skipping JSONL serial (not needed for mode)");
    }

    /* The provisioning image is a bench tool for one job, used over the USB
     * console. It does not start Bluetooth or the mesh: nothing should be
     * able to connect to a device whose purpose is to lock a chip, and no
     * radio activity is wanted around those bus exchanges. The saved device
     * mode is loaded as part of Bluetooth start-up, so this image always
     * runs in the default mode, which has the console. */
    const bool radio_wanted = !IS_ENABLED(CONFIG_HIDHOP_SE_PROVISION);

    if (!radio_wanted) {
        LOG_WRN("PROVISIONING IMAGE: Bluetooth and mesh are not started");
    }

    /* Initialize BLE GATT services (needed for all modes) */
    if (radio_wanted && device_mode_has_feature(MODE_FEAT_BLE_GATT)) {
        LOG_INF("Step 6: ble_hid_service_init...");
        if (!ble_hid_service_init(ble_command_handler)) {
            LOG_ERR("BLE init failed");
            boot_error_light();
            return -1;
        }
        LOG_INF("Step 6: ble_hid_service_init DONE");
#ifdef CONFIG_HIDHOP_PAIR_ON_RESET_PIN
        /* This board has no button: a press of its reset button is the
         * deliberate act that allows one new phone to pair. */
        if (reset_pin_start) {
            ble_hid_service_open_pairing_window();
        }
#endif
    }

    /* Initialize BLE Mesh (only for modes with mesh support). Mesh exists
     * only in bench builds (-DHIDHOP_MESH_BENCH=ON): its keys are fixed in
     * the source, so a release image never contains it. */
#ifdef CONFIG_BT_MESH
    if (radio_wanted && device_mode_has_feature(MODE_FEAT_BLE_MESH)) {
        LOG_INF("Step 7: mesh_hid_init...");
        err = mesh_hid_init();
        if (err) {
            LOG_ERR("Mesh init failed: %d", err);
            /* Non-fatal - continue without mesh */
        } else {
            LOG_INF("Step 7: mesh_hid_init DONE");

            /* Register mesh message callback */
            mesh_hid_set_callback(mesh_msg_handler);

            /* Self-provision as founder if not already provisioned */
            if (!mesh_hid_is_provisioned()) {
                LOG_INF("Not provisioned - self-provisioning as founder...");
                err = mesh_hid_self_provision();
                if (err && err != -EALREADY) {
                    LOG_WRN("Self-provision failed: %d", err);
                }
            } else {
                LOG_INF("Already provisioned, addr=0x%04x", mesh_hid_get_addr());
                /* Ensure app key is bound (may not be restored from NVS) */
                mesh_hid_ensure_app_key();
            }

            /* Sync device name to mesh node name for discovery */
            char device_name[MAX_DEVICE_NAME_LENGTH + 1];
            if (config_get_name(device_name) > 0) {
                mesh_hid_set_name(device_name);
                LOG_INF("Mesh node name set to: %s", device_name);
            }
        }
    } else {
        LOG_INF("Step 7: Skipping mesh init (not needed for mode)");
    }
#else
    LOG_INF("Step 7: no mesh in this build");
#endif

#ifdef CONFIG_HIDHOP_SECURE_ELEMENT
    /* Last, after everything the device needs to work is up: the result is
     * information for the log, and an absent or faulty element must not hold
     * up or fail start-up (the call returns within about a second at worst). */
    atecc608_log_status();
#endif

#ifdef CONFIG_HIDHOP_STATUS_LIGHT
    /* From here the status light owns both LEDs; the start-up blink
     * sequences above used them as plain outputs. */
    if (!status_light_init()) {
        LOG_WRN("Status light unavailable");
    }
#endif
    LOG_INF("=== Initialization complete - entering main loop ===");

    /* Main loop - just update status and track uptime */
    int64_t last_uptime_update = k_uptime_get();

    while (true) {
        /* Update status LED */
        status_led_task();

#ifndef CONFIG_HIDHOP_STATUS_LIGHT
        /* Update BLE connected LED */
        if (ble_hid_service_is_connected()) {
            dk_set_led_on(BLE_CONNECTED_LED);
        } else {
            dk_set_led_off(BLE_CONNECTED_LED);
        }
#endif

        /* Check for keyboard LED state changes (NumLock/CapsLock/ScrollLock)
         * and notify BLE clients if subscribed */
        ble_hid_service_check_kbd_leds();

        /* Track uptime */
        int64_t now = k_uptime_get();
        if (now - last_uptime_update >= 1000) {
            uptime_seconds++;
            last_uptime_update = now;
        }

        /* Sleep to avoid busy loop */
        k_sleep(K_MSEC(50));
    }

    return 0;
}
