/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP key slots from the phone: the protocol's state machine, with no
 * hardware or operating system dependency.
 *
 * The phone asks for a key slot change (create, erase, make active) over the
 * GATT service of docs/audit-log-and-slots.md section 7.3; the person
 * approves it with a press of the stick; the FIDO worker applies it through
 * the authenticator, which records it in the sign-in log first. This file
 * decides everything in between: who owns the op, which frames are accepted,
 * which press counts, and when the op ends. It takes the time, the button,
 * the gates and the state of the FIDO requests as parameters, so that the
 * host test (scripts/check_fido_slots.sh) drives all of it.
 *
 * Two callers share one `struct fs`: the Bluetooth handlers (fs_command,
 * fs_begin_answer, fs_info, fs_disconnected) and the FIDO worker (fs_worker,
 * fs_applied). Not thread-safe: the caller holds one lock around every call
 * (src/fido_slots_gatt.c). No call blocks or touches storage; the worker
 * applies a change outside the lock, between fs_worker and fs_applied.
 *
 * What a press proves: it approves the op the connected phone asked for. The
 * stick has no display and cannot show which op that is; the light shows an
 * erase differently from the other two, and an erase needs a long hold.
 */
#ifndef FIDO_SLOTS_H
#define FIDO_SLOTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FS_SLOTS 8U
#define FS_NONE 0xFFU             /* no slot, no active slot */
#define FS_CONTRIBUTION_LEN 32U   /* exactly this or none; never padded */
#define FS_CHUNK_LEN 16U
#define FS_INFO_LEN 11U        /* info version 3 */
#define FS_COUNT_LEN 4U
#define FS_CONNS 4U            /* connections whose latest change info keeps */

/* Command frames: [version, op, slot, payload...]. Versions 1 and 2 only. */
#define FS_OP_LOAD 0x10U      /* refused in every build */
#define FS_OP_CHUNK 0x11U     /* [v, 0x11, slot, idx, 16 bytes] */
#define FS_OP_COMMIT 0x12U    /* [v, 0x12, slot] */
#define FS_OP_GENERATE 0x13U  /* [2, 0x13, slot, with_contribution 0/1] */
#define FS_OP_ERASE 0x20U     /* [1, 0x20, slot] */
#define FS_OP_SELECT 0x30U    /* [1, 0x30, slot] */
#define FS_OP_CANCEL 0x7FU    /* [v, 0x7f, slot] */

/* Answers to a command write: FS_OK, or an ATT application error. */
#define FS_OK 0x00U
#define FS_ERR_BUSY 0x80U        /* another owner, a FIDO request, the limits */
#define FS_ERR_STATE 0x81U       /* not in a state for this frame */
#define FS_ERR_SLOT 0x82U        /* slot invalid for the op */
#define FS_ERR_SESSION 0x83U     /* this connection does not hold the access-PIN session */
#define FS_ERR_STORAGE 0x84U     /* the key store failed, or the log check at power-up */
#define FS_ERR_UNSUPPORTED 0x85U /* LOAD, other versions and ops, development builds */
#define FS_ERR_MALFORMED 0x86U   /* length or value */
#define FS_ERR_FACTORY_PIN 0x88U /* change the access PIN first */
/* fs_command only, never sent: the BEGIN waits for the worker's decision. */
#define FS_QUEUED (-1)

/* 4103, the count: u32 little-endian, BEGINs since power-up that got no
 * press, on every connection: those that ended unpressed (fs_expired_total)
 * and those the limit refused (fs_limit_refused_total). It stops at the
 * largest value rather than wrapping. */

/*
 * Info, version 3, 11 bytes:
 *
 *   [3, 11, occupied, active|255, 1, state, pending|255, storage_error,
 *    op, begin_id u16 little-endian]
 *
 * op and begin_id describe the reading connection's own latest change.
 * begin_id is random at power-up and goes up by one at every accepted
 * BEGIN, skipping 0, so a real change never reads as "none". While that change runs (states 1 to 3), op and begin_id are its
 * own. Done: state 0 with both kept until the connection's next accepted
 * BEGIN or its disconnect. Not done (expired, cancelled, refused or failed
 * once accepted): state 4 with both kept until the connection reads it or
 * FS_UNAVAILABLE_MS pass; then state 0 with op 0 and begin_id kept, so a 0
 * after a 4 never reads as success. Another connection always sees op 0
 * and begin_id 0, and state 4 while someone owns a change.
 */

/* Info byte 5, as the phone sees it. */
#define FS_STATE_IDLE 0U
#define FS_STATE_WAIT_TOUCH 1U
#define FS_STATE_ARMED 2U
#define FS_STATE_APPLYING 3U
#define FS_STATE_UNAVAILABLE 4U

/* Times in milliseconds (design key-slots v2, section 4). */
#define FS_BEGIN_DECISION_MS 200U  /* the Bluetooth handler waits no longer */
#define FS_WAIT_TOUCH_MS 30000U
#define FS_DWELL_MS 1500U          /* no press counts this early in WAIT_TOUCH, nor this
                                    * soon for a FIDO request that cancelled one */
#define FS_QUIET_MS 3000U          /* BEGIN refused after a FIDO press wait ended */
#define FS_ERASE_HOLD_MS 3000U
#define FS_PAIRING_QUIET_MS 3000U  /* after a slot wait ends, no press opens pairing */
#define FS_DEBOUNCE_MS 25U         /* the button's level must hold this long to change */
#define FS_ARMED_MS 10000U
#define FS_COMMIT_MS 10000U        /* a queued COMMIT older than this is not applied */
#define FS_UNAVAILABLE_MS 5000U
#define FS_EXPIRED_LIMIT 3U        /* unpressed BEGINs before the limit */
#define FS_LIMIT_MS 300000U

/* Where an op is. Info shows these as FS_STATE_*. */
enum fs_phase {
    FS_PHASE_IDLE = 0,
    FS_PHASE_BEGIN,       /* queued by the Bluetooth handler; the worker decides */
    FS_PHASE_WAIT_TOUCH,  /* entered on the worker only */
    FS_PHASE_ARMED,
    FS_PHASE_COMMIT,      /* accepted; queued for the worker */
    FS_PHASE_APPLYING,    /* the worker is applying it */
    FS_PHASE_UNAVAILABLE, /* ended without effect; sticky */
};

/* The gates of design section 2 that the caller checks for a connection.
 * The link itself (an LE Secure Connections bond at level 4) is checked by
 * the caller before any call. */
struct fs_gates {
    bool session;     /* the connection holds the live access-PIN session */
    bool factory_pin; /* the access PIN is the factory value, disabled or empty */
};

/* What the worker sees on each turn. */
struct fs_tick {
    uint32_t now;
    bool button;           /* the button is down */
    bool other_wait;       /* a FIDO request (a computer's or the phone's own) waits for a press */
    bool fido_busy;        /* a computer's FIDO request is in flight: being received, held
                            * by the sign-in log, waiting for the phone's verification or
                            * for a press. It ends an op's wait, as other_wait does. */
    bool conflict;         /* any FIDO request in flight or parked, the phone's own included
                            * (design section 4): BEGIN and COMMIT are refused */
    bool wait_ended;       /* a FIDO request stopped waiting for a press at wait_ended_at */
    uint32_t wait_ended_at;
    struct fs_gates owner; /* the gates for the op's owner (fs_owner), now */
    bool begin_allowed;    /* the authenticator allows the queued BEGIN's op on its slot */
    bool log_unchecked;    /* the power-up check of the last key slot record failed:
                            * every BEGIN is refused FS_ERR_STORAGE */
    uint8_t occupied;      /* the slots as the authenticator has them */
    uint8_t active;
    uint8_t storage_error;
};

/* What the worker does after fs_worker (bits). */
#define FS_DO_DROP_PRESS 0x01U    /* forget the pending press: it was the op's, or nobody's, or
                                   * it fell in the dwell after a FIDO request cancelled the op */
#define FS_DO_END_OTHERS 0x02U    /* a press came while both waited: end the FIDO request too */
#define FS_DO_BEGIN_DECIDED 0x04U /* wake the Bluetooth handler waiting on the BEGIN */
#define FS_DO_APPLY 0x08U         /* apply *apply, zeroise it, then fs_applied */

/* A change to apply, handed to the worker by fs_worker. */
struct fs_apply {
    uint8_t op;
    uint8_t slot;
    bool has_contribution;
    uint8_t contribution[FS_CONTRIBUTION_LEN];
};

/* Results of the authenticator's apply (hidhop_fido_slot_apply). */
#define FS_APPLIED_DONE 0U

/* A connection's latest accepted change, for its info reads. */
struct fs_rec {
    const void *conn;        /* NULL: free */
    uint16_t begin_id;
    uint8_t op;
    bool done;               /* applied; otherwise running or not done */
};

struct fs {
    bool dev_touch;          /* a build where a serial line counts as a press */
    enum fs_phase phase;
    uint32_t phase_at;       /* when the current phase began */
    const void *owner;       /* the connection that owns the op; NULL if none */
    uint8_t op;
    uint8_t slot;
    bool with_contribution;
    uint8_t chunks;          /* bit n: chunk n received */
    uint8_t contribution[FS_CONTRIBUTION_LEN];
    uint16_t begin_id;       /* of the latest accepted BEGIN: the current change's */
    bool begin_id_used;      /* a BEGIN has been accepted since fs_init */
    struct fs_rec recs[FS_CONNS];
    /* The BEGIN the Bluetooth handler waits on. */
    uint32_t ticket;
    bool decided;
    uint8_t begin_result;
    /* The press. */
    bool button;             /* the level at the worker's last turn */
    bool holding;            /* an erase hold is being timed */
    uint32_t hold_from;
    bool fido_dwell;         /* a FIDO request cancelled the op's wait at fido_dwell_from */
    uint32_t fido_dwell_from;
    bool wait_over;          /* the op's wait ended at wait_over_at (pairing quiet time) */
    uint32_t wait_over_at;
    bool conflict;           /* at the worker's last turn, for COMMIT's answer */
    /* Unpressed BEGINs: RAM only, never written anywhere. */
    uint8_t expired_streak;  /* since the limit was last lifted */
    uint32_t limit_from;
    uint32_t expired_total;  /* since power-up, all connections */
    uint32_t limit_refused;  /* BEGINs the limit refused, since power-up */
    /* The slots as the worker last saw them. */
    uint8_t occupied;
    uint8_t active;
    uint8_t storage_error;
};

/* `begin_id_seed`: random at power-up (the first accepted BEGIN gets the
 * next value), so that an id from before a power cycle is not taken for a
 * new one. */
void fs_init(struct fs *s, bool dev_touch, uint16_t begin_id_seed);

/* Worker: replaces the begin_id seed, for a random source that is ready
 * only after fs_init ran. Ignored (returns false) once a BEGIN has been
 * accepted, so an id already handed out is never handed out again. */
bool fs_seed_begin_id(struct fs *s, uint16_t seed);

/*
 * Bluetooth: a write to the command characteristic by `conn` (non-NULL),
 * whose gates the caller has just checked. Returns FS_OK (accepted),
 * FS_QUEUED for a BEGIN (*ticket names it: wait at most FS_BEGIN_DECISION_MS
 * for the worker, then call fs_begin_answer), or an FS_ERR_* code.
 */
int fs_command(struct fs *s, const void *conn, const struct fs_gates *g, const uint8_t *frame,
               size_t len, uint32_t now, uint32_t *ticket);

/* Bluetooth: the answer to the BEGIN named by `ticket`. One the worker has
 * not decided yet is dropped, and the answer is FS_ERR_BUSY: an accepted
 * BEGIN always means the op is this connection's and info shows WAIT_TOUCH. */
uint8_t fs_begin_answer(struct fs *s, uint32_t ticket, uint32_t now);

/* Bluetooth: the FS_INFO_LEN info bytes for `conn`, which holds the
 * session (the caller refuses the read otherwise). See "Info, version 3"
 * above; the owner's read of UNAVAILABLE ends it. */
void fs_info(struct fs *s, const void *conn, uint32_t now, uint8_t out[FS_INFO_LEN]);

/* Unpressed BEGINs since power-up, all connections. */
uint32_t fs_expired_total(const struct fs *s);

/* BEGINs the limit refused since power-up, all connections. */
uint32_t fs_limit_refused_total(const struct fs *s);

/* The 4103 count: the two above together, stopping at UINT32_MAX. */
uint32_t fs_unanswered_total(const struct fs *s);

/* The limit or the 4103 count holds something. Both live in RAM only, so a
 * restart would clear them: the restart a session can order is refused
 * meanwhile (main.c), and only removing power clears them. */
bool fs_counts_held(const struct fs *s);

/* Bluetooth: `conn` disconnected. An op it owns ends, and info forgets its
 * latest change. */
void fs_disconnected(struct fs *s, const void *conn, uint32_t now);

/* Worker: the connection whose gates fs_tick.owner must hold; NULL if no op. */
const void *fs_owner(const struct fs *s);

/* Worker: true if a BEGIN waits for the decision; *op and *slot are its. */
bool fs_begin_pending(const struct fs *s, uint8_t *op, uint8_t *slot);

/* Worker: one turn. Returns FS_DO_* bits; with FS_DO_APPLY, *apply holds the
 * change (the op's own copy of the contribution is already zeroised). */
unsigned fs_worker(struct fs *s, const struct fs_tick *in, struct fs_apply *apply);

/* Worker: the authenticator's result for the change fs_worker handed out,
 * and the slots after it. */
void fs_applied(struct fs *s, uint8_t result, uint8_t occupied, uint8_t active,
                uint8_t storage_error, uint32_t now);

/* An op waits for its press (*erase: the op is an erase). For the light and
 * so that the pairing hold does not take that press. */
void fs_press_wanted(const struct fs *s, bool *wanted, bool *erase);

/* A change is between WAIT_TOUCH and APPLYING: the phone's own request for
 * a press (a PIN set or change) is refused before it waits, so it never
 * queues behind the op or takes its press. */
bool fs_change_live(const struct fs *s);

/* A button going down now must not count towards the Bluetooth pairing
 * hold: an op is queued or deciding, waiting for its press, or its wait
 * ended less than FS_PAIRING_QUIET_MS ago (by a press, a cancel, an expiry,
 * a disconnect, a conflict or a lost gate). Both callers publish it under
 * the lock (fido_slots_gatt.c), the Bluetooth side as soon as it queues a
 * BEGIN. */
bool fs_pairing_hold_blocked(const struct fs *s, uint32_t now);

/* The button's level for the worker, debounced: a change counts once the
 * raw level has read the same for FS_DEBOUNCE_MS of samples, so a contact
 * that bounces as it opens or closes gives one edge, not several. The FIDO
 * worker samples through this before anything sees the button: the key slot
 * press, the computer's press and the press that ends a signing session. */
struct fs_debounce {
    bool raw;        /* the last raw sample */
    uint32_t raw_at; /* when the raw level last changed */
    bool level;      /* the debounced level */
};

void fs_debounce_init(struct fs_debounce *d, bool level, uint32_t now);

/* One raw sample at `now`; returns the debounced level. */
bool fs_debounce(struct fs_debounce *d, bool raw, uint32_t now);

/* Writes zeros the compiler may not leave out. */
void fs_zeroize(void *p, size_t len);

#endif /* FIDO_SLOTS_H */
