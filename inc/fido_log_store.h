/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * HID-HOP sign-in log store, with no hardware dependency.
 *
 * Keeps three things in the settings store:
 * - the ring of 64 records of the owner's acts (a press or a phone
 *   approval), at most two records per act;
 * - bursts: one summary for a run of requests made without an act, in a ring
 *   of 16, with the list of sites the stick signed for without a press;
 * - the metadata that lets the phone tell what changed.
 *
 * Every write a request needs happens before the request is answered, and a
 * failed write fails the request and leaves the state as it was. Requests
 * without an act are bounded by a power-up gate and two back-offs (silent
 * signatures, PIN token requests). The design, its numbers and the reasons
 * are in docs/AUDIT-LOG-TOUCHLESS.md; section numbers below refer to it.
 *
 * Plain C: the device passes its settings store in (struct fls_io), and the
 * host test passes a fake one that counts writes and can cut power at any
 * write (scripts/check_fido_log.sh). Not thread-safe: the caller holds its
 * own lock around every call.
 */
#ifndef FIDO_LOG_STORE_H
#define FIDO_LOG_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Sizes (3.1, 3.2). */
#define FLS_RING_SLOTS 64U
#define FLS_REC_LEN 60U    /* version 2 record */
#define FLS_REC_V1_LEN 47U /* version 1 record, written by older firmware */
#define FLS_BURST_SLOTS 16U
#define FLS_BURST_LEN 104U
#define FLS_SITES 8U
#define FLS_SITE_LEN 36U
#define FLS_SITES_LEN (FLS_SITES * FLS_SITE_LEN)
#define FLS_EPOCHS 4U
#define FLS_META_LEN 12U  /* "fido/logmeta", today's layout and size */
#define FLS_META2_LEN 52U /* "fido/logmeta2"; 44 before the log identity */
#define FLS_LOG_ID_LEN 8U
#define FLS_BMETA_LEN 16U /* "fido/bmeta" */

/* Limits (3.4, 3.7). */
#define FLS_FREE_REQUESTS 4U         /* per burst and back-off */
#define FLS_BACKOFF_MAX_STEP 6U      /* waits 2, 4, ... 64 s */
#define FLS_GATE_CAP_S 64U
#define FLS_HOLD_MAX_MS 2000U        /* longer waits are refused, not held */
#define FLS_FLUSH_MS 60000U          /* open burst, session count */
#define FLS_FOLD_WINDOW_MS 60000U
#define FLS_FOLD_MAX 16U             /* answered requests a fold may hold */
#define FLS_UPDATE_LEASE 64U         /* update values the saved floor runs ahead */

/* Record version 2 layout: bytes 0-46 are today's record. */
#define FLS_R_VERSION 0
#define FLS_R_SEQ 1
#define FLS_R_BOOT 5
#define FLS_R_UPTIME 7
#define FLS_R_OP 11
#define FLS_R_RESULT 12
#define FLS_R_SLOT 13
#define FLS_R_FLAGS 14
#define FLS_R_SITE 15
#define FLS_R_UPDATE 47   /* ring-wide update counter at this record's last write */
#define FLS_R_AUTH 51
#define FLS_R_SIGNED 52
#define FLS_R_SESSION 53
#define FLS_R_CHECKS 54   /* checks that found nothing, folded in (3.4) */
#define FLS_R_SILENT 55   /* silent signatures, folded in (3.4) */
#define FLS_R_COUNT 56    /* further assertions, or signatures in a session */

/* Record ops (byte 11). */
enum fls_op {
    FLS_OP_REGISTER = 1,
    FLS_OP_SIGN_IN = 2,
    FLS_OP_SESSION = 3,
    FLS_OP_PHONE_TOKEN = 5, /* a token approved on the phone */
    FLS_OP_DELETE = 6,
    FLS_OP_RENAME = 7,
    FLS_OP_PIN_SET = 8,
    FLS_OP_PIN_CHANGE = 9,
    FLS_OP_RESET = 10,
    /* Key slots, written by the authenticator (docs/AUDIT-LOG-TOUCHLESS.md,
     * key slot records). */
    FLS_OP_SLOT_CREATE = 11,
    FLS_OP_SLOT_ERASE = 12,
    FLS_OP_SLOT_SELECT = 13,
};

/* Key slot records: byte 14 bit 0x08 marks a cleanup at power-up, not a
 * request; site byte 0 is the layout (1), bytes 1-2 the occupied slots and
 * the active slot after the op. A result of 0x7F (CTAP2_ERR_OTHER): the
 * change did not take effect. */
#define FLS_FLAG_BOOT 0x08U
#define FLS_SLOT_LAYOUT 1U
#define FLS_RESULT_OTHER 0x7FU

/* What authorised an act (byte 51). */
enum fls_auth {
    FLS_AUTH_NONE = 0,
    FLS_AUTH_PRESS = 1,
    FLS_AUTH_PHONE = 2,
    FLS_AUTH_PIN_TOKEN = 3,
    FLS_AUTH_PHONE_TOKEN = 4,
};

/* Bits actually signed (byte 52), and the evidence flags of byte 14. */
#define FLS_SIGNED_UP 0x01U
#define FLS_SIGNED_UV 0x02U

/* Session state (byte 53). */
enum fls_session_state {
    FLS_SESS_NONE = 0,
    FLS_SESS_OPEN = 1,
    FLS_SESS_CLOSED = 2,      /* closed by the owner or the host */
    FLS_SESS_EXPIRED = 3,     /* reached its time limit */
    FLS_SESS_POWER_LOSS = 4,  /* found open at the next power-up */
    FLS_SESS_RING = 5,        /* the ring came round to its record */
};

/* Burst layout (3.2). */
#define FLS_B_VERSION 0
#define FLS_B_AFTER_SEQ 1
#define FLS_B_ANSWERED 5
#define FLS_B_REFUSED 9
#define FLS_B_PIN_REQS 11
#define FLS_B_STEP_SILENT 13
#define FLS_B_STEP_PIN 14
#define FLS_B_SILENT_AT_BEGIN 15
#define FLS_B_POWER_CYCLES 19
#define FLS_B_FIRST_BOOT 21
#define FLS_B_FIRST_UPTIME 23
#define FLS_B_LATEST_BOOT 27
#define FLS_B_LATEST_UPTIME 29
#define FLS_B_OPS 33
#define FLS_B_RESULT 35
#define FLS_B_SITE_CHANGES 36
#define FLS_B_CLOSED 38
#define FLS_B_SITES 39
#define FLS_B_FIRST_SITE 40
#define FLS_B_LATEST_SITE 72

/* Silent-site entry: site hash, count (u16), flags. An entry is keyed by
 * its site and its UV and token bits (3.2). */
#define FLS_S_SITE 0
#define FLS_S_COUNT 32
#define FLS_S_FLAGS 34
#define FLS_SITE_UV 0x01U
#define FLS_SITE_TOKEN 0x02U

/* Requests without an act (3.2). The first group sets a bit of the burst's
 * "ops seen" (bit = value); FLS_K_PIN_REQUEST does not. */
enum fls_kind {
    FLS_K_REGISTER = 0,     /* a registration that ended without a press */
    FLS_K_SIGN_IN = 1,      /* a sign-in that ended in an error, without a press */
    FLS_K_NO_CREDS = 2,     /* a check that found no passkey */
    FLS_K_SILENT = 3,       /* a signature made without a press */
    FLS_K_SILENT_TOKEN = 4, /* the same, authorised by a PIN token */
    FLS_K_MORE = 5,         /* a further assertion of a silent sign-in */
    FLS_K_PIN_TOKEN = 6,    /* outcome: a PIN token issued */
    FLS_K_WRONG_PIN = 7,    /* outcome */
    FLS_K_PIN_BLOCKED = 8,  /* outcome */
    FLS_K_LISTED = 9,       /* passkeys listed */
    FLS_K_TIMED_OUT = 10,
    FLS_K_CANCELLED = 11,
    FLS_K_REFUSED = 12,     /* set by the store when it refuses */
    FLS_K_PIN_REQUEST = 16, /* a PIN token request, before the PIN is checked */
};

/* Results. Negative values are a failed write: the request fails. */
#define FLS_OK 0
#define FLS_WAIT 1            /* hold for *wait_ms (at most FLS_HOLD_MAX_MS), then call again */
#define FLS_REFUSED 2         /* answer CTAP2_ERR_OPERATION_DENIED */
#define FLS_SESSION_ENDED 3   /* FLS_OK, and the open session ended: the ring reached it */
#define FLS_ERR_IO (-5)
#define FLS_ERR_INVAL (-22)
#define FLS_ERR_GONE (-2)     /* the record is no longer in the ring */

/* What changed, for the phone (section 4). */
enum fls_event {
    FLS_EV_RECORD = 1,      /* id = sequence number; new or updated in place */
    FLS_EV_BURST_BEGIN = 2, /* id = burst index */
    FLS_EV_BURST = 3,       /* id = burst index */
    FLS_EV_SITES = 4,       /* id = burst index */
};

struct fls_io {
    /* Store `len` bytes under `name`. 0 on success, negative on failure, in
     * which case the stored value is the one before the call. */
    int (*save)(void *ctx, const char *name, const void *data, size_t len);
    /* The stored length of `name` (0 if absent), copying at most `cap`
     * bytes into `buf`; negative on a read error. */
    int (*load)(void *ctx, const char *name, void *buf, size_t cap);
    /* Remove `name`. Used only by the development clear. */
    int (*del)(void *ctx, const char *name);
    /* Optional: told after every successful write the phone may want. */
    void (*event)(void *ctx, enum fls_event what, uint32_t id);
    /* Fills `len` bytes from a cryptographic random source; 0 on success.
     * Used only for the log's identity. */
    int (*random)(void *ctx, uint8_t *out, size_t len);
    void *ctx;
};

/* A record of an act. */
struct fls_act {
    uint8_t op;          /* enum fls_op */
    uint8_t result;      /* CTAP status */
    uint8_t slot;        /* key slot, 0xff if none */
    uint8_t flags;       /* evidence: FLS_SIGNED_UP press, FLS_SIGNED_UV phone */
    uint8_t auth;        /* enum fls_auth */
    uint8_t signed_bits; /* FLS_SIGNED_*, 0 if nothing is signed */
    uint8_t site[32];    /* SHA-256 of the RP ID, zero if none */
};

/* A request without an act. */
struct fls_req {
    uint8_t kind;        /* enum fls_kind */
    uint8_t result;      /* the CTAP status it is answered with (a claim) */
    bool has_site;
    bool token;          /* authorised by a PIN token (implied by FLS_K_SILENT_TOKEN) */
    uint8_t site[32];
    uint8_t signed_bits; /* silent signatures: FLS_SIGNED_* about to be signed */
    bool ended;          /* already over (timed out, cancelled): it cannot be
                          * held, so a hold counts it as refused instead */
};

struct fls_stats {
    uint32_t next_seq;
    uint16_t boot;
    uint16_t count;
    uint32_t update;         /* the ring-wide update counter */
    uint32_t requests_total; /* requests without an act */
    uint32_t silent_total;
    uint32_t bursts_total;
    uint8_t open_burst;      /* index, 0xff if none */
    /* Random, made when the log is created or erased: a phone that sees it
     * change knows the log restarted, whatever the numbers say. */
    uint8_t log_id[FLS_LOG_ID_LEN];
};

/* Everything below is the store's own state: read it through the calls. */
struct fls_burst_state {
    uint8_t rec[FLS_BURST_LEN];
    uint8_t sites[FLS_SITES_LEN];
    bool counted_this_power_up;
    bool dirty;
    bool sites_dirty;        /* a site's count changed since the list's last write */
    uint32_t last_write_ms;
    bool seen[2];            /* a request of the back-off's kind this power-up */
    uint32_t last_ms[2];
};

struct fls {
    const struct fls_io *io;
    /* ring */
    uint32_t next_seq;
    uint16_t head;
    uint16_t count;
    uint16_t boot;
    bool boot_written;
    bool meta_dirty;
    uint32_t update;
    uint64_t power_loss; /* ring slots to mark "ended by power loss" */
    /* logmeta2 */
    uint32_t acts_from;
    uint32_t update_floor;
    uint8_t epochs;
    uint8_t merged;
    uint32_t epoch_from[FLS_EPOCHS];
    uint32_t epoch_to[FLS_EPOCHS];
    uint8_t log_id[FLS_LOG_ID_LEN];
    bool meta2_dirty;
    /* signing session */
    bool session_open;
    uint32_t session_seq;
    uint32_t session_count;
    uint32_t session_written;
    uint32_t session_write_ms;
    /* bursts */
    uint32_t requests_total;
    uint32_t silent_total;
    uint32_t bursts_total;
    uint16_t free_mask;
    uint8_t open;
    uint8_t next_burst;
    bool bmeta_dirty;
    struct fls_burst_state b;
};

/* At power-up. Reads only: a power-up in which nothing is written leaves
 * no trace. Rebuilds the ring's head, count, sequence and update counter
 * from the records themselves (3.1). */
int fls_init(struct fls *s, const struct fls_io *io);

/* Before any other write that carries the boot number (the phone's clock
 * anchor): writes the boot counter if this power-up has not yet. */
int fls_ensure_boot(struct fls *s);
uint16_t fls_boot(const struct fls *s);

/* A record of an act: closes the open burst first (written, or folded into
 * this record), then appends. Returns FLS_OK or FLS_SESSION_ENDED with the
 * sequence number, or a negative error with nothing changed. */
int fls_act(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint32_t *seq);

/* After fls_act: signing failed, so the record shows the error instead. */
int fls_set_result(struct fls *s, uint32_t seq, uint8_t result, uint32_t now_ms);

/* Before each further assertion of a sign-in made with a press. */
int fls_more(struct fls *s, uint32_t seq, uint32_t now_ms);

/* Signing sessions: the open record is an act; the count is written before
 * signatures 1, 2, 4, 8, ... (so a power cut loses less than half of it),
 * otherwise at most once a minute, and at the close. */
int fls_session_open(struct fls *s, const struct fls_act *a, uint32_t now_ms, uint32_t *seq);
int fls_session_sign(struct fls *s, uint32_t now_ms);
int fls_session_close(struct fls *s, uint8_t state, uint32_t now_ms);

/* A request without an act, before it writes, signs or answers anything.
 * FLS_OK: go on; everything rule 2 needs is on flash. FLS_WAIT: hold for
 * *wait_ms, then call again. FLS_REFUSED: answer OPERATION_DENIED. A request
 * marked `ended` is never held (3.6). */
int fls_request(struct fls *s, const struct fls_req *r, uint32_t now_ms, uint32_t *wait_ms);

/* What a PIN token request led to (FLS_K_PIN_TOKEN, FLS_K_WRONG_PIN,
 * FLS_K_PIN_BLOCKED), after fls_request(FLS_K_PIN_REQUEST) allowed it. A kind
 * the burst has not seen yet is written before the reply (at most once per
 * kind and burst): on an error the request fails, and nothing changed. */
int fls_outcome(struct fls *s, uint8_t kind, uint8_t result, uint32_t now_ms);

/* Before a software restart: writes whatever of the open burst and its site
 * list is only in RAM. */
int fls_flush(struct fls *s, uint32_t now_ms);

/* Reads, for the phone and the serial console. */
void fls_stats(const struct fls *s, struct fls_stats *out);
/* Record `index` counting from the oldest; *len is 60, or 47 for a record of
 * older firmware. False if there is none. */
bool fls_read(const struct fls *s, unsigned index, uint8_t *rec, size_t *len);
/* Sequence numbers of the records whose update counter is above `since`. */
unsigned fls_updated_since(const struct fls *s, uint32_t since, uint32_t *seqs, unsigned cap);
/* A burst and its site list; the open one is read from RAM. */
bool fls_burst_read(const struct fls *s, unsigned index, uint8_t *rec);
bool fls_sites_read(const struct fls *s, unsigned index, uint8_t *sites, uint8_t *entries);
/* Epochs of records written by other firmware. */
unsigned fls_epochs(const struct fls *s, uint32_t *from, uint32_t *to, uint8_t *merged);

/* The newest key slot record that a request wrote. */
struct fls_slot_record {
    uint32_t seq;
    uint8_t op;
    uint8_t result;
    uint8_t layout;   /* site byte 0 */
    uint8_t occupied; /* site byte 1: occupied slots after the op */
    uint8_t active;   /* site byte 2: active slot after the op, 0xff if none */
};

/* Among the records newer than the newest reset (op 10), in the current
 * epoch (newer than every record of other firmware, and numbered from the
 * log's acts_from on), the newest with op 11, 12 or 13 whose flags lack
 * FLS_FLAG_BOOT. Reads only the store's live window (the records
 * fls_set_result can reach), once, and writes nothing; a record whose
 * number is not its place's hides everything older. 1 with *out filled, 0
 * if there is none, or a negative error if the ring could not be read. */
int fls_newest_slot_record(const struct fls *s, struct fls_slot_record *out);

/* At power-up, once the key slot table is final: if that record says done
 * (result 0x00, layout 1) but the table it says the op left is not the
 * table now (`occupied`, `active`), its result becomes FLS_RESULT_OTHER
 * through fls_set_result; a power cut between the record and the change
 * leaves such a record. Never deletes anything. FLS_OK if nothing was
 * needed or the rewrite is on flash (*rewritten is its sequence number,
 * UINT32_MAX if none); a negative error if the ring could not be read or
 * the rewrite could not be written. */
int fls_confirm_slot_record(struct fls *s, uint8_t occupied, uint8_t active, uint32_t now_ms,
                            uint32_t *rewritten);

/* Development builds only: empties the ring and the bursts, keeps the
 * totals, the sequence and the update counter. */
int fls_clear(struct fls *s);

#endif /* FIDO_LOG_STORE_H */
