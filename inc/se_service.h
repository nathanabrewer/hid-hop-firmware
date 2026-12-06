/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element over Bluetooth: the three commands of
 * docs/SECURE-ELEMENT-BLE.md (info, challenge, public key).
 *
 * Built only with CONFIG_HIDHOP_SECURE_ELEMENT. On other boards the request
 * types are simply unknown commands.
 */
#ifndef SE_SERVICE_H
#define SE_SERVICE_H

#include "se_ble_proto.h"

/* Handles one CMD_SE_INFO / CMD_SE_CHALLENGE / CMD_SE_PUBKEY frame (header
 * included) from the connection whose command is being handled. The caller
 * has already checked that this connection holds an authenticated session.
 * Returns at once: a malformed request or a busy element is answered here,
 * everything else is answered later, from another thread, to the same
 * connection. */
void se_service_handle_command(const uint8_t *frame, size_t len);

/* Called on the secure element thread when a console request has been
 * answered. `out` is the signature (r then s) or the public key (X then Y)
 * when `status` is OK, and NULL otherwise. */
typedef void (*se_service_console_done_t)(uint8_t request_type, enum se_ble_status status,
                                          uint8_t slot, const uint8_t *out);

/* Bench path with no phone (serial console): queues a challenge
 * (SE_BLE_CMD_CHALLENGE, with its 32 bytes) or a public-key request
 * (SE_BLE_CMD_PUBKEY, `challenge` NULL) to the same thread, the same checks
 * and the same backends as a Bluetooth request. Returns at once:
 * SE_BLE_STATUS_OK means it was queued and `done` will be called with the
 * result; any other value is the final answer and `done` is not called. */
enum se_ble_status se_service_console_request(uint8_t request_type, uint8_t slot,
                                              const uint8_t *challenge,
                                              se_service_console_done_t done);

#endif /* SE_SERVICE_H */
