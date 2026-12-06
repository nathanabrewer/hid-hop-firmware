/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Secure element provisioning, stage A: the firmware side.
 *
 * PROVISIONING BUILD ONLY (CONFIG_HIDHOP_SE_PROVISION, selected with
 * -DHIDHOP_SE_PROVISION=ON). The normal firmware compiles none of this.
 * Operator procedure: docs/secure-element/PROVISIONING-STAGE-A.md.
 */
#ifndef SE_PROVISION_H
#define SE_PROVISION_H

#include "se_provision_proto.h"

/* Takes one console line naming a se_prov_* command. Returns at once. NULL
 * means the line was accepted: the work is done on the provisioning thread
 * and the one-line reply is queued to the console when it is ready. Otherwise
 * the line was not run (another is still being handled, or it is too long)
 * and the return value is the complete reply line for the caller to print. */
const char *se_provision_handle_line(const char *line);

/* Transport for the provisioning frames; implemented in src/atecc608.c,
 * where the bus access lives. None of these accepts a frame. */
void atecc608_prov_session_begin(void);
void atecc608_prov_session_end(void);
enum atecc608_err atecc608_prov_read(uint8_t revision[ATECC608_REVISION_LEN],
                                     uint8_t zone[ATECC608_CONFIG_LEN]);
enum atecc608_err atecc608_prov_send(enum se_prov_frame kind, unsigned int index,
                                     uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                     struct atecc608_detail *detail);

#endif /* SE_PROVISION_H */
