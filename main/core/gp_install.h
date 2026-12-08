/*
 * Load and install one applet through the card manager.
 *
 * The order is fixed and stops at the first refusal:
 *  1. SELECT the applet. If it answers, it is already installed and the
 *     card is left alone: Kern never deletes an applet, since that would
 *     erase what it holds.
 *  2. SELECT the card manager (default application, then the two usual
 *     ISD AIDs).
 *  3. INITIALIZE UPDATE, check the card cryptogram. A wrong one means the
 *     card does not use these keys: nothing more is sent, because card
 *     managers lock themselves after a few failed authentications.
 *  4. EXTERNAL AUTHENTICATE (C-MAC), INSTALL [for load], LOAD blocks,
 *     INSTALL [for install and make selectable], all C-MACed.
 *  5. SELECT the applet again to confirm.
 * Nothing is retried. The transport is a callback, so this runs on the
 * host against a scripted card.
 */

#ifndef GP_INSTALL_H
#define GP_INSTALL_H

#include "gp.h"
#include "javacard_cap.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Send one APDU. Returns false on a transport error. `sw` is SW1SW2. */
typedef bool (*gp_transmit_fn)(void *ctx, const uint8_t *apdu, size_t apdu_len,
                               uint8_t *resp, size_t resp_cap, size_t *resp_len,
                               uint16_t *sw);

/* Called after each LOAD block. */
typedef void (*gp_progress_fn)(void *ctx, size_t done, size_t total);

typedef enum {
  GP_INSTALL_OK = 0,
  GP_INSTALL_IO,          /* the reader failed */
  GP_INSTALL_PRESENT,     /* the applet already answers; nothing was sent */
  GP_INSTALL_NO_ISD,      /* no card manager answered SELECT */
  GP_INSTALL_LOCKED,      /* INITIALIZE UPDATE refused: locked card */
  GP_INSTALL_UNSUPPORTED, /* a secure channel Kern does not speak */
  GP_INSTALL_KEYS,        /* card cryptogram wrong: other keys */
  GP_INSTALL_AUTH,        /* EXTERNAL AUTHENTICATE refused */
  GP_INSTALL_LOAD,        /* INSTALL [for load] or LOAD refused */
  GP_INSTALL_INSTALL,     /* INSTALL [for install] refused */
  GP_INSTALL_VERIFY,      /* installed, but the applet does not answer */
  GP_INSTALL_ERR,         /* bad arguments or a local crypto failure */
} gp_install_result_t;

typedef struct {
  uint16_t sw;   /* status word of the failing command, if any */
  uint8_t scp;   /* 2 or 3 once INITIALIZE UPDATE answered */
  uint8_t i;     /* the session's "i" parameter */
  size_t blocks; /* LOAD blocks sent */
} gp_install_report_t;

gp_install_result_t
gp_install_applet(gp_transmit_fn tx, void *ctx, const gp_keys_t *keys,
                  const uint8_t host[GP_CHALLENGE_LEN], const jc_cap_t *cap,
                  const uint8_t *applet, size_t applet_len,
                  gp_progress_fn progress, void *progress_ctx,
                  gp_install_report_t *report);

const char *gp_install_result_str(gp_install_result_t r);

#endif
