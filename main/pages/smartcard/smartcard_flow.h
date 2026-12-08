/*
 * Shared Seedkeeper page machinery: the card session, the PIN check, and
 * the status words every page was copying. Page-specific screens stay in
 * the page.
 */

#ifndef SMARTCARD_FLOW_H
#define SMARTCARD_FLOW_H

#include "sec1210.h"

#include <lvgl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

typedef struct {
  sec1210_err_t *io_err;
  uint8_t *sw1;
  uint8_t *sw2;
  char *note;
  size_t note_cap;
  bool *ask_pin;
  bool *reader_up;
  volatile bool *card_present;
  bool *job_ok;
  /* The setup page opens cards that are not set up yet. Every other page
   * stops at those with 9C04, before the session and the PIN. */
  bool allow_unset;
} smartcard_flow_t;

/* Returns true when the page handled this status word. */
typedef bool (*smartcard_sw_fn)(char *note, size_t cap, uint8_t sw1,
                                uint8_t sw2);

void smartcard_flow_spinner_show(lv_obj_t *screen, lv_obj_t **spinner);
void smartcard_flow_spinner_hide(lv_obj_t **spinner);
void smartcard_flow_reader_down(bool *reader_up);
void smartcard_flow_chrome(lv_obj_t *back_btn, lv_obj_t *title, bool on);

bool smartcard_flow_status_ok(sec1210_err_t io_err, uint8_t sw1, uint8_t sw2);

/* Common PIN and session statuses. `extra` runs before the session range
 * so a page can word its own status. */
void smartcard_flow_note_sw(char *note, size_t cap, bool *ask_pin, uint8_t sw1,
                            uint8_t sw2, const char *what,
                            smartcard_sw_fn extra);

bool smartcard_flow_send(sec1210_err_t *io_err, uint8_t *sw1, uint8_t *sw2,
                         const uint8_t *apdu, size_t apdu_len, uint8_t *resp,
                         size_t resp_cap, size_t *resp_len);

/* Select the applet and open the session. One power-cycle if the session
 * itself fails. A status word from the card is final: 6A82 means no
 * Seedkeeper applet, 9C04 (from GET_STATUS) a card not set up. */
void smartcard_flow_open(smartcard_flow_t *flow);

/* VERIFY PIN. Wipes `pin`. `fail_what` is the note prefix when the status
 * word is not one of the common ones. */
void smartcard_flow_verify_pin(smartcard_flow_t *flow, uint8_t *pin,
                               size_t *pin_len, const char *fail_what,
                               smartcard_sw_fn extra);

/*
 * Store one secret with plaintext export allowed: import INIT, 128-byte
 * chunks, FINAL. The card's fingerprint must be SHA-256(secret)[0..4); a
 * secret stored with another one is removed again. Sets `job_ok` on
 * success, the note otherwise. `fail_what` words a card refusal.
 */
void smartcard_flow_import(smartcard_flow_t *flow, uint8_t type,
                           uint8_t subtype, const char *label,
                           const uint8_t *secret, size_t secret_len,
                           const char *fail_what, smartcard_sw_fn extra);

#endif

#endif
