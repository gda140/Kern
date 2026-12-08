#include "smartcard_flow.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "../../core/crypto_utils.h"
#include "../../core/seedkeeper.h"
#include "../../core/seedkeeper_channel.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "smartcard_slot.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <stdio.h>
#include <string.h>

void smartcard_flow_spinner_show(lv_obj_t *screen, lv_obj_t **spinner) {
  if (!screen || !spinner || *spinner)
    return;
  *spinner = lv_spinner_create(screen);
  theme_apply_spinner(*spinner);
  lv_obj_set_size(*spinner, 72, 72);
  lv_spinner_set_anim_params(*spinner, 1000, 60);
  lv_obj_add_flag(*spinner, LV_OBJ_FLAG_FLOATING);
  lv_obj_align(*spinner, LV_ALIGN_TOP_MID, 0, theme_corner_button_height());
}

void smartcard_flow_spinner_hide(lv_obj_t **spinner) {
  if (spinner && *spinner) {
    lv_obj_del(*spinner);
    *spinner = NULL;
  }
}

void smartcard_flow_reader_down(bool *reader_up) {
  seedkeeper_session_close();
  if (!reader_up || !*reader_up)
    return;
  if (sec1210_power_off() != SEC1210_OK) {
    /* Closing the UART is the useful part once power-off has failed. */
  }
  sec1210_deinit();
  *reader_up = false;
}

void smartcard_flow_chrome(lv_obj_t *back_btn, lv_obj_t *title, bool on) {
  if (on) {
    ui_show(back_btn);
    ui_show(title);
  } else {
    ui_hide(back_btn);
    ui_hide(title);
  }
}

bool smartcard_flow_status_ok(sec1210_err_t io_err, uint8_t sw1, uint8_t sw2) {
  return io_err == SEC1210_OK && sw1 == 0x90 && sw2 == 0x00;
}

void smartcard_flow_note_sw(char *note, size_t cap, bool *ask_pin, uint8_t sw1,
                            uint8_t sw2, const char *what,
                            smartcard_sw_fn extra) {
  int tries = 0;
  if (ask_pin)
    *ask_pin = false;
  if (seedkeeper_pin_tries_left(sw1, sw2, &tries)) {
    snprintf(note, cap, "Wrong PIN. %d %s left.", tries,
             tries == 1 ? "try" : "tries");
    if (ask_pin)
      *ask_pin = true;
    return;
  }
  if (sw1 == 0x9C && sw2 == 0x02) {
    snprintf(note, cap, "Wrong PIN.");
    if (ask_pin)
      *ask_pin = true;
    return;
  }
  if (sw1 == 0x9C && sw2 == 0x06) {
    snprintf(note, cap, "The card still wants the PIN.");
    if (ask_pin)
      *ask_pin = true;
    return;
  }
  if (sw1 == 0x9C && sw2 == 0x0C) {
    snprintf(note, cap, "PIN is blocked.");
    return;
  }
  if (sw1 == 0x9C && sw2 == 0x04) {
    snprintf(note, cap, "The card is not set up.");
    return;
  }
  if (sw1 == 0x9C && sw2 == 0x01) {
    snprintf(note, cap, "The card is full.");
    return;
  }
  if (extra && extra(note, cap, sw1, sw2))
    return;
  if (sw1 == 0x9C && sw2 >= 0x20 && sw2 <= 0x23) {
    snprintf(note, cap, "The secure session was rejected.");
    return;
  }
  snprintf(note, cap, "%s (SW %02X%02X).", what ? what : "Command failed", sw1,
           sw2);
}

bool smartcard_flow_send(sec1210_err_t *io_err, uint8_t *sw1, uint8_t *sw2,
                         const uint8_t *apdu, size_t apdu_len, uint8_t *resp,
                         size_t resp_cap, size_t *resp_len) {
  *io_err = seedkeeper_session_transmit(apdu, apdu_len, resp, resp_cap,
                                        resp_len, sw1, sw2);
  return smartcard_flow_status_ok(*io_err, *sw1, *sw2);
}

/* GET_STATUS is answered in the clear. A card that is not set up refuses
 * every command but SETUP, so stop before the session and the PIN. An
 * applet that does not answer it is let through. */
static bool card_set_up(smartcard_flow_t *flow) {
  uint8_t apdu[8];
  uint8_t resp[64];
  size_t resp_len = 0;
  uint8_t s1 = 0, s2 = 0;
  size_t apdu_len = seedkeeper_apdu_card_status(apdu, sizeof(apdu));
  sec1210_err_t err =
      sec1210_transmit(apdu, apdu_len, resp, sizeof(resp), &resp_len, &s1, &s2);
  seedkeeper_card_status_t status;
  bool parsed = err == SEC1210_OK && s1 == 0x90 && s2 == 0x00 &&
                seedkeeper_card_status_parse(resp, resp_len, &status);
  secure_memzero(resp, sizeof(resp));
  if (!parsed || status.setup_done)
    return true;
  *flow->sw1 = 0x9C;
  *flow->sw2 = 0x04;
  snprintf(flow->note, flow->note_cap, "The card is not set up.");
  return false;
}

void smartcard_flow_open(smartcard_flow_t *flow) {
  *flow->card_present = false;
  *flow->io_err = sec1210_init();
  if (*flow->io_err != SEC1210_OK)
    return;
  *flow->reader_up = true;

  sec1210_card_t card = SEC1210_CARD_ABSENT;
  *flow->io_err = sec1210_slot_status(&card);
  if (*flow->io_err != SEC1210_OK)
    return;
  if (card == SEC1210_CARD_ABSENT) {
    snprintf(flow->note, flow->note_cap, "No card inserted.");
    *flow->io_err = SEC1210_ERR_CARD;
    return;
  }
  *flow->card_present = true;

  /* The applet sometimes fails to generate its session key. One power-cycle
   * covers that. A status word is the card answering, so it is not retried. */
  bool session_failed = false;
  for (int attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0) {
      sec1210_power_off();
      vTaskDelay(pdMS_TO_TICKS(300));
    }

    uint8_t atr[SEC1210_MAX_ATR];
    size_t atr_len = 0;
    *flow->io_err = sec1210_power_on(atr, sizeof(atr), &atr_len);
    if (*flow->io_err != SEC1210_OK)
      continue;

    uint8_t apdu[32];
    uint8_t resp[256];
    size_t resp_len = 0;
    size_t apdu_len = seedkeeper_apdu_select(apdu, sizeof(apdu));
    *flow->io_err = sec1210_transmit(apdu, apdu_len, resp, sizeof(resp),
                                     &resp_len, flow->sw1, flow->sw2);
    secure_memzero(resp, sizeof(resp));
    if (*flow->io_err != SEC1210_OK)
      continue;
    if (!smartcard_flow_status_ok(*flow->io_err, *flow->sw1, *flow->sw2)) {
      if (*flow->sw1 == 0x6A && *flow->sw2 == 0x82)
        snprintf(flow->note, flow->note_cap,
                 "This card has no Seedkeeper applet.");
      else
        smartcard_flow_note_sw(flow->note, flow->note_cap, flow->ask_pin,
                               *flow->sw1, *flow->sw2, "Select failed", NULL);
      return;
    }
    if (!flow->allow_unset && !card_set_up(flow))
      return;
    *flow->io_err = seedkeeper_session_open();
    if (*flow->io_err == SEC1210_OK) {
      *flow->job_ok = true;
      return;
    }
    session_failed = true;
  }
  if (session_failed && !flow->note[0])
    snprintf(flow->note, flow->note_cap, "Could not open a secure session.");
}

void smartcard_flow_verify_pin(smartcard_flow_t *flow, uint8_t *pin,
                               size_t *pin_len, const char *fail_what,
                               smartcard_sw_fn extra) {
  uint8_t apdu[5 + SEEDKEEPER_PIN_MAX];
  uint8_t resp[64];
  size_t resp_len = 0;
  size_t apdu_len =
      seedkeeper_apdu_verify_pin(pin, *pin_len, apdu, sizeof(apdu));
  secure_memzero(pin, SEEDKEEPER_PIN_MAX);
  *pin_len = 0;
  if (!apdu_len) {
    *flow->io_err = SEC1210_ERR_ARG;
    snprintf(flow->note, flow->note_cap, "The PIN is 4 to 16 characters.");
    return;
  }
  *flow->io_err = seedkeeper_session_transmit(
      apdu, apdu_len, resp, sizeof(resp), &resp_len, flow->sw1, flow->sw2);
  secure_memzero(apdu, sizeof(apdu));
  secure_memzero(resp, sizeof(resp));
  if (*flow->io_err != SEC1210_OK)
    return;
  if (smartcard_flow_status_ok(*flow->io_err, *flow->sw1, *flow->sw2))
    *flow->job_ok = true;
  else
    smartcard_flow_note_sw(flow->note, flow->note_cap, flow->ask_pin,
                           *flow->sw1, *flow->sw2, fail_what, extra);
}

static bool import_send(smartcard_flow_t *flow, const uint8_t *apdu,
                        size_t apdu_len, uint8_t *resp, size_t resp_cap,
                        size_t *resp_len, const char *fail_what,
                        smartcard_sw_fn extra) {
  if (!apdu_len) {
    snprintf(flow->note, flow->note_cap, "This secret cannot be stored.");
    return false;
  }
  if (smartcard_flow_send(flow->io_err, flow->sw1, flow->sw2, apdu, apdu_len,
                          resp, resp_cap, resp_len))
    return true;
  if (*flow->io_err == SEC1210_OK)
    smartcard_flow_note_sw(flow->note, flow->note_cap, flow->ask_pin,
                           *flow->sw1, *flow->sw2, fail_what, extra);
  return false;
}

void smartcard_flow_import(smartcard_flow_t *flow, uint8_t type,
                           uint8_t subtype, const char *label,
                           const uint8_t *secret, size_t secret_len,
                           const char *fail_what, smartcard_sw_fn extra) {
  uint8_t digest[32];
  uint8_t header[13 + SEEDKEEPER_LABEL_MAX];
  uint8_t apdu[8 + SEEDKEEPER_IMPORT_CHUNK];
  uint8_t resp[64];
  uint8_t card_fp[4];
  size_t resp_len = 0;
  size_t offset = 0;
  uint16_t sid = 0;

  size_t header_len = seedkeeper_import_header(
      type, subtype, SEEDKEEPER_EXPORT_ALLOWED, label, header, sizeof(header));
  size_t padded = seedkeeper_padded_secret_size(secret_len);
  if (!secret || !secret_len || !header_len || !padded || padded > 0xFFFF ||
      crypto_sha256(secret, secret_len, digest) != CRYPTO_OK) {
    snprintf(flow->note, flow->note_cap, "This secret cannot be stored.");
    goto out;
  }

  size_t apdu_len = seedkeeper_apdu_import_init(
      header, header_len, (uint16_t)padded, apdu, sizeof(apdu));
  if (!import_send(flow, apdu, apdu_len, resp, sizeof(resp), &resp_len,
                   fail_what, extra))
    goto out;
  while (secret_len - offset > SEEDKEEPER_IMPORT_CHUNK) {
    apdu_len = seedkeeper_apdu_import_data(SEEDKEEPER_P2_NEXT, secret + offset,
                                           SEEDKEEPER_IMPORT_CHUNK, apdu,
                                           sizeof(apdu));
    if (!import_send(flow, apdu, apdu_len, resp, sizeof(resp), &resp_len,
                     fail_what, extra))
      goto out;
    offset += SEEDKEEPER_IMPORT_CHUNK;
  }
  apdu_len =
      seedkeeper_apdu_import_data(SEEDKEEPER_P2_FINAL, secret + offset,
                                  secret_len - offset, apdu, sizeof(apdu));
  if (!import_send(flow, apdu, apdu_len, resp, sizeof(resp), &resp_len,
                   fail_what, extra))
    goto out;
  if (!seedkeeper_import_result(resp, resp_len, &sid, card_fp)) {
    snprintf(flow->note, flow->note_cap, "The card reply was incomplete.");
    goto out;
  }
  if (!seedkeeper_fingerprint_equal(card_fp, digest)) {
    apdu_len = seedkeeper_apdu_reset(sid, apdu, sizeof(apdu));
    bool removed = apdu_len &&
                   smartcard_flow_send(flow->io_err, flow->sw1, flow->sw2, apdu,
                                       apdu_len, resp, sizeof(resp), &resp_len);
    if (removed)
      snprintf(flow->note, flow->note_cap,
               "The card stored a different fingerprint, so that secret was "
               "removed.");
    else
      snprintf(flow->note, flow->note_cap,
               "The card stored a different fingerprint (id %u). It is still "
               "on the card.",
               (unsigned)sid);
    goto out;
  }
  *flow->job_ok = true;

out:
  secure_memzero(digest, sizeof(digest));
  secure_memzero(header, sizeof(header));
  secure_memzero(apdu, sizeof(apdu));
  secure_memzero(resp, sizeof(resp));
  secure_memzero(card_fp, sizeof(card_fp));
}

#endif
