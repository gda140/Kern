/*
 * Save the loaded BIP39 mnemonic onto a Seedkeeper.
 *
 * The card PIN is a 4–16 byte string. A wrong PIN is sent once. The secret
 * is a master seed with the BIP39 subtype, plaintext export allowed, so it
 * can be loaded back. A wallet passphrase is not stored in Kern and blocks
 * the save: the card would not match this wallet.
 */

#include "smartcard_save.h"
#include "smartcard_pair.h"
#include "smartcard_slot.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "smartcard_flow.h"
#include "smartcard_offer.h"

#include "../../core/key.h"
#include "../../core/seedkeeper.h"
#include "../../core/seedkeeper_channel.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "kern_wally.h"
#include "sec1210.h"

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <stdio.h>
#include <string.h>
#include <wally_bip39.h>
#include <wally_crypto.h>

#define SAVE_STACK (48 * 1024)

enum { JOB_CHECK, JOB_OPEN, JOB_PIN, JOB_SAVE, JOB_WATCH };

static void (*return_callback)(void) = NULL;
static lv_obj_t *screen = NULL;
static lv_obj_t *title = NULL;
static lv_obj_t *back_btn = NULL;
static lv_obj_t *body = NULL;
static lv_obj_t *pin_host = NULL;
static lv_timer_t *poll_timer = NULL;
static lv_timer_t *watch_timer = NULL;
static lv_obj_t *loading_spinner = NULL;
static volatile bool card_present;
static ui_oneshot_t defer;
static ui_text_input_t pin_input;
static volatile bool done;
static bool running;
static bool reader_up;
static int job;
static bool job_ok;
static bool ask_pin;
static char note[160];
static char saved_label[16];
static uint8_t pin[SEEDKEEPER_PIN_MAX];
static size_t pin_len;
static sec1210_err_t io_err;
static uint8_t sw1, sw2;

static void stop_watch(void) {
  if (!watch_timer)
    return;
  lv_timer_del(watch_timer);
  watch_timer = NULL;
}

static void show_loading_spinner(void) {
  smartcard_flow_spinner_show(screen, &loading_spinner);
}

static void hide_loading_spinner(void) {
  smartcard_flow_spinner_hide(&loading_spinner);
}

static void start_job(int which, const char *status);

static void reader_down(void) { smartcard_flow_reader_down(&reader_up); }

static void chrome(bool on) { smartcard_flow_chrome(back_btn, title, on); }

static void show_slot(int mark) {
  if (!body)
    return;
  chrome(true);
  if (title)
    lv_label_set_text(title, "Seedkeeper");
  smartcard_slot_show(body, mark);
}

static void show_note(void) {
  smartcard_slot_notes(body);
  chrome(true);
  if (title)
    lv_label_set_text(title, "Seedkeeper");
  lv_obj_clean(body);
  ui_show(body);
  const char *text = note[0] ? note : sec1210_err_str(io_err);
  if (!note[0] && io_err == SEC1210_OK)
    text = "The card did not accept the command.";
  lv_obj_t *label = theme_create_label(body, text, false);
  lv_obj_set_width(label, LV_PCT(100));
  lv_label_set_long_mode(label, LV_LABEL_LONG_WRAP);
}

static void note_sw(const char *what) {
  smartcard_flow_note_sw(note, sizeof(note), &ask_pin, sw1, sw2, what, NULL);
}

static bool entropy_ok(size_t n) {
  return n == 16 || n == 20 || n == 24 || n == 28 || n == 32;
}

static bool send_apdu(const uint8_t *apdu, size_t apdu_len, uint8_t *resp,
                      size_t resp_cap, size_t *resp_len) {
  return smartcard_flow_send(&io_err, &sw1, &sw2, apdu, apdu_len, resp,
                             resp_cap, resp_len);
}

static void job_check(void) {
  char *mnemonic = NULL;
  if (!key_get_mnemonic(&mnemonic)) {
    snprintf(note, sizeof(note), "No seed is loaded.");
    return;
  }
  char loaded[9];
  char plain[9];
  bool same = key_get_fingerprint_hex(loaded) &&
              key_mnemonic_passphrase_fingerprint_hex(mnemonic, NULL, plain) &&
              strcmp(loaded, plain) == 0;
  SECURE_FREE_STRING(mnemonic);
  if (!same) {
    snprintf(note, sizeof(note),
             "This wallet uses a passphrase. Kern does not keep it, so the "
             "card would not match.");
    return;
  }
  job_ok = true;
}

static void job_open(void) {
  smartcard_flow_t flow = {
      .io_err = &io_err,
      .sw1 = &sw1,
      .sw2 = &sw2,
      .note = note,
      .note_cap = sizeof(note),
      .ask_pin = &ask_pin,
      .reader_up = &reader_up,
      .card_present = &card_present,
      .job_ok = &job_ok,
  };
  smartcard_flow_open(&flow);
}

static void job_pin(void) {
  smartcard_flow_t flow = {
      .io_err = &io_err,
      .sw1 = &sw1,
      .sw2 = &sw2,
      .note = note,
      .note_cap = sizeof(note),
      .ask_pin = &ask_pin,
      .reader_up = &reader_up,
      .card_present = &card_present,
      .job_ok = &job_ok,
  };
  smartcard_flow_verify_pin(&flow, pin, &pin_len, "PIN failed", NULL);
}

static void job_save(void) {
  char *mnemonic = NULL;
  unsigned char entropy[32];
  unsigned char seed[BIP39_SEED_LEN_512];
  uint8_t secret[160];
  uint8_t digest[32];
  uint8_t header[13 + SEEDKEEPER_LABEL_MAX];
  uint8_t apdu[8 + SEEDKEEPER_IMPORT_CHUNK];
  uint8_t resp[64];
  size_t secret_len = 0;
  size_t header_len = 0;
  size_t padded = 0;
  size_t apdu_len = 0;
  size_t resp_len = 0;
  size_t offset = 0;
  uint16_t sid = 0;
  uint8_t card_fp[4];
  char loaded[9];

  if (!key_get_mnemonic(&mnemonic) || !key_get_fingerprint_hex(loaded)) {
    snprintf(note, sizeof(note), "No seed is loaded.");
    goto out;
  }
  snprintf(saved_label, sizeof(saved_label), "Kern %s", loaded);

  size_t entropy_len = 0;
  if (kern_bip39_mnemonic_to_bytes(NULL, mnemonic, entropy, sizeof(entropy),
                                   &entropy_len) != WALLY_OK ||
      !entropy_ok(entropy_len) ||
      kern_bip39_mnemonic_to_seed512(mnemonic, NULL, seed, sizeof(seed)) !=
          WALLY_OK) {
    snprintf(note, sizeof(note), "This seed cannot be encoded.");
    goto out;
  }
  SECURE_FREE_STRING(mnemonic);

  secret_len =
      seedkeeper_secret_encode_bip39(seed, sizeof(seed), entropy, entropy_len,
                                     NULL, 0, secret, sizeof(secret));
  secure_memzero(seed, sizeof(seed));
  secure_memzero(entropy, sizeof(entropy));
  if (!secret_len ||
      wally_sha256(secret, secret_len, digest, sizeof(digest)) != WALLY_OK) {
    snprintf(note, sizeof(note), "This seed cannot be encoded.");
    goto out;
  }

  header_len = seedkeeper_import_header(
      SEEDKEEPER_TYPE_MASTER_SEED, SEEDKEEPER_SUBTYPE_BIP39,
      SEEDKEEPER_EXPORT_ALLOWED, saved_label, header, sizeof(header));
  padded = seedkeeper_padded_secret_size(secret_len);
  if (!header_len || !padded || padded > 0xFFFF) {
    snprintf(note, sizeof(note), "This seed cannot be encoded.");
    goto out;
  }
  apdu_len = seedkeeper_apdu_import_init(header, header_len, (uint16_t)padded,
                                         apdu, sizeof(apdu));
  if (!apdu_len) {
    snprintf(note, sizeof(note), "This seed cannot be encoded.");
    goto out;
  }
  if (!send_apdu(apdu, apdu_len, resp, sizeof(resp), &resp_len)) {
    if (io_err == SEC1210_OK)
      note_sw("Save failed");
    goto out;
  }

  while (secret_len - offset > SEEDKEEPER_IMPORT_CHUNK) {
    apdu_len = seedkeeper_apdu_import_data(SEEDKEEPER_P2_NEXT, secret + offset,
                                           SEEDKEEPER_IMPORT_CHUNK, apdu,
                                           sizeof(apdu));
    if (!apdu_len) {
      snprintf(note, sizeof(note), "This seed cannot be encoded.");
      goto out;
    }
    if (!send_apdu(apdu, apdu_len, resp, sizeof(resp), &resp_len)) {
      if (io_err == SEC1210_OK)
        note_sw("Save failed");
      goto out;
    }
    offset += SEEDKEEPER_IMPORT_CHUNK;
  }
  apdu_len =
      seedkeeper_apdu_import_data(SEEDKEEPER_P2_FINAL, secret + offset,
                                  secret_len - offset, apdu, sizeof(apdu));
  if (!apdu_len) {
    snprintf(note, sizeof(note), "This seed cannot be encoded.");
    goto out;
  }
  if (!send_apdu(apdu, apdu_len, resp, sizeof(resp), &resp_len)) {
    if (io_err == SEC1210_OK)
      note_sw("Save failed");
    goto out;
  }
  if (!seedkeeper_import_result(resp, resp_len, &sid, card_fp)) {
    snprintf(note, sizeof(note), "The card reply was incomplete.");
    goto out;
  }
  if (!seedkeeper_fingerprint_equal(card_fp, digest)) {
    apdu_len = seedkeeper_apdu_reset(sid, apdu, sizeof(apdu));
    bool removed =
        apdu_len && send_apdu(apdu, apdu_len, resp, sizeof(resp), &resp_len);
    if (removed)
      snprintf(note, sizeof(note),
               "The card stored a different fingerprint, so that secret was "
               "removed.");
    else
      snprintf(note, sizeof(note),
               "The card stored a different fingerprint (id %u). It is still "
               "on the card.",
               (unsigned)sid);
    goto out;
  }

  snprintf(note, sizeof(note), "Saved as %s.", saved_label);
  job_ok = true;

out:
  SECURE_FREE_STRING(mnemonic);
  secure_memzero(entropy, sizeof(entropy));
  secure_memzero(seed, sizeof(seed));
  secure_memzero(secret, sizeof(secret));
  secure_memzero(digest, sizeof(digest));
  secure_memzero(header, sizeof(header));
  secure_memzero(apdu, sizeof(apdu));
  secure_memzero(resp, sizeof(resp));
  secure_memzero(card_fp, sizeof(card_fp));
}

static void job_watch(void) {
  card_present = false;
  if (!reader_up) {
    io_err = sec1210_init();
    if (io_err != SEC1210_OK)
      return;
    reader_up = true;
  }
  sec1210_card_t card = SEC1210_CARD_ABSENT;
  io_err = sec1210_slot_status(&card);
  card_present = io_err == SEC1210_OK && card != SEC1210_CARD_ABSENT;
}

static void worker(void) {
  if (job == JOB_WATCH) {
    job_watch();
    return;
  }
  job_ok = false;
  ask_pin = false;
  note[0] = '\0';
  sw1 = 0;
  sw2 = 0;
  io_err = SEC1210_OK;
  if (job == JOB_CHECK)
    job_check();
  else if (job == JOB_OPEN)
    job_open();
  else if (job == JOB_PIN)
    job_pin();
  else
    job_save();
}

static void show_pin(void);
static void clear_pin_ui(void);

/* The keyboard is a later sibling and would cover the error modal. */
static void show_pin_after_error(void) {
  if (screen)
    show_pin();
}

static void after_check(void) {
  if (!job_ok) {
    show_note();
    return;
  }
  start_job(JOB_OPEN, "Opening a secure session...");
}

static void watch_tick(lv_timer_t *timer) {
  (void)timer;
  if (!screen || running)
    return;
  start_job(JOB_WATCH, NULL);
}

static void start_watch(void) {
  if (watch_timer || !screen)
    return;
  watch_timer = lv_timer_create(watch_tick, 500, NULL);
}

/* The card is not paired: nothing, not even its PIN, was sent to it. */
static void pair_refused(void) {
  snprintf(note, sizeof(note), "Card not paired. Its PIN was not sent.");
  io_err = SEC1210_OK;
  show_note();
  reader_down();
}

/* After an install or a setup from the error note: try the card again. */
static void reopen(void) { start_job(JOB_OPEN, "Opening a secure session..."); }

static void after_open(void) {
  hide_loading_spinner();
  if (!job_ok) {
    if (strcmp(note, "No card inserted.") == 0) {
      show_slot(SMARTCARD_SLOT_ABSENT);
      start_watch();
      return;
    }
    show_note();
    smartcard_offer_add(body, screen, sw1, sw2, reopen);
    stop_watch();
    reader_down();
    return;
  }
  stop_watch();
  smartcard_pair_gate(show_pin, pair_refused);
}

static void after_pin(void) {
  if (ask_pin) {
    clear_pin_ui();
    dialog_show_error_timeout(note, show_pin_after_error, 0);
    return;
  }
  if (!job_ok) {
    show_note();
    if (io_err != SEC1210_OK || (sw1 == 0x9C && sw2 == 0x0C))
      reader_down();
    return;
  }
  start_job(JOB_SAVE, "Writing the seed...");
}

static void after_save(void) {
  if (ask_pin) {
    clear_pin_ui();
    dialog_show_error_timeout(note, show_pin_after_error, 0);
    return;
  }
  show_note();
  reader_down();
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!done) {
    if (job == JOB_OPEN && card_present)
      show_slot(SMARTCARD_SLOT_PRESENT);
    return;
  }
  worker_task_wait();
  running = false;
  lv_timer_del(poll_timer);
  poll_timer = NULL;
  if (job == JOB_WATCH) {
    if (card_present && screen)
      start_job(JOB_OPEN, "Opening a secure session...");
    return;
  }
  if (job == JOB_CHECK)
    after_check();
  else if (job == JOB_OPEN)
    after_open();
  else if (job == JOB_PIN)
    after_pin();
  else
    after_save();
}

static void start_job(int which, const char *status) {
  if (running || !body)
    return;
  hide_loading_spinner();
  job = which;
  if (which == JOB_OPEN) {
    smartcard_slot_reset();
    show_slot(card_present ? SMARTCARD_SLOT_PRESENT : SMARTCARD_SLOT_ABSENT);
    show_loading_spinner();
  } else if (which != JOB_WATCH) {
    smartcard_slot_notes(body);
    chrome(true);
    if (title)
      lv_label_set_text(title, "Seedkeeper");
    lv_obj_clean(body);
    ui_show(body);
    lv_obj_t *spinner = lv_spinner_create(body);
    theme_apply_spinner(spinner);
    lv_obj_set_size(spinner, 96, 96);
    lv_spinner_set_anim_params(spinner, 1000, 60);
    theme_create_label(body, status ? status : "", true);
  }
  done = false;
  if (!worker_task_start_io("seedkeeper", SAVE_STACK, worker, &done)) {
    smartcard_slot_notes(body);
    lv_obj_clean(body);
    theme_create_label(body, "Could not start the card task.", true);
    return;
  }
  running = true;
  poll_timer = lv_timer_create(poll_cb, 100, NULL);
}

static void clear_pin_ui(void) {
  ui_text_input_destroy(&pin_input);
  if (pin_host) {
    lv_obj_del(pin_host);
    pin_host = NULL;
  }
}

static void pin_submit(lv_timer_t *timer) {
  (void)timer;
  if (running || !pin_input.textarea)
    return;
  const char *text = lv_textarea_get_text(pin_input.textarea);
  size_t n = text ? strlen(text) : 0;
  if (n < SEEDKEEPER_PIN_MIN || n > SEEDKEEPER_PIN_MAX) {
    dialog_show_error_timeout("The PIN is 4 to 16 characters.", NULL, 0);
    return;
  }
  memcpy(pin, text, n);
  pin_len = n;
  clear_pin_ui();
  start_job(JOB_PIN, "Checking the PIN...");
}

static void pin_ready(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&defer, pin_submit, 0);
}

static void show_pin(void) {
  chrome(true);
  if (title)
    lv_label_set_text(title, "Card PIN");
  ui_hide(body);
  clear_pin_ui();
  pin_host = lv_obj_create(screen);
  lv_obj_remove_style_all(pin_host);
  lv_obj_set_size(pin_host, LV_PCT(100), LV_PCT(100));
  ui_text_input_create(&pin_input, pin_host, "4 to 16 characters", true,
                       pin_ready);
  lv_textarea_set_max_length(pin_input.textarea, SEEDKEEPER_PIN_MAX);
  if (back_btn)
    lv_obj_move_foreground(back_btn);
  if (title)
    lv_obj_move_foreground(title);
}

static void back_cb(lv_event_t *e) {
  (void)e;
  if (return_callback)
    return_callback();
}

void smartcard_save_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(smartcard_save_destroy);
  return_callback = return_cb;
  screen = theme_create_page_container(parent);
  back_btn = ui_create_back_button(screen, back_cb);
  title = theme_create_page_title(screen, "Seedkeeper");

  int32_t top = theme_corner_button_height() + theme_default_padding();
  body = theme_create_page_container(screen);
  lv_obj_set_size(body, LV_PCT(100), theme_screen_height() - top);
  lv_obj_align(body, LV_ALIGN_BOTTOM_MID, 0, 0);
  lv_obj_set_style_pad_all(body, theme_default_padding(), 0);
  lv_obj_set_style_pad_gap(body, theme_small_padding(), 0);
  lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(body, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_add_flag(body, LV_OBJ_FLAG_SCROLLABLE);

  card_present = false;
  smartcard_slot_reset();
  start_job(JOB_CHECK, "Checking this seed...");
}

void smartcard_save_destroy(void) {
  session_cleanup_unregister(smartcard_save_destroy);
  smartcard_pair_cancel();
  stop_watch();
  hide_loading_spinner();
  smartcard_slot_reset();
  ui_oneshot_cancel(&defer);
  if (running) {
    worker_task_wait();
    running = false;
  }
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  clear_pin_ui();
  reader_down();
  smartcard_offer_cancel(screen);
  if (screen) {
    lv_obj_del(screen);
    screen = NULL;
  }
  body = NULL;
  title = NULL;
  back_btn = NULL;
  return_callback = NULL;
  secure_memzero(pin, sizeof(pin));
  pin_len = 0;
  secure_memzero(saved_label, sizeof(saved_label));
}

#else

void smartcard_save_create(lv_obj_t *parent, void (*return_cb)(void)) {
  (void)parent;
  (void)return_cb;
}

void smartcard_save_destroy(void) {}

#endif
