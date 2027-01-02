/*
 * Set up a new Seedkeeper.
 *
 * A card fresh from the factory, or from a factory reset, answers every
 * command but SETUP with 9C04. SETUP travels in the secure session like any
 * other command, so the card is paired first and the PIN only reaches a
 * paired card. The PIN is typed twice. The PUK is random and never kept:
 * this is what the Satochip apps do, and it means a blocked PIN leads to a
 * factory reset.
 */

#include "smartcard_setup.h"
#include "smartcard_pair.h"
#include "smartcard_slot.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "smartcard_flow.h"

#include "../../core/crypto_utils.h"
#include "../../core/seedkeeper.h"
#include "../../core/seedkeeper_channel.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "sec1210.h"

#include <stdio.h>
#include <string.h>

#define SETUP_STACK (32 * 1024)

enum { JOB_OPEN, JOB_SETUP, JOB_WATCH };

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
static bool confirming;
static char note[200];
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

static void start_job(int which, const char *status);

static void reader_down(void) { smartcard_flow_reader_down(&reader_up); }

static void chrome(bool on) { smartcard_flow_chrome(back_btn, title, on); }

static void forget_pin(void) {
  secure_memzero(pin, sizeof(pin));
  pin_len = 0;
  confirming = false;
}

static void show_slot(int mark) {
  if (!body)
    return;
  chrome(true);
  if (title)
    lv_label_set_text(title, "Set up card");
  smartcard_slot_show(body, mark);
}

static void show_note(void) {
  smartcard_slot_notes(body);
  chrome(true);
  if (title)
    lv_label_set_text(title, "Set up card");
  lv_obj_clean(body);
  ui_show(body);
  const char *text = note[0] ? note : sec1210_err_str(io_err);
  if (!note[0] && io_err == SEC1210_OK)
    text = "The card did not accept the command.";
  lv_obj_t *label = theme_create_label(body, text, false);
  lv_obj_set_width(label, LV_PCT(100));
  lv_label_set_long_mode(label, LV_LABEL_LONG_WRAP);
}

static bool setup_sw(char *text, size_t cap, uint8_t s1, uint8_t s2) {
  if (s1 == 0x9C && s2 == 0x07) {
    snprintf(text, cap, "This card is already set up.");
    return true;
  }
  if (s1 == 0x9C && s2 == 0x0F) {
    snprintf(text, cap, "The card refused the PIN (4 to 16 characters).");
    return true;
  }
  return false;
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
      .allow_unset = true,
  };
  smartcard_flow_open(&flow);
  if (!job_ok)
    return;

  /* GET_STATUS is answered in the clear and leaves the session alone. Stop
   * here rather than ask for a PIN the card would refuse. */
  uint8_t apdu[8];
  uint8_t resp[64];
  size_t resp_len = 0;
  size_t apdu_len = seedkeeper_apdu_card_status(apdu, sizeof(apdu));
  io_err = sec1210_transmit(apdu, apdu_len, resp, sizeof(resp), &resp_len, &sw1,
                            &sw2);
  seedkeeper_card_status_t status;
  bool parsed = smartcard_flow_status_ok(io_err, sw1, sw2) &&
                seedkeeper_card_status_parse(resp, resp_len, &status);
  secure_memzero(resp, sizeof(resp));
  if (!parsed) {
    job_ok = false;
    if (io_err == SEC1210_OK)
      snprintf(note, sizeof(note), "Card status failed (SW %02X%02X).", sw1,
               sw2);
    return;
  }
  if (status.setup_done) {
    job_ok = false;
    snprintf(note, sizeof(note), "This card is already set up.");
  }
}

static void job_setup(void) {
  uint8_t puk[SEEDKEEPER_PUK_LEN];
  uint8_t apdu[5 + 64];
  uint8_t resp[32];
  size_t resp_len = 0;
  size_t apdu_len = 0;

  if (crypto_random_bytes(puk, sizeof(puk)) != CRYPTO_OK) {
    snprintf(note, sizeof(note), "No randomness for the PUK.");
    goto out;
  }
  apdu_len =
      seedkeeper_apdu_setup(pin, pin_len, puk, sizeof(puk), apdu, sizeof(apdu));
  secure_memzero(puk, sizeof(puk));
  forget_pin();
  if (!apdu_len) {
    io_err = SEC1210_ERR_ARG;
    snprintf(note, sizeof(note), "The PIN is 4 to 16 characters.");
    goto out;
  }
  if (smartcard_flow_send(&io_err, &sw1, &sw2, apdu, apdu_len, resp,
                          sizeof(resp), &resp_len)) {
    job_ok = true;
    goto out;
  }
  if (io_err == SEC1210_OK)
    smartcard_flow_note_sw(note, sizeof(note), NULL, sw1, sw2, "Setup failed",
                           setup_sw);

out:
  secure_memzero(puk, sizeof(puk));
  secure_memzero(apdu, sizeof(apdu));
  secure_memzero(resp, sizeof(resp));
  forget_pin();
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
  if (job == JOB_OPEN)
    job_open();
  else
    job_setup();
}

static void show_pin(void);
static void clear_pin_ui(void);

static void show_pin_after_error(void) {
  if (screen)
    show_pin();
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

static void pair_refused(void) {
  snprintf(note, sizeof(note), "Card not paired. Nothing was sent to it.");
  io_err = SEC1210_OK;
  show_note();
  reader_down();
}

static void start_pin(void) {
  forget_pin();
  show_pin();
}

static void after_open(void) {
  smartcard_flow_spinner_hide(&loading_spinner);
  if (!job_ok) {
    if (strcmp(note, "No card inserted.") == 0) {
      show_slot(SMARTCARD_SLOT_ABSENT);
      start_watch();
      return;
    }
    show_note();
    stop_watch();
    reader_down();
    return;
  }
  stop_watch();
  smartcard_pair_gate(start_pin, pair_refused);
}

static void finished(void *user_data) {
  (void)user_data;
  if (return_callback)
    return_callback();
}

static void after_setup(void) {
  reader_down();
  if (!job_ok) {
    show_note();
    return;
  }
  char message[200];
  snprintf(message, sizeof(message),
           "The card is ready. After %d wrong PINs it can only be reset, "
           "which erases everything on it.",
           SEEDKEEPER_SETUP_PIN_TRIES);
  dialog_show_success("Card set up", message, finished, NULL);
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
      start_job(JOB_OPEN, NULL);
    return;
  }
  if (job == JOB_OPEN)
    after_open();
  else
    after_setup();
}

static void start_job(int which, const char *status) {
  if (running || !body)
    return;
  smartcard_flow_spinner_hide(&loading_spinner);
  job = which;
  if (which == JOB_OPEN) {
    smartcard_slot_reset();
    show_slot(card_present ? SMARTCARD_SLOT_PRESENT : SMARTCARD_SLOT_ABSENT);
    smartcard_flow_spinner_show(screen, &loading_spinner);
  } else if (which != JOB_WATCH) {
    smartcard_slot_notes(body);
    chrome(true);
    if (title)
      lv_label_set_text(title, "Set up card");
    lv_obj_clean(body);
    ui_show(body);
    lv_obj_t *spinner = lv_spinner_create(body);
    theme_apply_spinner(spinner);
    lv_obj_set_size(spinner, 96, 96);
    lv_spinner_set_anim_params(spinner, 1000, 60);
    theme_create_label(body, status ? status : "", true);
  }
  done = false;
  if (!worker_task_start_io("seedkeeper", SETUP_STACK, worker, &done)) {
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
  if (!confirming) {
    memcpy(pin, text, n);
    pin_len = n;
    confirming = true;
    clear_pin_ui();
    show_pin();
    return;
  }
  bool same = n == pin_len && secure_memcmp(pin, text, n) == 0;
  clear_pin_ui();
  if (!same) {
    forget_pin();
    dialog_show_error_timeout("The PINs do not match.", show_pin_after_error,
                              0);
    return;
  }
  start_job(JOB_SETUP, "Setting up the card...");
}

static void pin_ready(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&defer, pin_submit, 0);
}

static void show_pin(void) {
  chrome(true);
  if (title)
    lv_label_set_text(title, confirming ? "Repeat the PIN" : "Choose a PIN");
  ui_hide(body);
  clear_pin_ui();
  pin_host = lv_obj_create(screen);
  lv_obj_remove_style_all(pin_host);
  lv_obj_set_size(pin_host, LV_PCT(100), LV_PCT(100));
  ui_text_input_create(&pin_input, pin_host, "4 to 16 characters", true,
                       pin_ready);
  ui_text_input_start_on_digits(&pin_input);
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

void smartcard_setup_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(smartcard_setup_destroy);
  return_callback = return_cb;
  screen = theme_create_page_container(parent);
  back_btn = ui_create_back_button(screen, back_cb);
  title = theme_create_page_title(screen, "Set up card");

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
  forget_pin();
  smartcard_slot_reset();
  start_job(JOB_OPEN, NULL);
}

void smartcard_setup_destroy(void) {
  session_cleanup_unregister(smartcard_setup_destroy);
  smartcard_pair_cancel();
  stop_watch();
  smartcard_flow_spinner_hide(&loading_spinner);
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
  if (screen) {
    lv_obj_del(screen);
    screen = NULL;
  }
  body = NULL;
  title = NULL;
  back_btn = NULL;
  return_callback = NULL;
  forget_pin();
}

#else

void smartcard_setup_create(lv_obj_t *parent, void (*return_cb)(void)) {
  (void)parent;
  (void)return_cb;
}

void smartcard_setup_destroy(void) {}

#endif
