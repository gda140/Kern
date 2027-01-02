/*
 * Add a secret to a Seedkeeper from the Smartcard page.
 *
 * The secret is a passphrase or any password, typed twice, then given a
 * label. When a seed is loaded the label defaults to "Passphrase
 * <fingerprint>", the wallet that seed opens with it, and the confirmation
 * shows that fingerprint; nothing requires it to be the loaded wallet. The
 * card stores it as a Password (type 0x90) in Satochip-Utils' layout,
 * length || secret, plaintext export allowed, so the passphrase page's
 * "From Seedkeeper" and Satochip-Utils both read it back.
 */

#include "smartcard_add_secret.h"
#include "smartcard_pair.h"
#include "smartcard_slot.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "smartcard_flow.h"
#include "smartcard_offer.h"

#include "../../core/key.h"
#include "../../core/seedkeeper.h"
#include "../../core/seedkeeper_channel.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "sec1210.h"

#include <stdio.h>
#include <string.h>

#define SAVE_STACK (48 * 1024)

enum { JOB_OPEN, JOB_PIN, JOB_SAVE, JOB_WATCH };

static void (*return_callback)(void) = NULL;
static lv_obj_t *screen = NULL;
static lv_obj_t *title = NULL;
static lv_obj_t *back_btn = NULL;
static lv_obj_t *body = NULL;
static lv_obj_t *input_host = NULL;
static lv_timer_t *poll_timer = NULL;
static lv_timer_t *watch_timer = NULL;
static lv_obj_t *loading_spinner = NULL;
static volatile bool card_present;
static ui_oneshot_t defer;
static ui_text_input_t text_input;
static volatile bool done;
static bool running;
static bool reader_up;
static int job;
static bool job_ok;
static bool ask_pin;
static char note[160];
static char saved_label[SEEDKEEPER_LABEL_MAX + 1];
static uint8_t pin[SEEDKEEPER_PIN_MAX];
static size_t pin_len;
/* The secret between typing and saving. Wiped once stored, on a mismatch,
 * and on destroy. */
static uint8_t pass[SEEDKEEPER_PASSWORD_MAX];
static size_t pass_len;
static enum { ENTER_PASS, REPEAT_PASS, ENTER_LABEL, ENTER_PIN } entry;
static sec1210_err_t io_err;
static uint8_t sw1, sw2;

static void start_job(int which, const char *status);
static void show_entry(void);
static void clear_input_ui(void);

static void forget_pass(void) {
  secure_memzero(pass, sizeof(pass));
  pass_len = 0;
}

static void stop_watch(void) {
  if (!watch_timer)
    return;
  lv_timer_del(watch_timer);
  watch_timer = NULL;
}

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

static smartcard_flow_t flow_for_job(void) {
  return (smartcard_flow_t){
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
}

static void job_open(void) {
  smartcard_flow_t flow = flow_for_job();
  smartcard_flow_open(&flow);
}

static void job_pin(void) {
  smartcard_flow_t flow = flow_for_job();
  smartcard_flow_verify_pin(&flow, pin, &pin_len, "PIN failed", NULL);
}

static void job_save(void) {
  uint8_t secret[1 + SEEDKEEPER_PASSWORD_MAX];
  size_t secret_len =
      seedkeeper_secret_encode_password(pass, pass_len, secret, sizeof(secret));
  if (!secret_len) {
    snprintf(note, sizeof(note), "This secret cannot be stored.");
    secure_memzero(secret, sizeof(secret));
    return;
  }
  smartcard_flow_t flow = flow_for_job();
  smartcard_flow_import(&flow, SEEDKEEPER_TYPE_PASSWORD,
                        SEEDKEEPER_SUBTYPE_DEFAULT, saved_label, secret,
                        secret_len, "Save failed", NULL);
  secure_memzero(secret, sizeof(secret));
  if (job_ok) {
    forget_pass();
    snprintf(note, sizeof(note), "Saved as %s.", saved_label);
  }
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
  else if (job == JOB_PIN)
    job_pin();
  else
    job_save();
}

/* --- Card steps --- */

static void entry_after_error(void) {
  if (screen)
    show_entry();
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
  forget_pass();
  snprintf(note, sizeof(note), "Card not paired. Its PIN was not sent.");
  io_err = SEC1210_OK;
  show_note();
  reader_down();
}

static void ask_card_pin(void) {
  entry = ENTER_PIN;
  show_entry();
}

static void reopen(void) { start_job(JOB_OPEN, "Opening a secure session..."); }

static void after_open(void) {
  smartcard_flow_spinner_hide(&loading_spinner);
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
  smartcard_pair_gate(ask_card_pin, pair_refused);
}

static void after_pin(void) {
  if (ask_pin) {
    clear_input_ui();
    dialog_show_error_timeout(note, entry_after_error, 0);
    return;
  }
  if (!job_ok) {
    /* No retry from this note, so the typed secret has no further use. */
    forget_pass();
    show_note();
    if (io_err != SEC1210_OK || (sw1 == 0x9C && sw2 == 0x0C))
      reader_down();
    return;
  }
  start_job(JOB_SAVE, "Writing the secret...");
}

static void after_save(void) {
  if (ask_pin) {
    clear_input_ui();
    dialog_show_error_timeout(note, entry_after_error, 0);
    return;
  }
  forget_pass();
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
  if (job == JOB_OPEN)
    after_open();
  else if (job == JOB_PIN)
    after_pin();
  else
    after_save();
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

/* --- Secret entry --- */

static void confirm_answer(bool confirmed, void *user_data) {
  (void)user_data;
  if (!screen)
    return;
  if (!confirmed) {
    forget_pass();
    entry = ENTER_PASS;
    show_entry();
    return;
  }
  reopen();
}

/* The fingerprint the loaded seed gives with this secret as passphrase, or
 * false if no seed is loaded. */
static bool fingerprint_with(char with[9], char loaded[9]) {
  char *mnemonic = NULL;
  char text[SEEDKEEPER_PASSWORD_MAX + 1];
  if (!key_is_loaded())
    return false;
  memcpy(text, pass, pass_len);
  text[pass_len] = '\0';
  bool ok = key_get_mnemonic(&mnemonic) && key_get_fingerprint_hex(loaded) &&
            key_mnemonic_passphrase_fingerprint_hex(mnemonic, text, with);
  SECURE_FREE_STRING(mnemonic);
  secure_memzero(text, sizeof(text));
  return ok;
}

static void confirm_save(void) {
  char loaded[9];
  char with[9];
  char prompt[320];
  int n = snprintf(prompt, sizeof(prompt),
                   "Save this secret on the card as "
                   "\"%s\"?",
                   saved_label);
  if (n > 0 && (size_t)n < sizeof(prompt) && fingerprint_with(with, loaded)) {
    lv_color32_t c = lv_color_to_32(highlight_color(), LV_OPA_COVER);
    uint32_t highlight = (c.red << 16) | (c.green << 8) | c.blue;
    snprintf(prompt + n, sizeof(prompt) - (size_t)n,
             "\n\nAs a passphrase of the loaded seed it "
             "opens:\n#%06X " ICON_FINGERPRINT " %s#%s",
             (unsigned)highlight, with,
             strcmp(loaded, with) == 0 ? "\n(the loaded wallet)" : "");
  }
  dialog_show_confirm(prompt, confirm_answer, NULL, DIALOG_STYLE_FULLSCREEN);
}

static void default_label(void) {
  char loaded[9];
  char with[9];
  if (fingerprint_with(with, loaded))
    snprintf(saved_label, sizeof(saved_label), "Passphrase %s", with);
  else
    snprintf(saved_label, sizeof(saved_label), "Passphrase");
}

static void clear_input_ui(void) {
  ui_text_input_destroy(&text_input);
  if (input_host) {
    lv_obj_del(input_host);
    input_host = NULL;
  }
}

static void entry_submit(lv_timer_t *timer) {
  (void)timer;
  if (running || !text_input.textarea)
    return;
  const char *text = lv_textarea_get_text(text_input.textarea);
  size_t n = text ? strlen(text) : 0;

  if (entry == ENTER_PIN) {
    if (n < SEEDKEEPER_PIN_MIN || n > SEEDKEEPER_PIN_MAX) {
      dialog_show_error_timeout("The PIN is 4 to 16 characters.", NULL, 0);
      return;
    }
    memcpy(pin, text, n);
    pin_len = n;
    clear_input_ui();
    start_job(JOB_PIN, "Checking the PIN...");
    return;
  }

  if (entry == ENTER_LABEL) {
    if (n == 0 || n > SEEDKEEPER_LABEL_MAX) {
      dialog_show_error_timeout("The label is 1 to 64 bytes.", NULL, 0);
      return;
    }
    memcpy(saved_label, text, n);
    saved_label[n] = '\0';
    clear_input_ui();
    confirm_save();
    return;
  }

  if (n == 0 || n > SEEDKEEPER_PASSWORD_MAX) {
    dialog_show_error_timeout("The secret is 1 to 255 bytes.", NULL, 0);
    return;
  }
  if (entry == ENTER_PASS) {
    memcpy(pass, text, n);
    pass_len = n;
    entry = REPEAT_PASS;
    clear_input_ui();
    show_entry();
    return;
  }
  bool same = n == pass_len && secure_memcmp(pass, text, n) == 0;
  clear_input_ui();
  if (!same) {
    forget_pass();
    entry = ENTER_PASS;
    dialog_show_error_timeout("The two entries do not match.",
                              entry_after_error, 0);
    return;
  }
  default_label();
  entry = ENTER_LABEL;
  show_entry();
}

static void entry_ready(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&defer, entry_submit, 0);
}

static void show_entry(void) {
  static const char *const titles[] = {
      [ENTER_PASS] = "New secret",
      [REPEAT_PASS] = "Repeat it",
      [ENTER_LABEL] = "Label",
      [ENTER_PIN] = "Card PIN",
  };
  static const char *const hints[] = {
      [ENTER_PASS] = "Passphrase or password",
      [REPEAT_PASS] = "The same again",
      [ENTER_LABEL] = "Name shown on the card",
      [ENTER_PIN] = "4 to 16 characters",
  };
  chrome(true);
  if (title)
    lv_label_set_text(title, titles[entry]);
  ui_hide(body);
  clear_input_ui();
  input_host = lv_obj_create(screen);
  lv_obj_remove_style_all(input_host);
  lv_obj_set_size(input_host, LV_PCT(100), LV_PCT(100));
  bool is_label = entry == ENTER_LABEL;
  ui_text_input_create(&text_input, input_host, hints[entry], !is_label,
                       entry_ready);
  if (entry == ENTER_PIN)
    ui_text_input_start_on_digits(&text_input);
  lv_textarea_set_max_length(text_input.textarea,
                             entry == ENTER_PIN ? SEEDKEEPER_PIN_MAX
                             : is_label         ? SEEDKEEPER_LABEL_MAX
                                                : SEEDKEEPER_PASSWORD_MAX);
  if (is_label)
    lv_textarea_set_text(text_input.textarea, saved_label);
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

void smartcard_add_secret_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(smartcard_add_secret_destroy);
  return_callback = return_cb;
  screen = theme_create_page_container(parent);
  back_btn = ui_create_back_button(screen, back_cb);
  title = theme_create_page_title(screen, "New secret");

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
  forget_pass();
  smartcard_slot_reset();
  entry = ENTER_PASS;
  show_entry();
}

void smartcard_add_secret_destroy(void) {
  session_cleanup_unregister(smartcard_add_secret_destroy);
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
  clear_input_ui();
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
  forget_pass();
  secure_memzero(saved_label, sizeof(saved_label));
}

#else

void smartcard_add_secret_create(lv_obj_t *parent, void (*return_cb)(void)) {
  (void)parent;
  (void)return_cb;
}

void smartcard_add_secret_destroy(void) {}

#endif
