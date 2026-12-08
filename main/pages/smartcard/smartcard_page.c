/*
 * Smartcard page for the ESP32-P4-Pico plus the SEC1210 hat.
 * Probes the reader, powers the card, and reports whether a Seedkeeper
 * applet answers. Import continues on its own screen.
 */

#include "smartcard_page.h"
#include "smartcard_add_secret.h"
#include "smartcard_delete.h"
#include "smartcard_import.h"
#include "smartcard_install.h"
#include "smartcard_setup.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "../../core/seedkeeper.h"
#include "../../core/seedkeeper_pairing.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "sec1210.h"

#include <stdio.h>
#include <string.h>

#define PROBE_STACK 16384
#define REPORT_LEN 640

static void (*return_callback)(void) = NULL;
static lv_obj_t *screen = NULL;
static lv_obj_t *body = NULL;
static lv_obj_t *status_label = NULL;
static lv_timer_t *poll_timer = NULL;
static ui_oneshot_t again;
static volatile bool done;
static bool running;
static char report[REPORT_LEN];
static bool offer_import;
static bool offer_setup;
static bool offer_install;
static bool offer_retry;
static lv_timer_t *retry_timer = NULL;
static int retry_countdown = 0;
static lv_obj_t *retry_label = NULL;

static void append(size_t *used, const char *line) {
  if (*used >= REPORT_LEN)
    return;
  int n = snprintf(report + *used, REPORT_LEN - *used, "%s%s",
                   *used ? "\n" : "", line);
  if (n > 0)
    *used +=
        (size_t)n < REPORT_LEN - *used ? (size_t)n : REPORT_LEN - *used - 1;
}

static void hex_line(char *dst, size_t cap, const char *prefix,
                     const uint8_t *bytes, size_t len) {
  size_t used = 0;
  int n = snprintf(dst, cap, "%s", prefix);
  if (n < 0)
    return;
  used = (size_t)n;
  for (size_t i = 0; i < len && used + 3 < cap; i++) {
    n = snprintf(dst + used, cap - used, "%02X", bytes[i]);
    if (n < 0)
      return;
    used += (size_t)n;
  }
}

static void probe(void) {
  size_t used = 0;
  report[0] = '\0';
  offer_import = false;
  offer_setup = false;
  offer_install = false;
  offer_retry = false;

  sec1210_err_t err = sec1210_init();
  if (err != SEC1210_OK) {
    append(&used, sec1210_err_str(err));
    offer_retry = true;
    done = true;
    return;
  }

  sec1210_card_t card = SEC1210_CARD_ABSENT;
  err = sec1210_slot_status(&card);
  if (err != SEC1210_OK) {
    append(&used, sec1210_err_str(err));
    sec1210_deinit();
    offer_retry = true;
    done = true;
    return;
  }
  if (card == SEC1210_CARD_ABSENT) {
    append(&used, "Reader answered. No card inserted.");
    sec1210_deinit();
    done = true;
    return;
  }

  uint8_t atr[SEC1210_MAX_ATR];
  size_t atr_len = 0;
  err = sec1210_power_on(atr, sizeof(atr), &atr_len);
  if (err != SEC1210_OK) {
    append(&used, "Card inserted, power-on failed.");
    append(&used, sec1210_err_str(err));
    sec1210_deinit();
    offer_retry = true;
    done = true;
    return;
  }

  char line[96];
  hex_line(line, sizeof(line), "ATR ", atr, atr_len);
  append(&used, line);

  uint8_t apdu[32];
  uint8_t resp[128];
  size_t apdu_len = seedkeeper_apdu_select(apdu, sizeof(apdu));
  size_t resp_len = 0;
  uint8_t sw1 = 0, sw2 = 0;
  err = sec1210_transmit(apdu, apdu_len, resp, sizeof(resp), &resp_len, &sw1,
                         &sw2);
  if (err != SEC1210_OK || sw1 != 0x90 || sw2 != 0x00) {
    if (err != SEC1210_OK) {
      snprintf(line, sizeof(line), "Select failed: %s", sec1210_err_str(err));
      offer_retry = true;
    } else {
      snprintf(line, sizeof(line), "Not a Seedkeeper (SW %02X%02X).", sw1, sw2);
      /* The card answered: a blank JavaCard can take the applet. */
      offer_install = true;
    }
    append(&used, line);
    sec1210_power_off();
    sec1210_deinit();
    done = true;
    return;
  }

  /* GET_STATUS is the one command answered in the clear, so it is the one
   * way to see a card that still needs SETUP. */
  apdu_len = seedkeeper_apdu_card_status(apdu, sizeof(apdu));
  resp_len = 0;
  err = sec1210_transmit(apdu, apdu_len, resp, sizeof(resp), &resp_len, &sw1,
                         &sw2);
  seedkeeper_card_status_t card_status;
  if (err == SEC1210_OK && sw1 == 0x90 && sw2 == 0x00 &&
      seedkeeper_card_status_parse(resp, resp_len, &card_status) &&
      !card_status.setup_done) {
    snprintf(line, sizeof(line), "Seedkeeper %u.%u found. Card is not set up.",
             card_status.applet_major, card_status.applet_minor);
    append(&used, line);
    offer_setup = true;
    if (sec1210_power_off() != SEC1210_OK)
      append(&used, "Card power-off failed.");
    sec1210_deinit();
    done = true;
    return;
  }

  apdu_len = seedkeeper_apdu_status(apdu, sizeof(apdu));
  resp_len = 0;
  err = sec1210_transmit(apdu, apdu_len, resp, sizeof(resp), &resp_len, &sw1,
                         &sw2);
  if (err == SEC1210_OK && sw1 == 0x9C && sw2 == 0x04) {
    append(&used, "Seedkeeper found. Card is not set up.");
    offer_setup = true;
  } else if (err == SEC1210_OK && sw1 == 0x9C && sw2 == 0x20) {
    append(&used, "Seedkeeper found. A secure session is required to import.");
    offer_import = true;
  } else if (err == SEC1210_OK && sw1 == 0x9C && sw2 == 0x06) {
    append(&used, "Seedkeeper found. The card asked for its PIN.");
    offer_import = true;
  } else if (err != SEC1210_OK || sw1 != 0x90 || sw2 != 0x00) {
    snprintf(line, sizeof(line),
             "Seedkeeper found. Status failed (SW %02X%02X).", sw1, sw2);
    if (err != SEC1210_OK)
      snprintf(line, sizeof(line), "Status failed: %s", sec1210_err_str(err));
    append(&used, line);
  } else {
    seedkeeper_status_t status;
    if (!seedkeeper_status_parse(resp, resp_len, &status)) {
      append(&used, "Seedkeeper found. Status was too short.");
    } else {
      snprintf(line, sizeof(line),
               "Seedkeeper. %u secrets, %u of %u bytes free.",
               status.nb_secrets, status.free_memory, status.total_memory);
      append(&used, line);
    }
    offer_import = true;
  }

  if (sec1210_power_off() != SEC1210_OK)
    append(&used, "Card power-off failed.");
  sec1210_deinit();
  done = true;
}

static void start_probe(void);

static void cancel_retry_timer(void) {
  if (retry_timer) {
    lv_timer_del(retry_timer);
    retry_timer = NULL;
  }
  retry_label = NULL;
}

static void countdown_cb(lv_timer_t *timer) {
  (void)timer;
  retry_countdown--;
  if (retry_countdown <= 0) {
    cancel_retry_timer();
    start_probe();
    return;
  }
  if (retry_label) {
    char buf[32];
    snprintf(buf, sizeof(buf), "Retrying in %ds...", retry_countdown);
    lv_label_set_text(retry_label, buf);
  }
}

static void again_cb(lv_timer_t *timer) {
  (void)timer;
  start_probe();
}

static void probe_again_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, again_cb, 0);
}

static void import_back(void) {
  smartcard_import_destroy();
  smartcard_page_show();
}

static void import_now(lv_timer_t *timer) {
  (void)timer;
  smartcard_page_hide();
  smartcard_import_create(lv_screen_active(), import_back, NULL);
}

static void import_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, import_now, 0);
}

static void add_back(void) {
  smartcard_add_secret_destroy();
  smartcard_page_show();
}

static void add_now(lv_timer_t *timer) {
  (void)timer;
  smartcard_page_hide();
  smartcard_add_secret_create(lv_screen_active(), add_back);
}

static void add_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, add_now, 0);
}

static void delete_back(void) {
  smartcard_delete_destroy();
  smartcard_page_show();
}

static void delete_now(lv_timer_t *timer) {
  (void)timer;
  smartcard_page_hide();
  smartcard_delete_create(lv_screen_active(), delete_back);
}

static void delete_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, delete_now, 0);
}

static void setup_back(void) {
  smartcard_setup_destroy();
  smartcard_page_show();
  start_probe();
}

static void setup_now(lv_timer_t *timer) {
  (void)timer;
  smartcard_page_hide();
  smartcard_setup_create(lv_screen_active(), setup_back);
}

static void setup_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, setup_now, 0);
}

static void install_back(void) {
  smartcard_install_destroy();
  smartcard_page_show();
  start_probe();
}

static void install_now(lv_timer_t *timer) {
  (void)timer;
  smartcard_page_hide();
  smartcard_install_create(lv_screen_active(), install_back);
}

static void install_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&again, install_now, 0);
}

static lv_obj_t *forget_button = NULL;

static void forget_answer(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed)
    return;
  if (!seedkeeper_pairing_forget_all()) {
    dialog_show_error_timeout("Could not forget the cards.", NULL, 0);
    return;
  }
  if (forget_button) {
    lv_obj_del(forget_button);
    forget_button = NULL;
  }
  dialog_show_info("Cards forgotten",
                   "The next card you use will ask to be paired.", NULL, NULL,
                   DIALOG_STYLE_FULLSCREEN);
}

static void forget_event(lv_event_t *e) {
  (void)e;
  dialog_show_danger_confirm(
      "Forget every paired Seedkeeper? Each card will ask to be paired "
      "again. The cards themselves are not changed.",
      forget_answer, NULL, DIALOG_STYLE_FULLSCREEN);
}

static void show_report(void) {
  forget_button = NULL;
  lv_obj_clean(body);
  status_label =
      theme_create_label(body, report[0] ? report : "No answer.", false);
  lv_obj_set_width(status_label, LV_PCT(100));
  lv_label_set_long_mode(status_label, LV_LABEL_LONG_WRAP);

  if (offer_setup) {
    lv_obj_t *setup_button =
        theme_create_button(body, "Set up this card", false);
    lv_obj_set_style_margin_top(setup_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(setup_button, setup_event, LV_EVENT_CLICKED, NULL);
  }

  if (offer_install) {
    lv_obj_t *install_button =
        theme_create_button(body, "Install Seedkeeper applet", false);
    lv_obj_set_style_margin_top(install_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(install_button, install_event, LV_EVENT_CLICKED, NULL);
  }

  if (offer_import) {
    lv_obj_t *import_button =
        theme_create_button(body, "Import a secret", false);
    lv_obj_set_style_margin_top(import_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(import_button, import_event, LV_EVENT_CLICKED, NULL);

    lv_obj_t *add_button = theme_create_button(body, "Add a secret", false);
    lv_obj_set_style_margin_top(add_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(add_button, add_event, LV_EVENT_CLICKED, NULL);

    lv_obj_t *delete_button =
        theme_create_button(body, "Delete a secret", false);
    lv_obj_set_style_margin_top(delete_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(delete_button, delete_event, LV_EVENT_CLICKED, NULL);
  }

  if (offer_retry) {
    retry_countdown = 5;
    retry_label = theme_create_label(body, "Retrying in 5s...", false);
    lv_obj_set_width(retry_label, LV_PCT(100));
    retry_timer = lv_timer_create(countdown_cb, 1000, NULL);
  }

  lv_obj_t *button = theme_create_button(body, "Probe again", false);
  lv_obj_set_style_margin_top(button, theme_default_padding(), 0);
  lv_obj_add_event_cb(button, probe_again_event, LV_EVENT_CLICKED, NULL);

  int paired = seedkeeper_pairing_count();
  if (paired > 0) {
    char text[40];
    snprintf(text, sizeof(text), "Forget paired cards (%d)", paired);
    forget_button = theme_create_button(body, text, false);
    lv_obj_set_style_margin_top(forget_button, theme_default_padding(), 0);
    lv_obj_add_event_cb(forget_button, forget_event, LV_EVENT_CLICKED, NULL);
  }
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!done)
    return;
  worker_task_wait();
  running = false;
  lv_timer_del(poll_timer);
  poll_timer = NULL;
  show_report();
}

static void start_probe(void) {
  if (running || !body)
    return;
  cancel_retry_timer();
  forget_button = NULL;
  lv_obj_clean(body);
  lv_obj_t *spinner = lv_spinner_create(body);
  theme_apply_spinner(spinner);
  lv_obj_set_size(spinner, 96, 96);
  lv_spinner_set_anim_params(spinner, 1000, 60);
  status_label = theme_create_label(body, "Talking to the reader...", true);
  report[0] = '\0';
  done = false;
  if (!worker_task_start_io("sec1210", PROBE_STACK, probe, &done)) {
    lv_label_set_text(status_label, "Could not start the probe.");
    return;
  }
  running = true;
  poll_timer = lv_timer_create(poll_cb, 100, NULL);
}

static void back_cb(lv_event_t *e) {
  (void)e;
  if (return_callback)
    return_callback();
}

void smartcard_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(smartcard_page_destroy);
  return_callback = return_cb;
  screen = theme_create_page_container(parent);
  ui_create_back_button(screen, back_cb);
  theme_create_page_title(screen, "Smartcard");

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

  start_probe();
}

void smartcard_page_show(void) { ui_show(screen); }

void smartcard_page_hide(void) { ui_hide(screen); }

void smartcard_page_destroy(void) {
  session_cleanup_unregister(smartcard_page_destroy);
  smartcard_delete_destroy();
  smartcard_import_destroy();
  smartcard_add_secret_destroy();
  smartcard_setup_destroy();
  smartcard_install_destroy();
  ui_oneshot_cancel(&again);
  cancel_retry_timer();
  if (running) {
    worker_task_wait();
    running = false;
  }
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  sec1210_deinit();
  if (screen) {
    lv_obj_del(screen);
    screen = NULL;
  }
  body = NULL;
  forget_button = NULL;
  status_label = NULL;
  return_callback = NULL;
}

#else

void smartcard_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  (void)parent;
  (void)return_cb;
}

void smartcard_page_show(void) {}
void smartcard_page_hide(void) {}
void smartcard_page_destroy(void) {
  smartcard_delete_destroy();
  smartcard_import_destroy();
  smartcard_add_secret_destroy();
  smartcard_setup_destroy();
  smartcard_install_destroy();
}

#endif
