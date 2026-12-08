/*
 * Install the Seedkeeper applet on a blank JavaCard.
 *
 * The .cap file comes from the SD card. Kern shows its SHA-256 for the user
 * to check against the Seedkeeper release, and refuses a file whose
 * package or applet AID is not Seedkeeper's: setup and pairing then work
 * on the result. A modified applet could leak every secret stored on the
 * card later, so the hash check is the user's to make, and the screen says
 * so.
 *
 * The card manager is opened with the default test keys (40..4F) that
 * blank J3H145 (SCP02) and J3R180 (SCP03) cards ship with. gp_install
 * stops before authenticating if the card uses other keys, and never
 * deletes an applet.
 */

#include "smartcard_install.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "smartcard_flow.h"

#include "../../core/crypto_utils.h"
#include "../../core/gp.h"
#include "../../core/gp_install.h"
#include "../../core/javacard_cap.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "../shared/sd_file_browser.h"
#include "sd_card.h"
#include "sec1210.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INSTALL_STACK (16 * 1024)
#define CAP_FILE_MAX (256 * 1024)

static const uint8_t SK_PACKAGE[] = {0x53, 0x65, 0x65, 0x64, 0x4B,
                                     0x65, 0x65, 0x70, 0x65, 0x72};
static const uint8_t SK_APPLET[] = {0x53, 0x65, 0x65, 0x64, 0x4B, 0x65,
                                    0x65, 0x70, 0x65, 0x72, 0x00};

static void (*return_callback)(void) = NULL;
static lv_obj_t *screen = NULL;
static lv_obj_t *title = NULL;
static lv_obj_t *back_btn = NULL;
static lv_obj_t *body = NULL;
static lv_obj_t *progress_label = NULL;
static lv_timer_t *poll_timer = NULL;
static ui_oneshot_t defer;
static bool running;
static volatile bool done;
static volatile size_t blocks_done;
static volatile size_t blocks_total;
static jc_cap_t cap;
static bool cap_loaded;
static char file_name[64];
static char hash_text[96];
static char note[320];
static gp_install_result_t result;
static gp_install_report_t report;
static sec1210_err_t io_err;

static void show_browser(void);

/* --- Worker --- */

static bool card_tx(void *ctx, const uint8_t *apdu, size_t apdu_len,
                    uint8_t *resp, size_t resp_cap, size_t *resp_len,
                    uint16_t *sw) {
  (void)ctx;
  uint8_t s1 = 0, s2 = 0;
  io_err = sec1210_transmit(apdu, apdu_len, resp, resp_cap, resp_len, &s1, &s2);
  if (io_err != SEC1210_OK)
    return false;
  *sw = (uint16_t)((s1 << 8) | s2);
  return true;
}

static void on_progress(void *ctx, size_t n, size_t total) {
  (void)ctx;
  blocks_total = total;
  blocks_done = n;
}

static void install_job(void) {
  result = GP_INSTALL_IO;
  memset(&report, 0, sizeof(report));
  note[0] = '\0';
  io_err = sec1210_init();
  if (io_err != SEC1210_OK)
    return;

  sec1210_card_t card = SEC1210_CARD_ABSENT;
  io_err = sec1210_slot_status(&card);
  if (io_err == SEC1210_OK && card == SEC1210_CARD_ABSENT) {
    snprintf(note, sizeof(note), "No card inserted.");
    goto down;
  }
  uint8_t atr[SEC1210_MAX_ATR];
  size_t atr_len = 0;
  if (io_err == SEC1210_OK)
    io_err = sec1210_power_on(atr, sizeof(atr), &atr_len);
  if (io_err != SEC1210_OK)
    goto down;

  gp_keys_t keys;
  uint8_t host[GP_CHALLENGE_LEN];
  memcpy(keys.enc, GP_DEFAULT_KEY, GP_KEY_LEN);
  memcpy(keys.mac, GP_DEFAULT_KEY, GP_KEY_LEN);
  if (crypto_random_bytes(host, sizeof(host)) != CRYPTO_OK) {
    result = GP_INSTALL_ERR;
  } else {
    result = gp_install_applet(card_tx, NULL, &keys, host, &cap, SK_APPLET,
                               sizeof(SK_APPLET), on_progress, NULL, &report);
  }
  secure_memzero(&keys, sizeof(keys));
  secure_memzero(host, sizeof(host));

down:
  if (sec1210_power_off() != SEC1210_OK) {
    /* Deinit below closes the UART either way. */
  }
  sec1210_deinit();
}

/* --- Screens --- */

static void chrome(bool on) { smartcard_flow_chrome(back_btn, title, on); }

static void clean_body(void) {
  chrome(true);
  lv_obj_clean(body);
  progress_label = NULL;
}

static void add_label(const char *text, bool secondary) {
  lv_obj_t *label = theme_create_label(body, text, secondary);
  lv_obj_set_width(label, LV_PCT(100));
  lv_label_set_long_mode(label, LV_LABEL_LONG_WRAP);
}

static void install_event(lv_event_t *e);

static void show_details(void) {
  clean_body();
  lv_label_set_text(title, "Install Seedkeeper");
  char text[200];
  snprintf(text, sizeof(text),
           "%s\nSeedkeeper package %u.%u, %u bytes of code, %u blocks.",
           file_name, cap.package_major, cap.package_minor,
           (unsigned)cap.code_len,
           (unsigned)((cap.load_file_len + GP_LOAD_BLOCK - 1) / GP_LOAD_BLOCK));
  add_label(text, false);
  add_label("SHA-256 of the file:", true);
  add_label(hash_text, false);
  add_label("Check this hash against the Seedkeeper release before going on. "
            "The applet will hold your secrets: a modified one could leak "
            "them. The card must be a blank JavaCard with the default keys.",
            true);
  lv_obj_t *button = theme_create_button(body, "Install on the card", true);
  lv_obj_set_style_margin_top(button, theme_default_padding(), 0);
  lv_obj_add_event_cb(button, install_event, LV_EVENT_CLICKED, NULL);
}

static void finished(void *user_data) {
  (void)user_data;
  if (return_callback)
    return_callback();
}

static void show_result(void) {
  if (result == GP_INSTALL_OK) {
    dialog_show_success("Seedkeeper installed",
                        "Set the card up next: choose its PIN on the "
                        "Smartcard page.",
                        finished, NULL);
    return;
  }
  clean_body();
  lv_label_set_text(title, "Install Seedkeeper");
  if (note[0]) {
    add_label(note, false);
    return;
  }
  if (result == GP_INSTALL_IO) {
    add_label(sec1210_err_str(io_err), false);
    return;
  }
  char text[sizeof(note)];
  int n = snprintf(text, sizeof(text), "%s", gp_install_result_str(result));
  if (report.sw && n > 0 && (size_t)n < sizeof(text))
    snprintf(text + n, sizeof(text) - (size_t)n, " (SW %04X)", report.sw);
  add_label(text, false);
  if (report.blocks)
    add_label("Part of the applet was loaded. A new install attempt starts "
              "over; if it fails, clean the card with GlobalPlatformPro.",
              true);
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!done) {
    if (progress_label && blocks_total) {
      char text[48];
      snprintf(text, sizeof(text), "Loading block %u of %u...",
               (unsigned)blocks_done, (unsigned)blocks_total);
      lv_label_set_text(progress_label, text);
    }
    return;
  }
  worker_task_wait();
  running = false;
  lv_timer_del(poll_timer);
  poll_timer = NULL;
  chrome(true);
  show_result();
}

static void start_install(lv_timer_t *timer) {
  (void)timer;
  if (running || !cap_loaded)
    return;
  clean_body();
  chrome(false);
  lv_obj_t *spinner = lv_spinner_create(body);
  theme_apply_spinner(spinner);
  lv_obj_set_size(spinner, 96, 96);
  lv_spinner_set_anim_params(spinner, 1000, 60);
  progress_label =
      theme_create_label(body, "Opening the card manager...", true);
  add_label("Keep the card in the reader.", true);
  blocks_done = 0;
  blocks_total = 0;
  done = false;
  if (!worker_task_start_io("gp_install", INSTALL_STACK, install_job, &done)) {
    chrome(true);
    add_label("Could not start the card task.", false);
    return;
  }
  running = true;
  poll_timer = lv_timer_create(poll_cb, 100, NULL);
}

static void install_event(lv_event_t *e) {
  (void)e;
  ui_oneshot_start(&defer, start_install, 0);
}

/* --- File choice --- */

static void forget_cap(void) {
  if (cap_loaded)
    jc_cap_free(&cap);
  cap_loaded = false;
  file_name[0] = '\0';
  hash_text[0] = '\0';
}

static bool is_seedkeeper(const jc_cap_t *c) {
  if (!jc_aid_equal(&c->package, SK_PACKAGE, sizeof(SK_PACKAGE)))
    return false;
  for (size_t i = 0; i < c->applet_count; i++)
    if (jc_aid_equal(&c->applets[i], SK_APPLET, sizeof(SK_APPLET)))
      return true;
  return false;
}

static void format_hash(const uint8_t digest[32]) {
  size_t at = 0;
  for (int i = 0; i < 32; i++) {
    at += (size_t)snprintf(hash_text + at, sizeof(hash_text) - at, "%02x%s",
                           digest[i], (i % 2 == 1 && i != 31) ? " " : "");
  }
}

static void on_file(const char *full_path, const char *dir, const char *name) {
  (void)dir;
  forget_cap();
  uint8_t *data = NULL;
  size_t len = 0;
  if (sd_card_read_file(full_path, &data, &len) != ESP_OK || !data ||
      len == 0) {
    free(data);
    dialog_show_error_timeout("Could not read the file.", NULL, 0);
    return;
  }
  uint8_t digest[32];
  jc_cap_result_t r = jc_cap_parse(data, len, &cap);
  bool hashed = crypto_sha256(data, len, digest) == CRYPTO_OK;
  free(data);
  if (r != JC_CAP_OK) {
    dialog_show_error_timeout(jc_cap_result_str(r), NULL, 0);
    return;
  }
  cap_loaded = true;
  if (!hashed || !is_seedkeeper(&cap)) {
    forget_cap();
    dialog_show_error_timeout(hashed ? "This CAP file is not the Seedkeeper "
                                       "applet."
                                     : "Could not hash the file.",
                              NULL, 0);
    return;
  }
  format_hash(digest);
  snprintf(file_name, sizeof(file_name), "%s", name);
  sd_file_browser_hide();
  ui_show(screen);
  show_details();
}

static void browser_back(void) {
  if (return_callback)
    return_callback();
}

static void show_browser(void) {
  forget_cap();
  ui_hide(screen);
  sd_file_browser_show();
}

static void back_cb(lv_event_t *e) {
  (void)e;
  if (running)
    return;
  show_browser();
}

void smartcard_install_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(smartcard_install_destroy);
  return_callback = return_cb;
  screen = theme_create_page_container(parent);
  back_btn = ui_create_back_button(screen, back_cb);
  title = theme_create_page_title(screen, "Install Seedkeeper");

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
  ui_hide(screen);

  sd_file_browser_config_t config = {
      .title = "Seedkeeper .cap",
      .on_file_selected = on_file,
      .return_cb = browser_back,
      .max_file_size = CAP_FILE_MAX,
  };
  sd_file_browser_create(parent, &config);
}

void smartcard_install_destroy(void) {
  session_cleanup_unregister(smartcard_install_destroy);
  ui_oneshot_cancel(&defer);
  if (running) {
    worker_task_wait();
    running = false;
  }
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  sd_file_browser_destroy();
  sec1210_deinit();
  forget_cap();
  if (screen) {
    lv_obj_del(screen);
    screen = NULL;
  }
  body = NULL;
  title = NULL;
  back_btn = NULL;
  progress_label = NULL;
  return_callback = NULL;
}

#else

void smartcard_install_create(lv_obj_t *parent, void (*return_cb)(void)) {
  (void)parent;
  (void)return_cb;
}

void smartcard_install_destroy(void) {}

#endif
