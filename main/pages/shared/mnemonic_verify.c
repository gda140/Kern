// Mnemonic Verify Page - check a new backup, every word in a random order
//
// Each word of the new mnemonic is asked once, in a shuffled order, among
// MNEMONIC_QUIZ_CHOICES candidates. One wrong pick ends the check: the user
// goes back to the word grid to compare it with the backup, and the next
// check starts over. The first question also offers to skip the check, for
// test wallets only, behind a warning.

#include "mnemonic_verify.h"
#include "../../core/crypto_utils.h"
#include "../../core/mnemonic_quiz.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/bip39_filter.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include <stdio.h>
#include <string.h>

static struct {
  lv_obj_t *screen;
  lv_obj_t *position_label;
  lv_obj_t *progress_label;
  lv_obj_t *buttons[MNEMONIC_QUIZ_CHOICES];
  lv_obj_t *button_labels[MNEMONIC_QUIZ_CHOICES];
  lv_obj_t *skip_btn; /* first question only */
  mnemonic_quiz_t quiz;
  uint8_t count;
  uint8_t position; /* the word just asked, for the error message */
  bool locked;      /* a wrong pick is on screen; ignore further taps */
  mnemonic_verify_done_cb done;
} s;

static bool quiz_rng(uint8_t *buf, size_t len) {
  return crypto_random_bytes(buf, len) == CRYPTO_OK;
}

static void finish(bool verified) {
  mnemonic_verify_done_cb cb = s.done;
  s.done = NULL;
  mnemonic_quiz_wipe(&s.quiz);
  if (cb)
    cb(verified);
}

static void show_question(void) {
  char text[32];
  s.position = mnemonic_quiz_position(&s.quiz);
  snprintf(text, sizeof(text), "Word #%u", (unsigned)s.position + 1);
  lv_label_set_text(s.position_label, text);
  snprintf(text, sizeof(text), "%u / %u", (unsigned)s.quiz.step + 1,
           (unsigned)s.count);
  lv_label_set_text(s.progress_label, text);
  for (int i = 0; i < MNEMONIC_QUIZ_CHOICES; i++) {
    const char *w = bip39_filter_get_word(s.quiz.choices[i]);
    lv_label_set_text(s.button_labels[i], w ? w : "?");
  }
  if (s.skip_btn && s.quiz.step > 0)
    ui_hide(s.skip_btn);
}

static void wrong_closed(void) { finish(false); }

static void choice_cb(lv_event_t *e) {
  if (!s.done || s.locked)
    return;
  uint8_t slot = (uint8_t)(uintptr_t)lv_event_get_user_data(e);
  switch (mnemonic_quiz_answer(&s.quiz, slot)) {
  case MNEMONIC_QUIZ_NEXT:
    show_question();
    break;
  case MNEMONIC_QUIZ_DONE:
    finish(true);
    break;
  case MNEMONIC_QUIZ_WRONG: {
    s.locked = true;
    char msg[96];
    snprintf(msg, sizeof(msg),
             "That is not word #%u. Check your backup against the words, "
             "then verify again.",
             (unsigned)s.position + 1);
    dialog_show_error_timeout(msg, wrong_closed, 0);
    break;
  }
  }
}

static void skip_answer(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed && s.done && !s.locked)
    finish(true);
}

static void skip_cb(lv_event_t *e) {
  (void)e;
  if (!s.done || s.locked)
    return;
  dialog_show_danger_confirm(
      "Skip the check? Only for a test wallet: a backup that was never "
      "checked may not restore it.",
      skip_answer, NULL, DIALOG_STYLE_OVERLAY);
}

static void back_cb(lv_event_t *e) {
  (void)e;
  finish(false);
}

void mnemonic_verify_page_create(lv_obj_t *parent, const char words[24][16],
                                 int count, mnemonic_verify_done_cb done) {
  session_cleanup_register(mnemonic_verify_page_destroy);
  secure_memzero(&s, sizeof(s));
  s.done = done;

  uint16_t indices[MNEMONIC_QUIZ_MAX_WORDS];
  bool ok = count > 0 && count <= MNEMONIC_QUIZ_MAX_WORDS;
  for (int i = 0; ok && i < count; i++) {
    int idx = bip39_filter_get_word_index(words[i]);
    ok = idx >= 0;
    indices[i] = ok ? (uint16_t)idx : 0;
  }
  ok = ok && mnemonic_quiz_start(&s.quiz, indices, (size_t)count, quiz_rng);
  secure_memzero(indices, sizeof(indices));
  if (!ok) {
    dialog_show_error_timeout("Could not start the check.", wrong_closed, 0);
    return;
  }
  s.count = (uint8_t)count;

  s.screen = theme_create_page_container(parent);
  ui_create_back_button(s.screen, back_cb);

  lv_obj_t *title = theme_create_page_title(s.screen, "Verify");
  (void)title;

  int32_t pad = theme_default_padding();
  int32_t top = theme_corner_button_height() + pad;

  s.position_label = lv_label_create(s.screen);
  lv_obj_set_style_text_font(s.position_label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(s.position_label, highlight_color(), 0);
  lv_obj_align(s.position_label, LV_ALIGN_TOP_MID, 0, top);

  s.progress_label = lv_label_create(s.screen);
  lv_obj_set_style_text_font(s.progress_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(s.progress_label, secondary_color(), 0);
  lv_obj_align_to(s.progress_label, s.position_label, LV_ALIGN_OUT_BOTTOM_MID,
                  0, theme_small_padding());

  /* Two columns of three: large targets, no scrolling. */
  lv_obj_t *grid = lv_obj_create(s.screen);
  lv_obj_remove_style_all(grid);
  int32_t grid_top = top + 3 * theme_min_touch_size() / 2 + pad;
  int32_t skip_h = theme_min_touch_size();
  lv_obj_set_size(grid, theme_screen_width() - 2 * pad,
                  theme_screen_height() - grid_top - skip_h - 2 * pad);
  lv_obj_align(grid, LV_ALIGN_TOP_MID, 0, grid_top);
  lv_obj_set_flex_flow(grid, LV_FLEX_FLOW_ROW_WRAP);
  lv_obj_set_flex_align(grid, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_SPACE_EVENLY, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_row(grid, pad, 0);
  lv_obj_set_style_pad_column(grid, pad, 0);

  int32_t button_h = theme_min_touch_size() * 3 / 2;
  for (int i = 0; i < MNEMONIC_QUIZ_CHOICES; i++) {
    lv_obj_t *btn = lv_btn_create(grid);
    lv_obj_set_size(btn, LV_PCT(46), button_h);
    theme_apply_touch_button(btn, false);
    lv_obj_add_event_cb(btn, choice_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)i);
    lv_obj_t *label = lv_label_create(btn);
    theme_apply_button_label(label, false);
    lv_obj_center(label);
    s.buttons[i] = btn;
    s.button_labels[i] = label;
  }

  s.skip_btn = lv_btn_create(s.screen);
  lv_obj_set_size(s.skip_btn, theme_screen_width() - 2 * pad, skip_h);
  lv_obj_align(s.skip_btn, LV_ALIGN_BOTTOM_MID, 0, -pad);
  theme_apply_touch_button(s.skip_btn, false);
  /* Red, like every action Kern discourages. */
  lv_obj_set_style_border_width(s.skip_btn, 2, 0);
  lv_obj_set_style_border_color(s.skip_btn, discourage_color(), 0);
  lv_obj_set_style_border_opa(s.skip_btn, LV_OPA_COVER, 0);
  lv_obj_add_event_cb(s.skip_btn, skip_cb, LV_EVENT_CLICKED, NULL);
  lv_obj_t *skip_label = lv_label_create(s.skip_btn);
  lv_label_set_text(skip_label, "SKIP VERIFICATION ONLY FOR TEST");
  theme_apply_button_label(skip_label, true);
  /* Too long for the button font on narrow screens: smaller, and wrapped
   * rather than cut if it still does not fit. */
  lv_obj_set_style_text_font(skip_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(skip_label, discourage_color(), 0);
  lv_obj_set_width(skip_label, LV_PCT(100));
  lv_label_set_long_mode(skip_label, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(skip_label, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_center(skip_label);

  show_question();
}

void mnemonic_verify_page_destroy(void) {
  session_cleanup_unregister(mnemonic_verify_page_destroy);
  if (s.screen)
    lv_obj_del(s.screen);
  secure_memzero(&s, sizeof(s));
}
