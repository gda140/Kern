#include "pico_keyboard.h"

#ifdef CONFIG_KERN_BOARD_P4_PICO

#include "../utils/secure_mem.h"
#include "assets/icons.h"
#include "theme.h"
#include <stdlib.h>
#include <string.h>

// "abc" and "ABC" are the labels LVGL switches on by itself.
#define KEY_DIGITS "123"
#define KEY_SYMBOLS "#+="
#define KEY_SYMBOLS_1 "1/2"
#define KEY_SYMBOLS_2 "2/2"

#define MODE_DIGITS LV_KEYBOARD_MODE_NUMBER
#define MODE_SYMBOLS_1 LV_KEYBOARD_MODE_SPECIAL
#define MODE_SYMBOLS_2 LV_KEYBOARD_MODE_USER_1

// Same roles as in input_helpers.c: CHECKED is the filled action key, and only
// backspace and the arrows repeat when held. The argument is the key's share of
// its row.
#define KEYS_5 1, 1, 1, 1, 1
#define KEYS_8 1, 1, 1, 1, 1, 1, 1, 1
#define SWITCH(w)                                                              \
  (LV_BUTTONMATRIX_CTRL_NO_REPEAT | LV_BUTTONMATRIX_CTRL_CLICK_TRIG | (w))
#define REPEAT(w) (LV_BUTTONMATRIX_CTRL_CHECKED | (w))
#define ACTION(w) (LV_KEYBOARD_CTRL_BUTTON_FLAGS | (w))

// Letters run in alphabetical order, eight per row. y and z sit on the command
// row, immediately left of the shift key. Comma and period live on the symbol
// pages, so backspace can take the rest of the command row.
#define LETTERS_LC                                                             \
  "a", "b", "c", "d", "e", "f", "g", "h", "\n", "i", "j", "k", "l", "m", "n",  \
      "o", "p", "\n", "q", "r", "s", "t", "u", "v", "w", "x", "\n", "y", "z",  \
      "ABC", KEY_DIGITS, KEY_SYMBOLS, LV_SYMBOL_BACKSPACE, "\n",               \
      LV_SYMBOL_LEFT, " ", LV_SYMBOL_RIGHT
#define LETTERS_UC                                                             \
  "A", "B", "C", "D", "E", "F", "G", "H", "\n", "I", "J", "K", "L", "M", "N",  \
      "O", "P", "\n", "Q", "R", "S", "T", "U", "V", "W", "X", "\n", "Y", "Z",  \
      "abc", KEY_DIGITS, KEY_SYMBOLS, LV_SYMBOL_BACKSPACE, "\n",               \
      LV_SYMBOL_LEFT, " ", LV_SYMBOL_RIGHT
#define LETTERS_CTRL                                                           \
  KEYS_8, KEYS_8, KEYS_8, 1, 1, SWITCH(1), SWITCH(1), SWITCH(1), REPEAT(3),    \
      REPEAT(2), 3, REPEAT(2)

// Digits, abc, 0 and backspace stay put. The last row is left, symbols, right,
// then OK, so a cursor move cannot sit under 0.
#define DIGITS                                                                 \
  "1", "2", "3", "\n", "4", "5", "6", "\n", "7", "8", "9", "\n", "abc", "0",   \
      LV_SYMBOL_BACKSPACE, "\n", LV_SYMBOL_LEFT, KEY_SYMBOLS, LV_SYMBOL_RIGHT
#define DIGITS_CTRL                                                            \
  KEYS_5, 1, 1, 1, 1, SWITCH(1), 1, REPEAT(1), REPEAT(1), SWITCH(1), REPEAT(1)

// Comma and period sit on the first symbol page. Together the two symbol pages
// still cover every printable ASCII character that is not a letter or a digit.
#define SYMBOLS_1                                                              \
  "!", "?", "@", "#", "$", "\n", "%", "&", "*", "+", "=", "\n", "-", "_", "/", \
      ":", ";", ",", ".", "\n", KEY_SYMBOLS_1, LV_SYMBOL_LEFT, " ",            \
      LV_SYMBOL_RIGHT, LV_SYMBOL_BACKSPACE, "\n", "abc", KEY_DIGITS
#define SYMBOLS_2                                                              \
  "(", ")", "[", "]", "\\", "\n", "{", "}", "<", ">", "|", "\n", "\"", "'",    \
      "`", "^", "~", "\n", KEY_SYMBOLS_2, LV_SYMBOL_LEFT, " ",                 \
      LV_SYMBOL_RIGHT, LV_SYMBOL_BACKSPACE, "\n", "abc", KEY_DIGITS
#define SYMBOLS_CTRL                                                           \
  KEYS_5, KEYS_5, 1, 1, 1, 1, 1, 1, 1, SWITCH(1), REPEAT(1), 1, REPEAT(1),     \
      REPEAT(1), SWITCH(1), SWITCH(1)
#define SYMBOLS_2_CTRL                                                         \
  KEYS_5, KEYS_5, KEYS_5, SWITCH(1), REPEAT(1), 1, REPEAT(1), REPEAT(1),       \
      SWITCH(1), SWITCH(1)

#define END LV_SYMBOL_OK, ""
#define END_SCAN ICON_QR_CODE, LV_SYMBOL_OK, ""

typedef struct {
  lv_keyboard_mode_t mode;
  const char *const *map[2]; // plain, scan
  const lv_buttonmatrix_ctrl_t *ctrl[2];
} page_t;

static const char *const letters_lc[] = {LETTERS_LC, END};
static const char *const letters_lc_scan[] = {LETTERS_LC, END_SCAN};
static const char *const letters_uc[] = {LETTERS_UC, END};
static const char *const letters_uc_scan[] = {LETTERS_UC, END_SCAN};
static const char *const digits[] = {DIGITS, END};
static const char *const digits_scan[] = {DIGITS, END_SCAN};
static const char *const symbols_1[] = {SYMBOLS_1, END};
static const char *const symbols_1_scan[] = {SYMBOLS_1, END_SCAN};
static const char *const symbols_2[] = {SYMBOLS_2, END};
static const char *const symbols_2_scan[] = {SYMBOLS_2, END_SCAN};

static const lv_buttonmatrix_ctrl_t letters_ctrl[] = {LETTERS_CTRL, ACTION(2)};
static const lv_buttonmatrix_ctrl_t letters_ctrl_scan[] = {
    LETTERS_CTRL, SWITCH(2), ACTION(2)};
static const lv_buttonmatrix_ctrl_t digits_ctrl[] = {DIGITS_CTRL, ACTION(1)};
static const lv_buttonmatrix_ctrl_t digits_ctrl_scan[] = {DIGITS_CTRL,
                                                          SWITCH(1), ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_ctrl[] = {SYMBOLS_CTRL, ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_ctrl_scan[] = {
    SYMBOLS_CTRL, SWITCH(1), ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_2_ctrl[] = {SYMBOLS_2_CTRL,
                                                        ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_2_ctrl_scan[] = {
    SYMBOLS_2_CTRL, SWITCH(1), ACTION(1)};

static const page_t pages[] = {
    {LV_KEYBOARD_MODE_TEXT_LOWER,
     {letters_lc, letters_lc_scan},
     {letters_ctrl, letters_ctrl_scan}},
    {LV_KEYBOARD_MODE_TEXT_UPPER,
     {letters_uc, letters_uc_scan},
     {letters_ctrl, letters_ctrl_scan}},
    {MODE_DIGITS, {digits, digits_scan}, {digits_ctrl, digits_ctrl_scan}},
    {MODE_SYMBOLS_1,
     {symbols_1, symbols_1_scan},
     {symbols_ctrl, symbols_ctrl_scan}},
    {MODE_SYMBOLS_2,
     {symbols_2, symbols_2_scan},
     {symbols_2_ctrl, symbols_2_ctrl_scan}},
};

void pico_keyboard_set_maps(lv_obj_t *kb, bool scan) {
  for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++)
    lv_keyboard_set_map(kb, pages[i].mode, pages[i].map[scan],
                        pages[i].ctrl[scan]);
  pico_keyboard_show_page(kb);
}

// Letters, digits, then the two symbol pages. Capitals stay on the letter
// page: swipe changes the page, and ABC still chooses the case.
static const lv_keyboard_mode_t swipe_pages[] = {
    LV_KEYBOARD_MODE_TEXT_LOWER, MODE_DIGITS, MODE_SYMBOLS_1, MODE_SYMBOLS_2};

static lv_obj_t *page_strip;
static lv_obj_t *page_marks[4];
static lv_obj_t *page_hints[2];

static void page_strip_deleted(lv_event_t *e) {
  if (lv_event_get_target(e) != page_strip)
    return;
  page_strip = NULL;
  for (int i = 0; i < 4; i++)
    page_marks[i] = NULL;
  page_hints[0] = NULL;
  page_hints[1] = NULL;
}

static int swipe_page_index(lv_keyboard_mode_t mode);

void pico_keyboard_show_page(lv_obj_t *kb) {
  static const char *const names[] = {"abc", "123", "1/2", "2/2"};
  if (!kb)
    return;
  if (!page_strip) {
    page_strip = lv_obj_create(kb);
    lv_obj_remove_style_all(page_strip);
    lv_obj_set_size(page_strip, LV_PCT(100), 36);
    // The strip sits in the top padding, above the first key row.
    lv_obj_align(page_strip, LV_ALIGN_TOP_MID, 0, -40);
    lv_obj_clear_flag(page_strip, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_add_event_cb(page_strip, page_strip_deleted, LV_EVENT_DELETE, NULL);
    lv_obj_set_style_pad_top(kb, 44, 0);

    // One full line: a gray arrow cell, the four sections, then the other
    // arrow. The cells touch.
    const int32_t hint_w = 48;
    const int32_t mark_w = (LV_HOR_RES - 2 * hint_w) / 4;
    for (int i = 0; i < 2; i++) {
      page_hints[i] = lv_obj_create(page_strip);
      lv_obj_remove_style_all(page_hints[i]);
      lv_obj_set_size(page_hints[i], hint_w, 28);
      lv_obj_set_pos(page_hints[i], i == 0 ? 0 : LV_HOR_RES - hint_w, 4);
      lv_obj_set_style_radius(page_hints[i], 0, 0);
      lv_obj_set_style_bg_opa(page_hints[i], LV_OPA_COVER, 0);
      lv_obj_set_style_bg_color(page_hints[i], panel_color(), 0);
      lv_obj_clear_flag(page_hints[i], LV_OBJ_FLAG_CLICKABLE);
      lv_obj_t *hint = lv_label_create(page_hints[i]);
      lv_label_set_text(hint, i == 0 ? LV_SYMBOL_LEFT : LV_SYMBOL_RIGHT);
      lv_obj_set_style_text_font(hint, theme_font_small(), 0);
      lv_obj_set_style_text_color(hint, lv_color_hex(0xA0A0A0), 0);
      lv_obj_set_style_transform_scale(hint, 180, 0);
      lv_obj_center(hint);
    }

    for (int i = 0; i < 4; i++) {
      page_marks[i] = lv_obj_create(page_strip);
      lv_obj_remove_style_all(page_marks[i]);
      lv_obj_set_size(page_marks[i], mark_w, 28);
      lv_obj_set_pos(page_marks[i], hint_w + i * mark_w, 4);
      lv_obj_set_style_radius(page_marks[i], 0, 0);
      lv_obj_set_style_bg_opa(page_marks[i], LV_OPA_COVER, 0);
      lv_obj_set_style_pad_all(page_marks[i], 0, 0);
      lv_obj_clear_flag(page_marks[i], LV_OBJ_FLAG_CLICKABLE);
      lv_obj_t *label = lv_label_create(page_marks[i]);
      lv_label_set_text(label, names[i]);
      lv_obj_set_style_text_font(label, theme_font_small(), 0);
      lv_obj_center(label);
    }
  }
  int active = swipe_page_index(lv_keyboard_get_mode(kb));
  for (int i = 0; i < 4; i++) {
    bool on = i == active;
    lv_obj_set_style_bg_color(page_marks[i],
                              on ? highlight_color() : panel_color(), 0);
    lv_obj_set_style_text_color(lv_obj_get_child(page_marks[i], 0),
                                on ? lv_color_white() : lv_color_hex(0xA0A0A0),
                                0);
  }
  for (int i = 0; i < 2; i++)
    lv_obj_set_style_bg_color(page_hints[i], panel_color(), 0);
}

static lv_point_t swipe_origin;
static bool swipe_moved;
static bool swipe_ate_key;
static bool swipe_upper;
// Letter keys type on press, before a swipe can be recognised. Keep the text
// from before that press and put it back if the touch becomes a swipe.
static char *press_text;
static size_t press_cap;
static uint32_t press_cursor;

static void wipe_press_text(void) {
  if (press_text && press_cap)
    secure_memzero(press_text, press_cap);
}

static void save_press_text(lv_obj_t *kb) {
  lv_obj_t *ta = lv_keyboard_get_textarea(kb);
  const char *text = ta ? lv_textarea_get_text(ta) : "";
  size_t len = strlen(text) + 1;
  if (len > press_cap) {
    char *grown = realloc(press_text, len);
    if (!grown)
      return;
    press_text = grown;
    press_cap = len;
  }
  memcpy(press_text, text, len);
  press_cursor = ta ? lv_textarea_get_cursor_pos(ta) : 0;
}

static void restore_press_text(lv_obj_t *kb) {
  lv_obj_t *ta = lv_keyboard_get_textarea(kb);
  if (!ta || !press_text)
    return;
  if (strcmp(lv_textarea_get_text(ta), press_text) != 0)
    lv_textarea_set_text(ta, press_text);
  lv_textarea_set_cursor_pos(ta, (int32_t)press_cursor);
}

static int swipe_page_index(lv_keyboard_mode_t mode) {
  if (mode == LV_KEYBOARD_MODE_TEXT_UPPER)
    return 0;
  for (int i = 0; i < 4; i++)
    if (swipe_pages[i] == mode)
      return i;
  return 0;
}

static void swipe_to(lv_obj_t *kb, int step) {
  lv_keyboard_mode_t mode = lv_keyboard_get_mode(kb);
  if (mode == LV_KEYBOARD_MODE_TEXT_UPPER)
    swipe_upper = true;
  else if (mode == LV_KEYBOARD_MODE_TEXT_LOWER)
    swipe_upper = false;
  int next = (swipe_page_index(mode) + step + 4) % 4;
  lv_keyboard_mode_t dest = swipe_pages[next];
  if (dest == LV_KEYBOARD_MODE_TEXT_LOWER && swipe_upper)
    dest = LV_KEYBOARD_MODE_TEXT_UPPER;
  lv_keyboard_set_mode(kb, dest);
  pico_keyboard_show_page(kb);
}

static void swipe_cb(lv_event_t *e) {
  lv_event_code_t code = lv_event_get_code(e);
  lv_point_t p;
  lv_indev_t *indev = lv_event_get_indev(e);
  if (!indev)
    return;
  lv_indev_get_point(indev, &p);

  if (code == LV_EVENT_PRESSED) {
    swipe_origin = p;
    swipe_moved = false;
    swipe_ate_key = false;
    save_press_text(lv_event_get_current_target(e));
    return;
  }

  int32_t dx = p.x - swipe_origin.x;
  int32_t dy = p.y - swipe_origin.y;
  // Same slop as the rest of the UI: past this the touch is no longer a tap.
  int32_t slop = theme_min_touch_size() / 6;
  int32_t swipe_min = theme_min_touch_size() * 5 / 6;

  if (code == LV_EVENT_PRESSING) {
    if (LV_ABS(dx) > slop || LV_ABS(dy) > slop) {
      swipe_moved = true;
      // Set before release: the key event can arrive before RELEASED.
      swipe_ate_key = true;
    }
    return;
  }

  if (code != LV_EVENT_RELEASED && code != LV_EVENT_PRESS_LOST)
    return;
  if (!swipe_moved) {
    wipe_press_text();
    return;
  }

  swipe_ate_key = true;
  restore_press_text(lv_event_get_current_target(e));
  wipe_press_text();
  if (LV_ABS(dx) >= swipe_min && LV_ABS(dx) >= LV_ABS(dy))
    swipe_to(lv_event_get_current_target(e), dx < 0 ? 1 : -1);
}

void pico_keyboard_enable_swipe(lv_obj_t *kb) {
  lv_obj_remove_event_cb(kb, swipe_cb);
  // Preprocess runs before the key types, so the saved text is the old one.
  lv_obj_add_event_cb(kb, swipe_cb, LV_EVENT_PRESSED | LV_EVENT_PREPROCESS,
                      NULL);
  lv_obj_add_event_cb(kb, swipe_cb, LV_EVENT_PRESSING, NULL);
  lv_obj_add_event_cb(kb, swipe_cb, LV_EVENT_RELEASED, NULL);
  lv_obj_add_event_cb(kb, swipe_cb, LV_EVENT_PRESS_LOST, NULL);
}

bool pico_keyboard_swipe_ate_key(void) {
  if (!swipe_ate_key)
    return false;
  swipe_ate_key = false;
  return true;
}

void pico_keyboard_event_cb(lv_event_t *e) {
  if (pico_keyboard_swipe_ate_key())
    return;
  static const struct {
    const char *key;
    lv_keyboard_mode_t mode;
  } switches[] = {
      {KEY_DIGITS, MODE_DIGITS},
      {KEY_SYMBOLS, MODE_SYMBOLS_1},
      {KEY_SYMBOLS_1, MODE_SYMBOLS_2},
      {KEY_SYMBOLS_2, MODE_SYMBOLS_1},
  };
  lv_obj_t *kb = lv_event_get_current_target(e);
  const char *txt = lv_buttonmatrix_get_button_text(
      kb, lv_buttonmatrix_get_selected_button(kb));
  for (size_t i = 0; txt && i < sizeof(switches) / sizeof(switches[0]); i++) {
    if (strcmp(txt, switches[i].key) == 0) {
      lv_keyboard_set_mode(kb, switches[i].mode);
      pico_keyboard_show_page(kb);
      return;
    }
  }
  lv_keyboard_def_event_cb(e);
  pico_keyboard_show_page(kb);
}

#endif
