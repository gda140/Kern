#include "pico_keyboard.h"

#ifdef CONFIG_KERN_BOARD_P4_PICO

#include "assets/icons.h"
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
// row, immediately left of the shift key. Shift and backspace stay below the
// letters.
#define LETTERS_LC                                                             \
  "a", "b", "c", "d", "e", "f", "g", "h", "\n", "i", "j", "k", "l", "m", "n",  \
      "o", "p", "\n", "q", "r", "s", "t", "u", "v", "w", "x", "\n", "y", "z",  \
      "ABC", KEY_DIGITS, KEY_SYMBOLS, ",", ".", LV_SYMBOL_BACKSPACE, "\n",     \
      LV_SYMBOL_LEFT, " ", LV_SYMBOL_RIGHT
#define LETTERS_UC                                                             \
  "A", "B", "C", "D", "E", "F", "G", "H", "\n", "I", "J", "K", "L", "M", "N",  \
      "O", "P", "\n", "Q", "R", "S", "T", "U", "V", "W", "X", "\n", "Y", "Z",  \
      "abc", KEY_DIGITS, KEY_SYMBOLS, ",", ".", LV_SYMBOL_BACKSPACE, "\n",     \
      LV_SYMBOL_LEFT, " ", LV_SYMBOL_RIGHT
#define LETTERS_CTRL                                                           \
  KEYS_8, KEYS_8, KEYS_8, 1, 1, SWITCH(1), SWITCH(1), SWITCH(1), 1, 1,         \
      REPEAT(1), REPEAT(2), 3, REPEAT(2)

// What borders 0 is harmless when hit by mistake: OK would submit a partial PIN
// and count as a failed attempt.
#define DIGITS                                                                 \
  "1", "2", "3", "\n", "4", "5", "6", "\n", "7", "8", "9", "\n", "abc", "0",   \
      LV_SYMBOL_BACKSPACE, "\n", KEY_SYMBOLS
#define DIGITS_CTRL KEYS_5, 1, 1, 1, 1, SWITCH(1), 1, REPEAT(1)

// With ',' and '.' on the letter pages, the two symbol pages complete printable
// ASCII.
#define SYMBOLS_1                                                              \
  "!", "?", "@", "#", "$", "\n", "%", "&", "*", "+", "=", "\n", "-", "_", "/", \
      ":", ";", "\n", KEY_SYMBOLS_1, LV_SYMBOL_LEFT, " ", LV_SYMBOL_RIGHT,     \
      LV_SYMBOL_BACKSPACE, "\n", "abc", KEY_DIGITS
#define SYMBOLS_2                                                              \
  "(", ")", "[", "]", "\\", "\n", "{", "}", "<", ">", "|", "\n", "\"", "'",    \
      "`", "^", "~", "\n", KEY_SYMBOLS_2, LV_SYMBOL_LEFT, " ",                 \
      LV_SYMBOL_RIGHT, LV_SYMBOL_BACKSPACE, "\n", "abc", KEY_DIGITS
#define SYMBOLS_CTRL                                                           \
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
static const lv_buttonmatrix_ctrl_t digits_ctrl[] = {DIGITS_CTRL, SWITCH(2),
                                                     ACTION(1)};
static const lv_buttonmatrix_ctrl_t digits_ctrl_scan[] = {
    DIGITS_CTRL, SWITCH(1), SWITCH(1), ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_ctrl[] = {SYMBOLS_CTRL, ACTION(1)};
static const lv_buttonmatrix_ctrl_t symbols_ctrl_scan[] = {
    SYMBOLS_CTRL, SWITCH(1), ACTION(1)};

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
     {symbols_ctrl, symbols_ctrl_scan}},
};

void pico_keyboard_set_maps(lv_obj_t *kb, bool scan) {
  for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++)
    lv_keyboard_set_map(kb, pages[i].mode, pages[i].map[scan],
                        pages[i].ctrl[scan]);
}

void pico_keyboard_event_cb(lv_event_t *e) {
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
      return;
    }
  }
  lv_keyboard_def_event_cb(e);
}

#endif
