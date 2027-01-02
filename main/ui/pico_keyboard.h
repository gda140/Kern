// Text keyboard of the P4-Pico: fewer, wider keys per row than the compact maps
// the other boards share, spread over more pages and a taller keyboard.

#ifndef PICO_KEYBOARD_H
#define PICO_KEYBOARD_H

#include <lvgl.h>
#include <stdbool.h>

#ifdef CONFIG_KERN_BOARD_P4_PICO

// Installs every page on kb, with or without the scan-QR key.
void pico_keyboard_set_maps(lv_obj_t *kb, bool scan);

// Takes the place of lv_keyboard_def_event_cb, which only knows the letter
// pages.
void pico_keyboard_event_cb(lv_event_t *e);

// Left swipe opens the next page, right swipe the previous one. A swipe types
// nothing. Page keys keep working.
void pico_keyboard_enable_swipe(lv_obj_t *kb);

// True when the touch now ending was a swipe. The caller must not type or
// scan for that touch.
bool pico_keyboard_swipe_ate_key(void);

// Four flat page marks above the first key row. The active page is orange.
void pico_keyboard_show_page(lv_obj_t *kb);

#endif

#endif
