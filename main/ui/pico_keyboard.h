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

#endif

#endif
