#ifndef SMARTCARD_SETUP_H
#define SMARTCARD_SETUP_H

#include <lvgl.h>

/* Set up a new Seedkeeper: pair it, then choose its PIN. `return_cb` runs
 * when the user leaves the page. */
void smartcard_setup_create(lv_obj_t *parent, void (*return_cb)(void));
void smartcard_setup_destroy(void);

#endif
