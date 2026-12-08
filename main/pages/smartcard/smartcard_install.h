#ifndef SMARTCARD_INSTALL_H
#define SMARTCARD_INSTALL_H

#include <lvgl.h>

/* Install the built-in Seedkeeper applet on a blank JavaCard. `return_cb`
 * runs when the user leaves, or after a successful install. */
void smartcard_install_create(lv_obj_t *parent, void (*return_cb)(void));
void smartcard_install_destroy(void);

#endif
