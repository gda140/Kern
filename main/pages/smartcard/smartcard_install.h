#ifndef SMARTCARD_INSTALL_H
#define SMARTCARD_INSTALL_H

#include <lvgl.h>
#include <stdbool.h>

/* Install the built-in Seedkeeper applet on a blank JavaCard. `return_cb`
 * runs when the user leaves, or after a successful install. */
void smartcard_install_create(lv_obj_t *parent, void (*return_cb)(void));
void smartcard_install_destroy(void);

/* True once the last install succeeded; read it from `return_cb`. */
bool smartcard_install_succeeded(void);

#endif
