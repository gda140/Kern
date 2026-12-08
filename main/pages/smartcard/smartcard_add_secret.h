#ifndef SMARTCARD_ADD_SECRET_H
#define SMARTCARD_ADD_SECRET_H

#include <lvgl.h>

/* Type a passphrase or password, label it, and store it on the Seedkeeper
 * as a Password secret. `return_cb` runs when the user leaves the page. */
void smartcard_add_secret_create(lv_obj_t *parent, void (*return_cb)(void));
void smartcard_add_secret_destroy(void);

#endif
