#ifndef SMARTCARD_PASSPHRASE_SAVE_H
#define SMARTCARD_PASSPHRASE_SAVE_H

#include <lvgl.h>

/* Store a BIP39 passphrase on the Seedkeeper as a Password secret. A seed
 * must be loaded: the passphrase is checked against it. `return_cb` runs
 * when the user leaves the page. */
void smartcard_passphrase_save_create(lv_obj_t *parent,
                                      void (*return_cb)(void));
void smartcard_passphrase_save_destroy(void);

#endif
