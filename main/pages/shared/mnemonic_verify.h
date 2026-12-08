// Mnemonic Verify Page - check a new backup, every word in a random order

#ifndef MNEMONIC_VERIFY_H
#define MNEMONIC_VERIFY_H

#include <lvgl.h>
#include <stdbool.h>

/* `verified` is true once every word was picked right. It is false after a
 * wrong pick (already reported on screen) or when the user backs out. */
typedef void (*mnemonic_verify_done_cb)(bool verified);

/* `words` are the mnemonic's words, `count` of them. They are copied as
 * wordlist indices; the page keeps no text. */
void mnemonic_verify_page_create(lv_obj_t *parent, const char words[24][16],
                                 int count, mnemonic_verify_done_cb done);
void mnemonic_verify_page_destroy(void);

#endif
