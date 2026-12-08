#ifndef SMARTCARD_OFFER_H
#define SMARTCARD_OFFER_H

#include <lvgl.h>
#include <stdint.h>

/*
 * Under a page's error note, offer the way out when the card is new:
 *  - 6A82, no Seedkeeper applet: "Install Seedkeeper", then setup;
 *  - 9C04, applet not set up: "Set up this card".
 * The install or setup page opens over `page`. When it closes, `page` is
 * shown again, and `again` runs if the card changed (to reopen the
 * session). Other status words add nothing.
 */
void smartcard_offer_add(lv_obj_t *body, lv_obj_t *page, uint8_t sw1,
                         uint8_t sw2, void (*again)(void));

/* From the page's destroy: closes what the offer opened over `page`. */
void smartcard_offer_cancel(lv_obj_t *page);

#endif
