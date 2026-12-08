#include "smartcard_offer.h"

#if defined(CONFIG_KERN_BOARD_P4_PICO) && !defined(SIMULATOR)

#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "smartcard_install.h"
#include "smartcard_setup.h"

#include <stdbool.h>
#include <stddef.h>

enum { OFFER_INSTALL = 1, OFFER_SETUP = 2 };

static lv_obj_t *offer_page = NULL;
static void (*offer_again)(void) = NULL;
static int offer_kind;
static bool offer_open;
static ui_oneshot_t defer;

static void back_to_page(bool changed) {
  lv_obj_t *page = offer_page;
  void (*again)(void) = offer_again;
  offer_open = false;
  offer_page = NULL;
  offer_again = NULL;
  if (page)
    ui_show(page);
  if (changed && again)
    again();
}

static void setup_done(void) {
  smartcard_setup_destroy();
  back_to_page(true);
}

static void install_done(void) {
  bool installed = smartcard_install_succeeded();
  smartcard_install_destroy();
  if (!installed) {
    back_to_page(false);
    return;
  }
  /* Straight on to the PIN: the new applet is useless until set up. */
  smartcard_setup_create(lv_screen_active(), setup_done);
}

static void open_now(lv_timer_t *timer) {
  (void)timer;
  if (!offer_page)
    return;
  offer_open = true;
  ui_hide(offer_page);
  if (offer_kind == OFFER_INSTALL)
    smartcard_install_create(lv_screen_active(), install_done);
  else
    smartcard_setup_create(lv_screen_active(), setup_done);
}

typedef struct {
  lv_obj_t *page;
  void (*again)(void);
  int kind;
} offer_t;

static offer_t pending;

static void offer_event(lv_event_t *e) {
  (void)e;
  if (offer_open)
    return;
  offer_page = pending.page;
  offer_again = pending.again;
  offer_kind = pending.kind;
  ui_oneshot_start(&defer, open_now, 0);
}

void smartcard_offer_add(lv_obj_t *body, lv_obj_t *page, uint8_t sw1,
                         uint8_t sw2, void (*again)(void)) {
  int kind = 0;
  if (sw1 == 0x6A && sw2 == 0x82)
    kind = OFFER_INSTALL;
  else if (sw1 == 0x9C && sw2 == 0x04)
    kind = OFFER_SETUP;
  if (!kind || !body || !page)
    return;
  pending = (offer_t){.page = page, .again = again, .kind = kind};
  lv_obj_t *button = theme_create_button(
      body, kind == OFFER_INSTALL ? "Install Seedkeeper" : "Set up this card",
      true);
  lv_obj_set_style_margin_top(button, theme_default_padding(), 0);
  lv_obj_add_event_cb(button, offer_event, LV_EVENT_CLICKED, NULL);
}

void smartcard_offer_cancel(lv_obj_t *page) {
  if (!page || (page != offer_page && page != pending.page))
    return;
  ui_oneshot_cancel(&defer);
  if (offer_open) {
    if (offer_kind == OFFER_INSTALL)
      smartcard_install_destroy();
    smartcard_setup_destroy();
  }
  offer_open = false;
  offer_page = NULL;
  offer_again = NULL;
  pending = (offer_t){0};
}

#else

void smartcard_offer_add(lv_obj_t *body, lv_obj_t *page, uint8_t sw1,
                         uint8_t sw2, void (*again)(void)) {
  (void)body;
  (void)page;
  (void)sw1;
  (void)sw2;
  (void)again;
}

void smartcard_offer_cancel(lv_obj_t *page) { (void)page; }

#endif
