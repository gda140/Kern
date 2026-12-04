/**
 * Address label shown next to an address QR code.
 */

#ifndef ADDRESS_LABEL_H
#define ADDRESS_LABEL_H

#include "lvgl.h"
#include <stdbool.h>
#include <stddef.h>

/**
 * Create a wrapped, centered label showing `address` in 4-char blocks with
 * alternating primary/highlight colors. Tapping it cycles the display through
 * 4-char blocks, 6-char blocks and the plain address. The label keeps its own
 * copy of `address`. The caller sets the width.
 *
 * @param parent  Parent LVGL object
 * @param address Address to display
 * @return The label object
 */
lv_obj_t *address_label_create(lv_obj_t *parent, const char *address);

/**
 * Recolor an existing label holding `part`, a piece of an address that
 * starts `offset` characters into it, in 4-char blocks of alternating
 * primary/highlight colors. Blocks follow the full address's positions, so a
 * cropped "prefix...suffix" pair colors each block as address_label_create()
 * would. No separators are added: the rendered width is unchanged.
 *
 * @return false if the markup could not be built (the label keeps its text)
 */
bool address_blocks_recolor(lv_obj_t *label, const char *part, size_t offset);

#endif // ADDRESS_LABEL_H
