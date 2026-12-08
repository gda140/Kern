/*
 * The Seedkeeper applet .cap file built into the firmware.
 * See components/seedkeeper_applet/README.md for its source and license.
 */

#ifndef SEEDKEEPER_APPLET_H
#define SEEDKEEPER_APPLET_H

#include <stddef.h>
#include <stdint.h>

#define SEEDKEEPER_APPLET_VERSION "v0.2-0.1"
#define SEEDKEEPER_APPLET_SHA256_LEN 32

/* SHA-256 of the .cap file, as published with the upstream release. */
extern const uint8_t SEEDKEEPER_APPLET_SHA256[SEEDKEEPER_APPLET_SHA256_LEN];

/* The .cap file (a ZIP archive) in flash. */
const uint8_t *seedkeeper_applet_cap(size_t *len);

#endif
