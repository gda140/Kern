/*
 * Recover the public key that produced a Seedkeeper DER signature.
 *
 * The applet signs with a recoverable secp256k1 ECDSA signature. The x
 * coordinate travels next to the signature; this checks that one of the four
 * recovery ids yields that x, and writes the uncompressed point.
 */

#ifndef SEEDKEEPER_RECOVER_H
#define SEEDKEEPER_RECOVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool seedkeeper_recover_pubkey(const uint8_t *msg, size_t msg_len,
                               const uint8_t *sig, size_t sig_len,
                               const uint8_t x[32], uint8_t unc[65]);

#endif
