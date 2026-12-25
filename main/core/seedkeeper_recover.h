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

/* Verify the card's authentikey ECDSA-SHA256 DER signature over a plaintext
 * export: SHA-256(init_header || secret). Normalizes high-S JavaCard
 * signatures before libsecp256k1 verification. */
bool seedkeeper_verify_export(const uint8_t card_key[33], const uint8_t *header,
                              size_t header_len, const uint8_t *secret,
                              size_t secret_len, const uint8_t *sig,
                              size_t sig_len);

#endif
