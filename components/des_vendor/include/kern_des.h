/*
 * DES and two-key Triple-DES, CBC, no padding.
 *
 * mbedtls 4 (ESP-IDF 6) removed DES. GlobalPlatform SCP02, the channel a
 * JCOP3 card manager speaks, needs it, so this component carries the DES
 * code of mbedtls 3.6 LTS unchanged (mbedtls/, Apache-2.0). Use it through
 * crypto_utils, and only for SCP02: DES protects nothing of the user's.
 *
 * Each call returns 0 on success. `len` is a multiple of 8. `in` and `out`
 * may be the same buffer.
 */

#ifndef KERN_DES_H
#define KERN_DES_H

#include <stddef.h>
#include <stdint.h>

int kern_des_cbc_encrypt(const uint8_t key[8], const uint8_t iv[8],
                         const uint8_t *in, size_t len, uint8_t *out);

/* Two-key 3DES-EDE: K1 = key[0..8), K2 = key[8..16). */
int kern_des3_cbc_encrypt(const uint8_t key[16], const uint8_t iv[8],
                          const uint8_t *in, size_t len, uint8_t *out);
int kern_des3_cbc_decrypt(const uint8_t key[16], const uint8_t iv[8],
                          const uint8_t *in, size_t len, uint8_t *out);

#endif
