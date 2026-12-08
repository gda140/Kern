/*
 * The DES half of crypto_utils.h. It sits apart because mbedtls 4 has no
 * DES: these call the vendored mbedtls 3.6 code in components/des_vendor,
 * and only the GlobalPlatform code links them.
 */

#include "crypto_utils.h"

#include "kern_des.h"

int crypto_des_cbc_encrypt(const uint8_t key[CRYPTO_DES_KEY_SIZE],
                           const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                           const uint8_t *input, size_t input_len,
                           uint8_t *output) {
  if (!key || !iv || (input_len && (!input || !output)) ||
      (input_len % CRYPTO_DES_BLOCK_SIZE) != 0)
    return CRYPTO_ERR_INVALID_ARG;
  return kern_des_cbc_encrypt(key, iv, input, input_len, output) == 0
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}

int crypto_des3_cbc_encrypt(const uint8_t key[CRYPTO_DES3_KEY_SIZE],
                            const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                            const uint8_t *input, size_t input_len,
                            uint8_t *output) {
  if (!key || !iv || (input_len && (!input || !output)) ||
      (input_len % CRYPTO_DES_BLOCK_SIZE) != 0)
    return CRYPTO_ERR_INVALID_ARG;
  return kern_des3_cbc_encrypt(key, iv, input, input_len, output) == 0
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}

int crypto_des3_cbc_decrypt(const uint8_t key[CRYPTO_DES3_KEY_SIZE],
                            const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                            const uint8_t *input, size_t input_len,
                            uint8_t *output) {
  if (!key || !iv || (input_len && (!input || !output)) ||
      (input_len % CRYPTO_DES_BLOCK_SIZE) != 0)
    return CRYPTO_ERR_INVALID_ARG;
  return kern_des3_cbc_decrypt(key, iv, input, input_len, output) == 0
             ? CRYPTO_OK
             : CRYPTO_ERR_INTERNAL;
}
