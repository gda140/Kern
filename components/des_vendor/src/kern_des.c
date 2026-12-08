#include "kern_des.h"

#include "mbedtls/des.h"

#include <string.h>

static int bad_args(const uint8_t *key, const uint8_t *iv, const uint8_t *in,
                    size_t len, const uint8_t *out) {
  return !key || !iv || (len && (!in || !out)) || (len % 8) != 0;
}

int kern_des_cbc_encrypt(const uint8_t key[8], const uint8_t iv[8],
                         const uint8_t *in, size_t len, uint8_t *out) {
  if (bad_args(key, iv, in, len, out))
    return -1;
  if (!len)
    return 0;
  mbedtls_des_context ctx;
  unsigned char chain[8];
  memcpy(chain, iv, sizeof(chain));
  mbedtls_des_init(&ctx);
  int ret = mbedtls_des_setkey_enc(&ctx, key);
  if (ret == 0)
    ret = mbedtls_des_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, len, chain, in, out);
  mbedtls_des_free(&ctx);
  mbedtls_platform_zeroize(chain, sizeof(chain));
  return ret == 0 ? 0 : -1;
}

static int des3_cbc(const uint8_t key[16], const uint8_t iv[8],
                    const uint8_t *in, size_t len, uint8_t *out, int mode) {
  if (bad_args(key, iv, in, len, out))
    return -1;
  if (!len)
    return 0;
  mbedtls_des3_context ctx;
  unsigned char chain[8];
  memcpy(chain, iv, sizeof(chain));
  mbedtls_des3_init(&ctx);
  int ret = mode == MBEDTLS_DES_ENCRYPT ? mbedtls_des3_set2key_enc(&ctx, key)
                                        : mbedtls_des3_set2key_dec(&ctx, key);
  if (ret == 0)
    ret = mbedtls_des3_crypt_cbc(&ctx, mode, len, chain, in, out);
  mbedtls_des3_free(&ctx);
  mbedtls_platform_zeroize(chain, sizeof(chain));
  return ret == 0 ? 0 : -1;
}

int kern_des3_cbc_encrypt(const uint8_t key[16], const uint8_t iv[8],
                          const uint8_t *in, size_t len, uint8_t *out) {
  return des3_cbc(key, iv, in, len, out, MBEDTLS_DES_ENCRYPT);
}

int kern_des3_cbc_decrypt(const uint8_t key[16], const uint8_t iv[8],
                          const uint8_t *in, size_t len, uint8_t *out) {
  return des3_cbc(key, iv, in, len, out, MBEDTLS_DES_DECRYPT);
}
