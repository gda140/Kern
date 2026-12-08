/* Shim for the mbedtls library-internal helpers des.c uses. */
#ifndef KERN_DES_SHIM_COMMON_H
#define KERN_DES_SHIM_COMMON_H

#include "mbedtls/build_info.h"

#include <stddef.h>
#include <stdint.h>

#define MBEDTLS_GET_UINT32_BE(data, offset)                                    \
  (((uint32_t)(data)[(offset)] << 24) |                                        \
   ((uint32_t)(data)[(offset) + 1] << 16) |                                    \
   ((uint32_t)(data)[(offset) + 2] << 8) | ((uint32_t)(data)[(offset) + 3]))

#define MBEDTLS_PUT_UINT32_BE(n, data, offset)                                 \
  do {                                                                         \
    (data)[(offset)] = (unsigned char)((uint32_t)(n) >> 24);                   \
    (data)[(offset) + 1] = (unsigned char)((uint32_t)(n) >> 16);               \
    (data)[(offset) + 2] = (unsigned char)((uint32_t)(n) >> 8);                \
    (data)[(offset) + 3] = (unsigned char)(n);                                 \
  } while (0)

static inline void mbedtls_xor(unsigned char *r, const unsigned char *a,
                               const unsigned char *b, size_t n) {
  for (size_t i = 0; i < n; i++)
    r[i] = (unsigned char)(a[i] ^ b[i]);
}

#endif
