#ifndef KERN_DES_SHIM_PLATFORM_UTIL_H
#define KERN_DES_SHIM_PLATFORM_UTIL_H

#include <stddef.h>
#include <string.h>

#define MBEDTLS_CHECK_RETURN_TYPICAL
#define MBEDTLS_CHECK_RETURN_CRITICAL

/* Same contract as mbedtls: a wipe the compiler may not drop. */
static void *(*const volatile kern_des_memset)(void *, int, size_t) = memset;
static inline void mbedtls_platform_zeroize(void *buf, size_t len) {
  if (buf && len)
    kern_des_memset(buf, 0, len);
}

#endif
