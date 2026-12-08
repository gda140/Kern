/* Shim: the configuration mbedtls 3.6 des.c expects, nothing more. */
#ifndef KERN_DES_SHIM_BUILD_INFO_H
#define KERN_DES_SHIM_BUILD_INFO_H

#include "kern_des_rename.h"

#define MBEDTLS_DES_C
#define MBEDTLS_CIPHER_MODE_CBC

#endif
