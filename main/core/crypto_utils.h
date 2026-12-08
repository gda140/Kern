/*
 * Crypto Utilities
 * AES-256, PBKDF2-HMAC-SHA256, SHA-256 primitives (plus AES-128-CBC and
 * HMAC-SHA1 for the Satochip secure channel, AES-CMAC and DES for the
 * GlobalPlatform card manager) wrapping the PSA Crypto API
 * (hardware-accelerated transparently). DES is the exception: see below.
 *
 * All functions return 0 on success, negative on error.
 */

#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include "../utils/attributes.h"
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_AES_KEY_SIZE 32
#define CRYPTO_AES_BLOCK_SIZE 16
#define CRYPTO_AES_IV_SIZE 16
#define CRYPTO_AES_CTR_NONCE_SIZE 12
#define CRYPTO_AES_GCM_NONCE_SIZE 12
#define CRYPTO_SHA256_SIZE 32
#define CRYPTO_AES128_KEY_SIZE 16
#define CRYPTO_SHA1_SIZE 20

#define CRYPTO_OK 0
#define CRYPTO_ERR_INVALID_ARG -1
#define CRYPTO_ERR_INTERNAL -2
#define CRYPTO_ERR_AUTH_FAILED -3

/* --- Key Derivation --- */

/* PBKDF2-HMAC-SHA256.
 * Derives key_len bytes from password + salt with given iteration count. */
KERN_WARN_UNUSED_RESULT int
crypto_pbkdf2_sha256(const uint8_t *password, size_t password_len,
                     const uint8_t *salt, size_t salt_len, uint32_t iterations,
                     uint8_t *key_out, size_t key_len);

/* PBKDF2-HMAC-SHA512, same contract. */
KERN_WARN_UNUSED_RESULT int
crypto_pbkdf2_sha512(const uint8_t *password, size_t password_len,
                     const uint8_t *salt, size_t salt_len, uint32_t iterations,
                     uint8_t *key_out, size_t key_len);

/* --- Hashing --- */

/* SHA-256 hash. hash_out must be at least CRYPTO_SHA256_SIZE bytes. */
KERN_WARN_UNUSED_RESULT int crypto_sha256(const uint8_t *data, size_t data_len,
                                          uint8_t *hash_out);

/* --- AES-256-ECB --- */

/* Encrypt/decrypt in ECB mode. input_len must be a multiple of 16. */
KERN_WARN_UNUSED_RESULT int
crypto_aes_ecb_encrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t *input, size_t input_len, uint8_t *output);

KERN_WARN_UNUSED_RESULT int
crypto_aes_ecb_decrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t *input, size_t input_len, uint8_t *output);

/* --- AES-256-CBC --- */

/* Encrypt/decrypt in CBC mode. input_len must be a multiple of 16.
 * iv is not modified (copied internally). */
KERN_WARN_UNUSED_RESULT int
crypto_aes_cbc_encrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t iv[CRYPTO_AES_IV_SIZE],
                       const uint8_t *input, size_t input_len, uint8_t *output);

KERN_WARN_UNUSED_RESULT int
crypto_aes_cbc_decrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t iv[CRYPTO_AES_IV_SIZE],
                       const uint8_t *input, size_t input_len, uint8_t *output);

/* --- AES-128-CBC --- */

/* Same contract as the AES-256-CBC pair, with a 16-byte key. Only for
 * protocols that fix AES-128, such as the Satochip secure channel. */
KERN_WARN_UNUSED_RESULT int
crypto_aes128_cbc_encrypt(const uint8_t key[CRYPTO_AES128_KEY_SIZE],
                          const uint8_t iv[CRYPTO_AES_IV_SIZE],
                          const uint8_t *input, size_t input_len,
                          uint8_t *output);

KERN_WARN_UNUSED_RESULT int
crypto_aes128_cbc_decrypt(const uint8_t key[CRYPTO_AES128_KEY_SIZE],
                          const uint8_t iv[CRYPTO_AES_IV_SIZE],
                          const uint8_t *input, size_t input_len,
                          uint8_t *output);

/* --- HMAC-SHA1 --- */

/* HMAC-SHA1. Only for protocols that fix it, such as the Satochip secure
 * channel; use SHA-256 for anything new. */
KERN_WARN_UNUSED_RESULT int crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                                             const uint8_t *msg, size_t msg_len,
                                             uint8_t mac_out[CRYPTO_SHA1_SIZE]);

/* --- AES-CMAC --- */

#define CRYPTO_AES_CMAC_SIZE 16

/* AES-CMAC (NIST SP 800-38B) with a 16, 24 or 32-byte key. Only for
 * protocols that fix it, such as GlobalPlatform SCP03. */
KERN_WARN_UNUSED_RESULT int
crypto_aes_cmac(const uint8_t *key, size_t key_len, const uint8_t *msg,
                size_t msg_len, uint8_t mac_out[CRYPTO_AES_CMAC_SIZE]);

/* --- DES and two-key Triple-DES --- */

#define CRYPTO_DES_KEY_SIZE 8
#define CRYPTO_DES3_KEY_SIZE 16
#define CRYPTO_DES_BLOCK_SIZE 8

/* CBC, no padding: input_len is a multiple of 8. Only for GlobalPlatform
 * SCP02, which fixes DES; never for user data. mbedtls 4 has no DES, so
 * these live in crypto_des.c on the vendored mbedtls 3.6 code
 * (components/des_vendor). */
KERN_WARN_UNUSED_RESULT int
crypto_des_cbc_encrypt(const uint8_t key[CRYPTO_DES_KEY_SIZE],
                       const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                       const uint8_t *input, size_t input_len, uint8_t *output);

/* Two-key 3DES-EDE: K1 is key[0..8), K2 is key[8..16). */
KERN_WARN_UNUSED_RESULT int
crypto_des3_cbc_encrypt(const uint8_t key[CRYPTO_DES3_KEY_SIZE],
                        const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                        const uint8_t *input, size_t input_len,
                        uint8_t *output);

KERN_WARN_UNUSED_RESULT int
crypto_des3_cbc_decrypt(const uint8_t key[CRYPTO_DES3_KEY_SIZE],
                        const uint8_t iv[CRYPTO_DES_BLOCK_SIZE],
                        const uint8_t *input, size_t input_len,
                        uint8_t *output);

/* --- AES-256-CTR --- */

/* Encrypt or decrypt in CTR mode (symmetric operation).
 * nonce is 12 bytes; the 4-byte counter starts at 0. Any input_len is valid.
 */
KERN_WARN_UNUSED_RESULT int
crypto_aes_ctr(const uint8_t key[CRYPTO_AES_KEY_SIZE],
               const uint8_t nonce[CRYPTO_AES_CTR_NONCE_SIZE],
               const uint8_t *input, size_t input_len, uint8_t *output);

/* --- AES-256-GCM --- */

/* Encrypt with GCM authentication. tag_len can be 4-16 bytes. */
KERN_WARN_UNUSED_RESULT int
crypto_aes_gcm_encrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t *nonce, size_t nonce_len,
                       const uint8_t *input, size_t input_len, uint8_t *output,
                       uint8_t *tag, size_t tag_len);

/* Decrypt with GCM authentication verification.
 * Returns CRYPTO_ERR_AUTH_FAILED if tag doesn't match. */
KERN_WARN_UNUSED_RESULT int
crypto_aes_gcm_decrypt(const uint8_t key[CRYPTO_AES_KEY_SIZE],
                       const uint8_t *nonce, size_t nonce_len,
                       const uint8_t *input, size_t input_len, uint8_t *output,
                       const uint8_t *tag, size_t tag_len);

/* --- Random --- */

/* Fill buf with cryptographically secure random bytes (hardware TRNG).
 * Returns CRYPTO_ERR_INVALID_ARG for a NULL buf or zero len, and
 * CRYPTO_ERR_INTERNAL if the RNG returned an all-zero block. On any error the
 * buffer holds no usable entropy - callers must not use its contents. */
KERN_WARN_UNUSED_RESULT int crypto_random_bytes(uint8_t *buf, size_t len);

/* --- Padding --- */

/* Apply PKCS#7 padding. output must have room for input_len + padding (up to
 * input_len + 16). Returns padded length, or 0 on error. */
KERN_WARN_UNUSED_RESULT size_t crypto_pkcs7_pad(const uint8_t *input,
                                                size_t input_len,
                                                uint8_t *output,
                                                size_t output_size);

/* Remove PKCS#7 padding in-place. Returns unpadded length, or 0 on error. */
KERN_WARN_UNUSED_RESULT size_t crypto_pkcs7_unpad(const uint8_t *input,
                                                  size_t input_len);

#endif // CRYPTO_UTILS_H
