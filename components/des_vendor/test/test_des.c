#include "kern_des.h"

#include "mbedtls/des.h"

#include <stdio.h>
#include <string.h>

static int passed;
static int failed;

static void expect(const char *name, int ok) {
  if (ok) {
    passed++;
    printf("PASS %s\n", name);
  } else {
    failed++;
    printf("FAIL %s\n", name);
  }
}

static void hex(const char *s, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    sscanf(s + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

/* FIPS 81, appendix C (CBC): "Now is the time for all ". */
static const char *FIPS81_KEY = "0123456789abcdef";
static const char *FIPS81_IV = "1234567890abcdef";
static const char *FIPS81_PT =
    "4e6f77206973207468652074696d6520666f7220616c6c20";
static const char *FIPS81_CT =
    "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6";

static void test_fips81(void) {
  uint8_t key[8], iv[8], pt[24], ct[24], out[24];
  hex(FIPS81_KEY, key, 8);
  hex(FIPS81_IV, iv, 8);
  hex(FIPS81_PT, pt, 24);
  hex(FIPS81_CT, ct, 24);
  expect("des cbc fips81", kern_des_cbc_encrypt(key, iv, pt, 24, out) == 0 &&
                               memcmp(out, ct, 24) == 0);

  /* K1 == K2 makes EDE plain DES. */
  uint8_t key2[16];
  memcpy(key2, key, 8);
  memcpy(key2 + 8, key, 8);
  expect("des3 cbc k1=k2", kern_des3_cbc_encrypt(key2, iv, pt, 24, out) == 0 &&
                               memcmp(out, ct, 24) == 0);

  memcpy(out, pt, 24);
  expect("des cbc in place", kern_des_cbc_encrypt(key, iv, out, 24, out) == 0 &&
                                 memcmp(out, ct, 24) == 0);
}

static void test_des3(void) {
  /* GlobalPlatform test key 404142..4F. Reference: pyca/cryptography. */
  uint8_t key[16], iv[8], pt[24], ct[24], out[24], back[24];
  for (int i = 0; i < 16; i++)
    key[i] = (uint8_t)(0x40 + i);
  hex("0011223344556677", iv, 8);
  hex(FIPS81_PT, pt, 24);
  hex("66b89967ff3feecd7151403f913d1bea54b9f06b546c6426", ct, 24);
  expect("des3 cbc encrypt", kern_des3_cbc_encrypt(key, iv, pt, 24, out) == 0 &&
                                 memcmp(out, ct, 24) == 0);
  expect("des3 cbc decrypt",
         kern_des3_cbc_decrypt(key, iv, ct, 24, back) == 0 &&
             memcmp(back, pt, 24) == 0);
  expect("des3 iv untouched", iv[0] == 0x00 && iv[7] == 0x77);
}

static void test_args(void) {
  uint8_t key[16] = {0}, iv[8] = {0}, buf[16] = {0};
  expect("des len not block", kern_des_cbc_encrypt(key, iv, buf, 7, buf) != 0);
  expect("des3 len not block",
         kern_des3_cbc_encrypt(key, iv, buf, 9, buf) != 0);
  expect("des null key", kern_des_cbc_encrypt(NULL, iv, buf, 8, buf) != 0);
  expect("des empty", kern_des_cbc_encrypt(key, iv, NULL, 0, NULL) == 0);
}

int main(void) {
  expect("mbedtls des self-test", mbedtls_des_self_test(0) == 0);
  test_fips81();
  test_des3();
  test_args();
  printf("%d passed, %d failed\n", passed, failed);
  return failed ? 1 : 0;
}
