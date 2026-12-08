/*
 * Host test for the authentikey recovery used when a Seedkeeper session
 * opens. The channel itself talks to the reader; this is the part that
 * turns a DER signature and the published x into the card's public key.
 */

#include "../seedkeeper_recover.h"

#include <stdio.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

static size_t der_int(uint8_t *out, const uint8_t src[32]) {
  size_t lead = 0;
  while (lead < 31 && src[lead] == 0)
    lead++;
  int pad = src[lead] & 0x80 ? 1 : 0;
  size_t n = 32 - lead;
  out[0] = 0x02;
  out[1] = (uint8_t)(n + pad);
  if (pad)
    out[2] = 0x00;
  memcpy(out + 2 + pad, src + lead, n);
  return 2 + pad + n;
}

static bool der_sig(const uint8_t sig64[64], uint8_t *der, size_t *der_len) {
  uint8_t body[72];
  size_t nr = der_int(body, sig64);
  size_t ns = der_int(body + nr, sig64 + 32);
  size_t n = nr + ns;
  if (n > 70)
    return false;
  der[0] = 0x30;
  der[1] = (uint8_t)n;
  memcpy(der + 2, body, n);
  *der_len = 2 + n;
  return true;
}

static bool sign_and_recover(const uint8_t *msg, size_t msg_len) {
  uint8_t priv[EC_PRIVATE_KEY_LEN];
  uint8_t compressed[EC_PUBLIC_KEY_LEN];
  uint8_t expected[EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
  uint8_t hash[SHA256_LEN];
  uint8_t sig[EC_SIGNATURE_LEN];
  uint8_t der[80];
  uint8_t got[EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
  uint8_t bad_x[32];
  size_t der_len = 0;
  memset(priv, 0, sizeof(priv));
  priv[31] = 7;
  if (wally_sha256(msg, msg_len, hash, sizeof(hash)) != WALLY_OK ||
      wally_ec_public_key_from_private_key(priv, sizeof(priv), compressed,
                                           sizeof(compressed)) != WALLY_OK ||
      wally_ec_public_key_decompress(compressed, sizeof(compressed), expected,
                                     sizeof(expected)) != WALLY_OK ||
      wally_ec_sig_from_bytes(priv, sizeof(priv), hash, sizeof(hash),
                              EC_FLAG_ECDSA, sig, sizeof(sig)) != WALLY_OK ||
      !der_sig(sig, der, &der_len))
    return false;

  bool ok = seedkeeper_recover_pubkey(msg, msg_len, der, der_len,
                                      compressed + 1, got) &&
            memcmp(got, expected, sizeof(expected)) == 0;
  memcpy(bad_x, compressed + 1, 32);
  bad_x[31] ^= 0x01;
  return ok &&
         !seedkeeper_recover_pubkey(msg, msg_len, der, der_len, bad_x, got);
}

int main(void) {
  uint8_t msg[34];
  memset(msg, 0x11, sizeof(msg));
  check("recover the signing key", sign_and_recover(msg, sizeof(msg)));
  msg[0] = 0x80;
  check("recover a second message", sign_and_recover(msg, sizeof(msg)));
  check("reject a truncated signature",
        !seedkeeper_recover_pubkey(msg, sizeof(msg), msg, 4, msg, msg));

  printf("\n%d tests, %d failed\n", tests_run, tests_failed);
  return tests_failed ? 1 : 0;
}
