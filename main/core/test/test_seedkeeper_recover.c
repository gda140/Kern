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

static void negate_s(const uint8_t s[32], uint8_t out[32]) {
  static const uint8_t order[32] = {
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
      0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
      0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
  int borrow = 0;
  for (int i = 31; i >= 0; i--) {
    int diff = (int)order[i] - (int)s[i] - borrow;
    if (diff < 0) {
      diff += 256;
      borrow = 1;
    } else {
      borrow = 0;
    }
    out[i] = (uint8_t)diff;
  }
}

static void test_verify_export(void) {
  uint8_t priv[EC_PRIVATE_KEY_LEN] = {0};
  uint8_t other_priv[EC_PRIVATE_KEY_LEN] = {0};
  uint8_t card_key[EC_PUBLIC_KEY_LEN];
  uint8_t other_key[EC_PUBLIC_KEY_LEN];
  priv[31] = 11;
  other_priv[31] = 13;

  const uint8_t header[] = {0x00, 0x07, 0x30, 0x01, 0x01, 0x00, 0x00,
                            0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00,
                            0x04, 'm',  'a',  'i',  'n'};
  const uint8_t secret[] = {0x04, 'w', 'o', 'r', 'd', 0x00, 0x00, 0x00};
  uint8_t combined[sizeof(header) + sizeof(secret)];
  memcpy(combined, header, sizeof(header));
  memcpy(combined + sizeof(header), secret, sizeof(secret));

  uint8_t hash[SHA256_LEN];
  uint8_t sig[EC_SIGNATURE_LEN];
  uint8_t high_s_sig[EC_SIGNATURE_LEN];
  uint8_t der[80];
  uint8_t high_s_der[80];
  size_t der_len = 0, high_s_der_len = 0;

  bool setup =
      wally_ec_public_key_from_private_key(priv, sizeof(priv), card_key,
                                           sizeof(card_key)) == WALLY_OK &&
      wally_ec_public_key_from_private_key(other_priv, sizeof(other_priv),
                                           other_key,
                                           sizeof(other_key)) == WALLY_OK &&
      wally_sha256(combined, sizeof(combined), hash, sizeof(hash)) ==
          WALLY_OK &&
      wally_ec_sig_from_bytes(priv, sizeof(priv), hash, sizeof(hash),
                              EC_FLAG_ECDSA, sig, sizeof(sig)) == WALLY_OK &&
      der_sig(sig, der, &der_len);
  check("verify export setup", setup);
  if (!setup)
    return;

  check("verify valid export signature",
        seedkeeper_verify_export(card_key, header, sizeof(header), secret,
                                 sizeof(secret), der, der_len));

  /* JavaCard ECDSA may output high-S signatures; verify normalization. */
  memcpy(high_s_sig, sig, 32);
  negate_s(sig + 32, high_s_sig + 32);
  check("verify high-S export signature",
        der_sig(high_s_sig, high_s_der, &high_s_der_len) &&
            seedkeeper_verify_export(card_key, header, sizeof(header), secret,
                                     sizeof(secret), high_s_der,
                                     high_s_der_len));

  uint8_t bad_header[sizeof(header)];
  memcpy(bad_header, header, sizeof(header));
  bad_header[8] ^= 0x01;
  check("reject tampered header",
        !seedkeeper_verify_export(card_key, bad_header, sizeof(bad_header),
                                  secret, sizeof(secret), der, der_len));

  uint8_t bad_secret[sizeof(secret)];
  memcpy(bad_secret, secret, sizeof(secret));
  bad_secret[1] ^= 0x01;
  check("reject tampered secret",
        !seedkeeper_verify_export(card_key, header, sizeof(header), bad_secret,
                                  sizeof(bad_secret), der, der_len));

  check("reject wrong card key",
        !seedkeeper_verify_export(other_key, header, sizeof(header), secret,
                                  sizeof(secret), der, der_len));

  check("reject truncated export signature",
        !seedkeeper_verify_export(card_key, header, sizeof(header), secret,
                                  sizeof(secret), der, der_len - 1));
}

int main(void) {
  uint8_t msg[34];
  memset(msg, 0x11, sizeof(msg));
  check("recover the signing key", sign_and_recover(msg, sizeof(msg)));
  msg[0] = 0x80;
  check("recover a second message", sign_and_recover(msg, sizeof(msg)));
  check("reject a truncated signature",
        !seedkeeper_recover_pubkey(msg, sizeof(msg), msg, 4, msg, msg));
  test_verify_export();

  printf("\n%d tests, %d failed\n", tests_run, tests_failed);
  return tests_failed ? 1 : 0;
}
