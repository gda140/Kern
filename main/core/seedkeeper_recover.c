#include "seedkeeper_recover.h"

#include "../utils/secure_mem.h"
#include "seedkeeper_sc.h"

#include <psa/crypto.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

bool seedkeeper_recover_pubkey(const uint8_t *msg, size_t msg_len,
                               const uint8_t *sig, size_t sig_len,
                               const uint8_t x[32], uint8_t unc[65]) {
  uint8_t r[32], s[32], hash[32], compact[65];
  bool found = false;
  memset(compact, 0, sizeof(compact));
  if (!msg || !sig || !x || !unc || !seedkeeper_sc_der_rs(sig, sig_len, r, s) ||
      wally_sha256(msg, msg_len, hash, sizeof(hash)) != WALLY_OK)
    goto out;
  memcpy(compact + 1, r, 32);
  memcpy(compact + 33, s, 32);
  for (int rec = 0; rec < 4; rec++) {
    uint8_t compressed[EC_PUBLIC_KEY_LEN];
    compact[0] = (uint8_t)(27 + rec);
    if (wally_ec_sig_to_public_key(hash, 32, compact, sizeof(compact),
                                   compressed, sizeof(compressed)) != WALLY_OK)
      continue;
    if (memcmp(compressed + 1, x, 32) != 0) {
      secure_memzero(compressed, sizeof(compressed));
      continue;
    }
    found = wally_ec_public_key_decompress(compressed, sizeof(compressed), unc,
                                           EC_PUBLIC_KEY_UNCOMPRESSED_LEN) ==
            WALLY_OK;
    secure_memzero(compressed, sizeof(compressed));
    break;
  }
out:
  secure_memzero(r, sizeof(r));
  secure_memzero(s, sizeof(s));
  secure_memzero(hash, sizeof(hash));
  secure_memzero(compact, sizeof(compact));
  return found;
}

bool seedkeeper_verify_export(const uint8_t card_key[33], const uint8_t *header,
                              size_t header_len, const uint8_t *secret,
                              size_t secret_len, const uint8_t *sig,
                              size_t sig_len) {
  uint8_t r[32], s[32], compact[EC_SIGNATURE_LEN], norm[EC_SIGNATURE_LEN],
      hash[SHA256_LEN];
  size_t hash_len = 0;
  psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
  bool ok = false;

  if (!card_key || !header || !header_len || (!secret && secret_len) || !sig ||
      !sig_len)
    return false;
  if (!seedkeeper_sc_der_rs(sig, sig_len, r, s))
    goto out;
  memcpy(compact, r, 32);
  memcpy(compact + 32, s, 32);
  if (wally_ec_sig_normalize(compact, sizeof(compact), norm, sizeof(norm)) !=
      WALLY_OK)
    goto out;
  if (psa_crypto_init() != PSA_SUCCESS ||
      psa_hash_setup(&op, PSA_ALG_SHA_256) != PSA_SUCCESS ||
      psa_hash_update(&op, header, header_len) != PSA_SUCCESS ||
      (secret_len && psa_hash_update(&op, secret, secret_len) != PSA_SUCCESS) ||
      psa_hash_finish(&op, hash, sizeof(hash), &hash_len) != PSA_SUCCESS ||
      hash_len != sizeof(hash))
    goto out;
  ok = wally_ec_sig_verify(card_key, EC_PUBLIC_KEY_LEN, hash, sizeof(hash),
                           EC_FLAG_ECDSA, norm, sizeof(norm)) == WALLY_OK;

out:
  psa_hash_abort(&op);
  secure_memzero(r, sizeof(r));
  secure_memzero(s, sizeof(s));
  secure_memzero(compact, sizeof(compact));
  secure_memzero(norm, sizeof(norm));
  secure_memzero(hash, sizeof(hash));
  return ok;
}
