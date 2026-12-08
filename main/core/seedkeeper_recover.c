#include "seedkeeper_recover.h"

#include "../utils/secure_mem.h"
#include "seedkeeper_sc.h"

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
